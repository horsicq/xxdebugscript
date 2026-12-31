#!/usr/bin/env python3
"""Resumable, duplicate-aware runner for packed-PE corpus verification.

The corpus, mapping database, debug scripts and emulator are external inputs.
No host paths are built in.  Results are appended to a JSON Lines file and
per-attempt logs/outputs stay under --logs.  Inputs with the same SHA-256 and
execution configuration share one emulator run; duplicate rows reuse the
verified result and are never reported as independent successful runs.
"""

import argparse
import csv
import hashlib
import json
import math
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "xxdebugscript.pack_corpus_runner.v1"
SUCCESS_STATUSES = ("verified", "duplicate")
FAILURE_STATUSES = ("failed", "timeout", "rejected", "input_changed", "missing_input",
                    "duplicate_unverified")
TERMINAL_STATUSES = SUCCESS_STATUSES + FAILURE_STATUSES
ENTRY_COMPARE_BYTES = 16
DEFAULT_SCRIPT_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "..", "debugscripts", "PE"))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_component(text):
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in text)[:96] or "item"


def normalized_script(path):
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


def normalized_reference(path):
    return os.path.normcase(os.path.normpath(path)) if path else ""


def config_identity(input_name, script, options, adapter, reference):
    return (input_name, normalized_script(script), options, adapter,
            normalized_reference(reference))


def row_identity(row):
    return config_identity(row["input"], row["script"], row["options"],
                           row.get("_adapter_text", row.get("adapter", "--emul")),
                           row.get("reference", ""))


def record_identity(record):
    script = record.get("script", "")
    return config_identity(record.get("input", ""), script,
                           record.get("options", ""),
                           record.get("adapter_text", record.get("adapter", "--emul")),
                           record.get("reference", ""))


def _first_field(raw, names, keys):
    for key in keys:
        if key in names:
            value = raw.get(names[key])
            if value is not None:
                return value.strip() if isinstance(value, str) else str(value).strip()
    return ""


def load_database(path, corpus, default_script):
    suffix = Path(path).suffix.lower()
    rows = []
    with open(path, "r", encoding="utf-8-sig", newline="") as stream:
        if suffix == ".json":
            data = json.load(stream)
            if isinstance(data, dict):
                items = []
                for key, value in data.items():
                    if isinstance(value, dict):
                        item = dict(value)
                        item.setdefault("input", key)
                    else:
                        item = {"input": key, "script": value}
                    items.append(item)
                data = items
            if not isinstance(data, list):
                raise ValueError("JSON database must be a list or an object")
            for item in data:
                if not isinstance(item, dict):
                    raise ValueError("JSON database entries must be objects")
                def pick(*keys):
                    for key in keys:
                        value = item.get(key)
                        if value is not None and str(value).strip():
                            return str(value).strip()
                    return ""
                rows.append({
                    "input": pick("input", "path", "file", "rel", "relative", "relative_path", "filename"),
                    "script": pick("script", "debugscript", "ds") or default_script,
                    "family": pick("family", "packer"),
                    "options": pick("options", "option"),
                    "adapter": pick("adapter", "engine", "mode") or "--emul",
                    "reference": pick("reference", "original", "original_path", "expected"),
                })
        else:
            delimiter = "\t" if suffix in (".tsv", ".tab", ".txt") else ","
            reader = csv.DictReader(stream, delimiter=delimiter)
            if not reader.fieldnames:
                raise ValueError("database has no header")
            names = {(name or "").strip().lower(): name for name in reader.fieldnames}
            input_key = None
            for candidate in ("input", "path", "file", "rel", "relative",
                              "relative_path", "filename"):
                if candidate in names:
                    input_key = candidate
                    break
            if not input_key:
                raise ValueError("database needs an input/path/file/rel column")
            for raw in reader:
                rows.append({
                    "input": _first_field(raw, names, ("input", "path", "file", "rel", "relative",
                                                       "relative_path", "filename")),
                    "script": _first_field(raw, names, ("script", "debugscript", "ds")) or default_script,
                    "family": _first_field(raw, names, ("family", "packer")),
                    "options": _first_field(raw, names, ("options", "option")),
                    "adapter": _first_field(raw, names, ("adapter", "engine", "mode")) or "--emul",
                    "reference": _first_field(raw, names, ("reference", "original", "original_path",
                                                           "expected")),
                })
    for row in rows:
        if not row["input"] or not row["script"]:
            raise ValueError("database row lacks input or script")
        if not os.path.isabs(row["input"]):
            row["input"] = os.path.normpath(row["input"]).replace(os.sep, "/")
        row["options"] = row.get("options") or ""
        row["family"] = row.get("family") or ""
        row["adapter"] = row.get("adapter") or "--emul"
        row["reference"] = row.get("reference") or ""
        if row["reference"] and not os.path.isabs(row["reference"]):
            row["reference"] = os.path.normpath(row["reference"])
    return rows


def discover_corpus(corpus, default_script, pattern, excluded_dirs):
    if not default_script:
        raise ValueError("--database or --script is required")
    rows = []
    root = Path(corpus)
    for path in sorted(root.rglob(pattern or "*")):
        if not path.is_file():
            continue
        absolute = os.path.abspath(str(path))
        if any(absolute == excluded or absolute.startswith(excluded + os.sep)
               for excluded in excluded_dirs):
            continue
        relative = path.relative_to(root).as_posix()
        first, separator, _ = relative.partition("/")
        rows.append({
            "input": relative,
            "script": default_script,
            "family": first if separator else "",
            "options": "",
            "adapter": "--emul",
            "reference": "",
        })
    return rows


def _u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")


def _u32(data, offset):
    return int.from_bytes(data[offset:offset + 4], "little")


def _u64(data, offset):
    return int.from_bytes(data[offset:offset + 8], "little")


def inspect_pe(path):
    """Return (layout, error).  The layout contains the fields used by the
    historical exact image-base/entry/subsystem/entry-byte check as well as a
    conservative structural validation of headers, sections and directories."""
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        return None, "cannot read PE image: %s" % error
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None, "not an MZ image"
    nt = _u32(data, 0x3c)
    if nt > len(data) - 24 or data[nt:nt + 4] != b"PE\0\0":
        return None, "missing PE header"
    machine = _u16(data, nt + 4)
    section_count = _u16(data, nt + 6)
    optional_size = _u16(data, nt + 20)
    optional = nt + 24
    if not machine or not section_count:
        return None, "invalid COFF header"
    if optional_size == 0 or optional + optional_size > len(data):
        return None, "optional header outside file"
    section_table = optional + optional_size
    if section_table + section_count * 40 > len(data):
        return None, "section table outside file"
    magic = _u16(data, optional)
    if magic == 0x10b:
        minimum_optional = 96
        directory_offset = 96
        image_base = _u32(data, optional + 28)
    elif magic == 0x20b:
        minimum_optional = 112
        directory_offset = 112
        image_base = _u64(data, optional + 24)
    else:
        return None, "unsupported optional header magic 0x%x" % magic
    if optional_size < minimum_optional:
        return None, "optional header too small for its magic"
    entry_rva = _u32(data, optional + 16)
    subsystem = _u16(data, optional + 68)
    image_size = _u32(data, optional + 56)
    headers_size = _u32(data, optional + 60)
    if not image_size or entry_rva >= image_size:
        return None, "invalid entry RVA or image size"
    if not headers_size or headers_size > len(data):
        return None, "invalid SizeOfHeaders"
    if section_table + section_count * 40 > headers_size:
        return None, "section table extends past SizeOfHeaders"
    directory_count = _u32(data, optional + directory_offset - 4)
    available_directories = (optional_size - directory_offset) // 8
    if directory_count > available_directories:
        return None, "data-directory table exceeds optional header"
    for index in range(directory_count):
        rva = _u32(data, optional + directory_offset + index * 8)
        size = _u32(data, optional + directory_offset + index * 8 + 4)
        if not rva and not size:
            continue
        if index == 4:  # IMAGE_DIRECTORY_ENTRY_SECURITY uses a file offset.
            if rva > len(data) or size > len(data) - rva:
                return None, "security directory outside file"
        else:
            if rva >= image_size or size > image_size - rva:
                return None, "data directory %d outside image" % index

    sections = []
    for index in range(section_count):
        base = section_table + index * 40
        virtual_size = _u32(data, base + 8)
        virtual_address = _u32(data, base + 12)
        raw_size = _u32(data, base + 16)
        raw_pointer = _u32(data, base + 20)
        characteristics = _u32(data, base + 36)
        if raw_size and (raw_pointer > len(data) or raw_size > len(data) - raw_pointer):
            return None, "section %d raw data outside file" % index
        span = max(virtual_size, raw_size)
        if span:
            if virtual_address >= image_size or span > image_size - virtual_address:
                return None, "section %d outside image" % index
        sections.append({
            "virtual_address": virtual_address,
            "raw_pointer": raw_pointer,
            "raw_size": raw_size,
            "span": span,
            "executable": bool(characteristics & 0x20000000),
        })
    entry_section = None
    for section in sections:
        if section["virtual_address"] <= entry_rva < section["virtual_address"] + max(section["span"], 1):
            entry_section = section
            break
    if entry_section is None:
        return None, "entry RVA is outside all sections"
    if entry_rva < entry_section["virtual_address"] + entry_section["raw_size"]:
        offset = entry_section["raw_pointer"] + entry_rva - entry_section["virtual_address"]
        available = entry_section["raw_size"] - (entry_rva - entry_section["virtual_address"])
        entry_bytes = data[offset:offset + min(ENTRY_COMPARE_BYTES, available)]
    else:
        entry_bytes = b""

    layout = {
        "machine": machine,
        "characteristics": _u16(data, nt + 22),
        "image_base": image_base,
        "entry_rva": entry_rva,
        "subsystem": subsystem,
        "image_size": image_size,
        "file_size": len(data),
        "entry_bytes": entry_bytes,
    }
    return layout, None


CHECK_NAMES = ("headers", "sections", "directories", "imports", "exports", "delay_imports",
               "relocations", "tls", "debug", "synthetic", "reference", "behavior")


def inspect_pe_detailed(path):
    """Run independent PE checks. Return (layout, checks, error).

    Header/section/directory basics come from inspect_pe; import, relocation,
    TLS, debug and synthetic-padding checks are then evaluated separately so
    one defect cannot mask another.  checks[category] contains checked/ok/errors.
    """
    checks = {name: {"checked": False, "ok": True, "errors": []} for name in CHECK_NAMES}

    def mark(name):
        checks[name]["checked"] = True

    def fail(name, message):
        checks[name]["checked"] = True
        checks[name]["ok"] = False
        checks[name]["errors"].append(message)

    layout, basic_error = inspect_pe(path)
    if basic_error:
        text = str(basic_error)
        if ("not an MZ" in text or "missing PE" in text or "COFF" in text or
                "optional header" in text or "entry RVA or image size" in text or
                "SizeOfHeaders" in text or "section table extends" in text):
            category = "headers"
        elif text.startswith("section ") or "entry RVA is outside all sections" in text:
            category = "sections"
        elif "directory" in text or "security directory" in text:
            category = "directories"
        else:
            category = "headers"
        fail(category, text)
        return layout, checks, text
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        message = "cannot read PE image: %s" % error
        fail("headers", message)
        return layout, checks, message
    for name in ("headers", "sections", "directories"):
        mark(name)
    nt = _u32(data, 0x3c)
    optional = nt + 24
    optional_size = _u16(data, nt + 20)
    section_count = _u16(data, nt + 6)
    magic = _u16(data, optional)
    is64 = magic == 0x20b
    directory_offset = 112 if is64 else 96
    directory_count = _u32(data, optional + directory_offset - 4)
    file_alignment = _u32(data, optional + 36) or 0x200
    stride = 8 if is64 else 4
    image_size = layout["image_size"]
    image_base = layout["image_base"]

    section_table = optional + optional_size
    sections = []
    for index in range(section_count):
        row = section_table + index * 40
        sections.append({
            "name": data[row:row + 8].split(b"\0", 1)[0].decode("latin1", "replace"),
            "virtual_size": _u32(data, row + 8),
            "virtual_address": _u32(data, row + 12),
            "raw_size": _u32(data, row + 16),
            "raw_pointer": _u32(data, row + 20),
            "characteristics": _u32(data, row + 36),
        })

    def rva_offset(rva, length=1):
        for section in sections:
            if not section["raw_size"]:
                continue
            if (rva >= section["virtual_address"] and
                    rva - section["virtual_address"] <= section["raw_size"] and
                    length <= section["raw_size"] - (rva - section["virtual_address"])):
                return section["raw_pointer"] + rva - section["virtual_address"]
        return None

    def read_rva(rva, length):
        offset = rva_offset(rva, length)
        if offset is None or offset + length > len(data):
            return None
        return data[offset:offset + length]

    def read_cstr(rva, limit=256):
        for section in sections:
            if not section["raw_size"]:
                continue
            start_rva = section["virtual_address"]
            if not (start_rva <= rva < start_rva + section["raw_size"]):
                continue
            start = section["raw_pointer"] + rva - start_rva
            end_limit = min(len(data), section["raw_pointer"] + section["raw_size"],
                            start + limit)
            end = data.find(b"\0", start, end_limit)
            if end < 0:
                return None, "string at RVA 0x%x is unterminated or exceeds its section" % rva
            try:
                text = data[start:end].decode("ascii")
            except UnicodeDecodeError:
                return None, "string at RVA 0x%x is not ASCII" % rva
            return text, None
        return None, "RVA 0x%x is not file-backed" % rva

    directories = {}
    for index in range(directory_count):
        rva = _u32(data, optional + directory_offset + index * 8)
        size = _u32(data, optional + directory_offset + index * 8 + 4)
        if rva or size:
            directories[index] = (rva, size)

    # Import descriptors and every ILT/IAT thunk target.
    mark("imports")
    if 1 in directories:
        import_rva, import_size = directories[1]
        descriptors = 0
        descriptor_terminated = False
        for descriptor_index in range(256):
            raw = read_rva(import_rva + descriptor_index * 20, 20)
            if raw is None:
                fail("imports", "import descriptor %d at RVA 0x%x is not file-backed" %
                     (descriptor_index, import_rva + descriptor_index * 20))
                break
            values = struct_unpack_import(raw)
            if not any(values):
                descriptor_terminated = True
                break
            descriptors += 1
            oft, _, _, name_rva, first_thunk = values
            module, module_error = read_cstr(name_rva)
            if module_error:
                fail("imports", "import descriptor %d module name: %s" %
                     (descriptor_index, module_error))
                module = "descriptor%d" % descriptor_index
            elif not module:
                fail("imports", "import descriptor %d has an empty module name" % descriptor_index)
                module = "descriptor%d" % descriptor_index
            if not first_thunk:
                fail("imports", "import descriptor %d (%s) has no FirstThunk" %
                     (descriptor_index, module))
                continue
            lookup_rva = oft or first_thunk
            thunk_terminated = False
            for thunk_index in range(65536):
                raw_thunk = read_rva(lookup_rva + thunk_index * stride, stride)
                if raw_thunk is None:
                    fail("imports", "import descriptor %d (%s) thunk %d at RVA 0x%x is not file-backed" %
                         (descriptor_index, module, thunk_index,
                          lookup_rva + thunk_index * stride))
                    break
                value = int.from_bytes(raw_thunk, "little")
                if not value:
                    thunk_terminated = True
                    break
                ordinal_mask = 1 << (63 if is64 else 31)
                if value & ordinal_mask:
                    ordinal = value & 0xffff
                    if not ordinal:
                        fail("imports", "import descriptor %d (%s) thunk %d has ordinal zero" %
                             (descriptor_index, module, thunk_index))
                    continue
                name_mask = (1 << 63) - 1 if is64 else 0x7fffffff
                import_name_rva = value & name_mask
                if import_name_rva >= image_size:
                    fail("imports", "import descriptor %d (%s) thunk %d name RVA 0x%x outside image" %
                         (descriptor_index, module, thunk_index, import_name_rva))
                    continue
                hint_raw = read_rva(import_name_rva, 2)
                if hint_raw is None:
                    fail("imports", "import descriptor %d (%s) thunk %d hint/name RVA 0x%x is not file-backed" %
                         (descriptor_index, module, thunk_index, import_name_rva))
                    continue
                function, function_error = read_cstr(import_name_rva + 2)
                if function_error:
                    fail("imports", "import descriptor %d (%s) thunk %d function name: %s" %
                         (descriptor_index, module, thunk_index, function_error))
                elif not function:
                    fail("imports", "import descriptor %d (%s) thunk %d has an empty name" %
                         (descriptor_index, module, thunk_index))
            if not thunk_terminated:
                fail("imports", "import descriptor %d (%s) thunk table at RVA 0x%x is not terminated" %
                     (descriptor_index, module, lookup_rva))
        if not descriptor_terminated:
            fail("imports", "import descriptor table at RVA 0x%x is not terminated" % import_rva)
        if descriptors == 0:
            fail("imports", "import directory at RVA 0x%x has no descriptors" % import_rva)
        checks["imports"]["descriptor_count"] = descriptors

    # Export address/name tables, ordinal-only exports and forwarders.
    mark("exports")
    if 0 in directories:
        export_rva, export_size = directories[0]
        raw_export = read_rva(export_rva, 40)
        if export_size < 40 or raw_export is None:
            fail("exports", "export directory RVA 0x%x size 0x%x is truncated or not file-backed" %
                 (export_rva, export_size))
        else:
            ordinal_base = _u32(raw_export, 16)
            function_count = _u32(raw_export, 20)
            name_count = _u32(raw_export, 24)
            functions_rva = _u32(raw_export, 28)
            names_rva = _u32(raw_export, 32)
            ordinals_rva = _u32(raw_export, 36)
            if function_count > 65536 or name_count > function_count:
                fail("exports", "export directory has invalid function/name counts %d/%d" %
                     (function_count, name_count))
            if ordinal_base > 0xffff or ordinal_base + function_count > 0x10000:
                fail("exports", "export ordinal base/count range %d+%d is invalid" %
                     (ordinal_base, function_count))
            functions_raw = read_rva(functions_rva, function_count * 4) if function_count else b""
            names_raw = read_rva(names_rva, name_count * 4) if name_count else b""
            ordinals_raw = read_rva(ordinals_rva, name_count * 2) if name_count else b""
            if functions_raw is None:
                fail("exports", "export address table at RVA 0x%x is not file-backed" % functions_rva)
                functions_raw = b""
            if names_raw is None or ordinals_raw is None:
                fail("exports", "export name/ordinal tables at RVA 0x%x/0x%x are not file-backed" %
                     (names_rva, ordinals_rva))
                names_raw = ordinals_raw = b""
            named_indices = set()
            for index in range(min(name_count, len(names_raw) // 4, len(ordinals_raw) // 2)):
                name_rva = _u32(names_raw, index * 4)
                function_index = _u16(ordinals_raw, index * 2)
                if function_index >= function_count:
                    fail("exports", "export name %d references function index %d outside %d entries" %
                         (index, function_index, function_count))
                    continue
                if function_index in named_indices:
                    fail("exports", "export function index %d has duplicate name entries" % function_index)
                named_indices.add(function_index)
                name, name_error = read_cstr(name_rva)
                if name_error:
                    fail("exports", "export name %d: %s" % (index, name_error))
                elif not name:
                    fail("exports", "export name %d is empty" % index)
            forwarded = 0
            ordinal_only = 0
            nonempty_functions = 0
            for index in range(min(function_count, len(functions_raw) // 4)):
                function_rva = _u32(functions_raw, index * 4)
                if not function_rva:
                    continue
                nonempty_functions += 1
                if index not in named_indices:
                    ordinal_only += 1
                if export_rva <= function_rva < export_rva + export_size:
                    forwarded += 1
                    forwarder, forwarder_error = read_cstr(function_rva)
                    if forwarder_error:
                        fail("exports", "export forwarder %d: %s" % (index, forwarder_error))
                    elif not forwarder or "." not in forwarder:
                        fail("exports", "export forwarder %d has invalid target %r" %
                             (index, forwarder))
                elif function_rva >= image_size:
                    fail("exports", "export function %d RVA 0x%x is outside image" %
                         (index, function_rva))
            checks["exports"].update({
                "functions": nonempty_functions,
                "named": len(named_indices),
                "ordinal_only": ordinal_only,
                "forwarded": forwarded,
                "ordinal_base": ordinal_base,
            })

    # Delay-load descriptors and their INT/IAT thunk targets.  A four-byte
    # aligned AMD64 IAT is valid; record its alignment instead of requiring 8.
    mark("delay_imports")
    if 13 in directories:
        delay_rva, delay_size = directories[13]
        if delay_size < 32 or delay_size % 32:
            fail("delay_imports", "delay import directory RVA 0x%x size 0x%x is not a whole descriptor table" %
                 (delay_rva, delay_size))
        descriptor_count = 0
        terminated = False
        iat_alignments = []
        for descriptor_index in range(min(delay_size // 32, 256)):
            raw = read_rva(delay_rva + descriptor_index * 32, 32)
            if raw is None:
                fail("delay_imports", "delay import descriptor %d is not file-backed" % descriptor_index)
                break
            values = [_u32(raw, offset) for offset in range(0, 32, 4)]
            if not any(values):
                terminated = True
                break
            descriptor_count += 1
            attributes, name_rva, _, iat_rva, lookup_rva, _, _, _ = values
            if attributes & 1 == 0:
                fail("delay_imports", "delay import descriptor %d uses unsupported VA-based fields" %
                     descriptor_index)
                continue
            if not iat_rva or not lookup_rva:
                fail("delay_imports", "delay import descriptor %d lacks INT or IAT" % descriptor_index)
                continue
            module, module_error = read_cstr(name_rva)
            if module_error:
                fail("delay_imports", "delay import descriptor %d module name: %s" %
                     (descriptor_index, module_error))
                module = "descriptor%d" % descriptor_index
            elif not module:
                fail("delay_imports", "delay import descriptor %d has an empty module name" %
                     descriptor_index)
            iat_alignments.append(iat_rva % stride)
            thunk_terminated = False
            for thunk_index in range(65536):
                raw_thunk = read_rva(lookup_rva + thunk_index * stride, stride)
                if raw_thunk is None:
                    fail("delay_imports", "delay import %s thunk %d is not file-backed" %
                         (module, thunk_index))
                    break
                value = int.from_bytes(raw_thunk, "little")
                if not value:
                    thunk_terminated = True
                    break
                ordinal_mask = 1 << (63 if is64 else 31)
                if value & ordinal_mask:
                    if not (value & 0xffff):
                        fail("delay_imports", "delay import %s thunk %d has ordinal zero" %
                             (module, thunk_index))
                    continue
                name_mask = (1 << 63) - 1 if is64 else 0x7fffffff
                import_name_rva = value & name_mask
                hint_raw = read_rva(import_name_rva, 2)
                if hint_raw is None:
                    fail("delay_imports", "delay import %s thunk %d hint/name is not file-backed" %
                         (module, thunk_index))
                    continue
                function, function_error = read_cstr(import_name_rva + 2)
                if function_error or not function:
                    fail("delay_imports", "delay import %s thunk %d function name: %s" %
                         (module, thunk_index, function_error or "empty name"))
            if not thunk_terminated:
                fail("delay_imports", "delay import %s INT at RVA 0x%x is not terminated" %
                     (module, lookup_rva))
            if read_rva(iat_rva, stride) is None:
                fail("delay_imports", "delay import %s IAT at RVA 0x%x is not file-backed" %
                     (module, iat_rva))
        if descriptor_count and not terminated:
            fail("delay_imports", "delay import directory at RVA 0x%x is not terminated" % delay_rva)
        checks["delay_imports"].update({
            "descriptor_count": descriptor_count,
            "iat_alignments": iat_alignments,
            "four_byte_aligned_iat": any(value == 4 for value in iat_alignments) if is64 else False,
        })

    # Base relocation directory blocks and entries.
    mark("relocations")
    if 5 in directories:
        reloc_rva, reloc_size = directories[5]
        offset = 0
        blocks = 0
        entries = 0
        dir64_targets = []
        while offset < reloc_size:
            if reloc_size - offset < 8:
                fail("relocations", "relocation directory RVA 0x%x size 0x%x has a truncated block header at +0x%x" %
                     (reloc_rva, reloc_size, offset))
                break
            raw = read_rva(reloc_rva + offset, 8)
            if raw is None:
                fail("relocations", "relocation block at RVA 0x%x is not file-backed" %
                     (reloc_rva + offset))
                break
            page_rva = int.from_bytes(raw[0:4], "little")
            block_size = int.from_bytes(raw[4:8], "little")
            if block_size < 8 or block_size % 4 or block_size > reloc_size - offset:
                fail("relocations", "relocation directory RVA 0x%x block at +0x%x has invalid size 0x%x" %
                     (reloc_rva, offset, block_size))
                break
            if page_rva >= image_size:
                fail("relocations", "relocation directory RVA 0x%x block %d page RVA 0x%x outside image" %
                     (reloc_rva, blocks, page_rva))
            block_raw = read_rva(reloc_rva + offset + 8, block_size - 8)
            if block_raw is None:
                fail("relocations", "relocation directory RVA 0x%x block %d entries are not file-backed" %
                     (reloc_rva, blocks))
                break
            for entry_index in range((block_size - 8) // 2):
                entry = int.from_bytes(block_raw[entry_index * 2:entry_index * 2 + 2], "little")
                reloc_type = entry >> 12
                reloc_offset = entry & 0xfff
                if reloc_type == 0:
                    continue
                entries += 1
                target = page_rva + reloc_offset
                width = 8 if reloc_type == 10 else 4 if reloc_type == 3 else 1
                if target >= image_size or width > image_size - target:
                    fail("relocations", "relocation directory RVA 0x%x block %d entry %d target RVA 0x%x outside image" %
                         (reloc_rva, blocks, entry_index, target))
                elif reloc_type == 10:
                    dir64_targets.append(target)
            blocks += 1
            offset += block_size
        checks["relocations"]["blocks"] = blocks
        checks["relocations"]["entries"] = entries
        unique_dir64 = sorted(set(dir64_targets))
        missing_dir64 = []
        absolute_pointers = 0
        if is64:
            dir64_set = set(unique_dir64)
            for section in sections:
                raw_size = section["raw_size"]
                for relative in range(0, max(0, raw_size - 7), 4):
                    target_rva = section["virtual_address"] + relative
                    start = section["raw_pointer"] + relative
                    value = int.from_bytes(data[start:start + 8], "little")
                    if image_base <= value < image_base + image_size:
                        absolute_pointers += 1
                        if target_rva not in dir64_set:
                            missing_dir64.append(target_rva)
            alternate_errors = []
            for target in unique_dir64:
                raw_target = read_rva(target, 8)
                if raw_target is None:
                    alternate_errors.append("DIR64 target RVA 0x%x is not file-backed" % target)
                    continue
                original = int.from_bytes(raw_target, "little")
                relocated = original + 0x200000
                if relocated > 0xffffffffffffffff:
                    alternate_errors.append("DIR64 target RVA 0x%x overflows at alternate base" % target)
            checks["relocations"]["dir64_entries"] = len(unique_dir64)
            checks["relocations"]["absolute_pointers"] = absolute_pointers
            checks["relocations"]["dir64_complete"] = not missing_dir64
            checks["relocations"]["missing_dir64_count"] = len(missing_dir64)
            checks["relocations"]["missing_dir64_targets"] = missing_dir64[:256]
            checks["relocations"]["alternate_base"] = {
                "checked": bool(unique_dir64),
                "ok": not alternate_errors,
                "delta": 0x200000,
                "targets": len(unique_dir64),
                "errors": alternate_errors,
            }

    # TLS directory, raw range and callback array.
    mark("tls")
    if 9 in directories:
        tls_rva, tls_size = directories[9]
        minimum = 40 if is64 else 24
        if tls_size < minimum:
            fail("tls", "TLS directory RVA 0x%x size 0x%x is smaller than 0x%x" %
                 (tls_rva, tls_size, minimum))
        raw_tls = read_rva(tls_rva, minimum)
        if raw_tls is None:
            fail("tls", "TLS directory at RVA 0x%x is not file-backed" % tls_rva)
        else:
            if is64:
                start = int.from_bytes(raw_tls[0:8], "little")
                end = int.from_bytes(raw_tls[8:16], "little")
                callbacks = int.from_bytes(raw_tls[24:32], "little")
            else:
                start = int.from_bytes(raw_tls[0:4], "little")
                end = int.from_bytes(raw_tls[4:8], "little")
                callbacks = int.from_bytes(raw_tls[12:16], "little")
            if start or end:
                if end < start or start < image_base or end - image_base > image_size:
                    fail("tls", "TLS raw data range 0x%x-0x%x is outside image" % (start, end))
            callback_count = 0
            if callbacks:
                if callbacks < image_base or callbacks - image_base >= image_size:
                    fail("tls", "TLS callback array address 0x%x is outside image" % callbacks)
                else:
                    callback_rva = callbacks - image_base
                    terminated = False
                    for index in range(256):
                        raw_callback = read_rva(callback_rva + index * stride, stride)
                        if raw_callback is None:
                            fail("tls", "TLS callback %d at RVA 0x%x is not file-backed" %
                                 (index, callback_rva + index * stride))
                            break
                        callback = int.from_bytes(raw_callback, "little")
                        if not callback:
                            terminated = True
                            break
                        callback_count += 1
                        if callback < image_base or callback - image_base >= image_size:
                            fail("tls", "TLS callback %d address 0x%x is outside image" %
                                 (index, callback))
                    if not terminated:
                        fail("tls", "TLS callback array at RVA 0x%x is not terminated" % callback_rva)
            checks["tls"]["callbacks"] = callback_count

    # Debug directory entries and data ranges.
    mark("debug")
    if 6 in directories:
        debug_rva, debug_size = directories[6]
        if debug_size % 28:
            fail("debug", "debug directory RVA 0x%x size 0x%x is not a multiple of 28" %
                 (debug_rva, debug_size))
        entry_count = min(debug_size // 28, 4096)
        for index in range(entry_count):
            raw = read_rva(debug_rva + index * 28, 28)
            if raw is None:
                fail("debug", "debug directory entry %d at RVA 0x%x is not file-backed" %
                     (index, debug_rva + index * 28))
                break
            size_of_data = int.from_bytes(raw[16:20], "little")
            address_of_raw = int.from_bytes(raw[20:24], "little")
            pointer_to_raw = int.from_bytes(raw[24:28], "little")
            if not size_of_data:
                continue
            if address_of_raw:
                if address_of_raw >= image_size or size_of_data > image_size - address_of_raw:
                    fail("debug", "debug directory entry %d data RVA 0x%x size 0x%x outside image" %
                         (index, address_of_raw, size_of_data))
            if pointer_to_raw:
                if pointer_to_raw > len(data) or size_of_data > len(data) - pointer_to_raw:
                    fail("debug", "debug directory entry %d file range 0x%x size 0x%x outside file" %
                         (index, pointer_to_raw, size_of_data))
        checks["debug"]["entries"] = entry_count

    # Detect allocation tails beyond section virtual size and synthetic
    # non-zero padding inside file alignment rounding.
    mark("synthetic")
    if file_alignment & (file_alignment - 1):
        fail("synthetic", "FileAlignment 0x%x is not a power of two" % file_alignment)
    else:
        for index, section in enumerate(sections):
            virtual_size = section["virtual_size"]
            raw_size = section["raw_size"]
            aligned = ((virtual_size + file_alignment - 1) // file_alignment) * file_alignment
            if raw_size > aligned:
                fail("synthetic", "section %d (%s) raw size 0x%x exceeds aligned virtual size 0x%x" %
                     (index, section["name"], raw_size, aligned))
            elif raw_size > virtual_size and raw_size:
                start = section["raw_pointer"] + virtual_size
                padding = data[start:section["raw_pointer"] + raw_size]
                nonzero = sum(1 for byte in padding if byte)
                if nonzero:
                    fail("synthetic", "section %d (%s) has %d nonzero bytes in its %d-byte raw padding" %
                         (index, section["name"], nonzero, len(padding)))

    errors = []
    for name in CHECK_NAMES:
        check = checks[name]
        for message in check["errors"]:
            errors.append("%s: %s" % (name, message))
    return layout, checks, "; ".join(errors) if errors else None


def struct_unpack_import(raw):
    return tuple(int.from_bytes(raw[index:index + 4], "little") for index in range(0, 20, 4))


def verify_pe(path):
    _, _, error = inspect_pe_detailed(path)
    return error


def compare_reference(output_layout, reference_layout):
    mismatches = []
    for key in ("machine", "image_base", "entry_rva", "subsystem"):
        if output_layout.get(key) != reference_layout.get(key):
            mismatches.append(key)
    wanted = min(len(reference_layout.get("entry_bytes", b"")), ENTRY_COMPARE_BYTES)
    if wanted == 0 or output_layout.get("entry_bytes", b"")[:wanted] != reference_layout["entry_bytes"][:wanted]:
        mismatches.append("entry_bytes")
    result = {key: key not in mismatches for key in
              ("machine", "image_base", "entry_rva", "subsystem", "entry_bytes")}
    return result, mismatches


def append_record(stream, record):
    stream.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
    stream.flush()
    try:
        os.fsync(stream.fileno())
    except OSError:
        pass


def load_records(path):
    records = []
    if not os.path.exists(path):
        return records
    with open(path, "r", encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                records.append(record)
    return records


def latest_records(records):
    latest = {}
    for record in records:
        latest[record_identity(record)] = record
    return latest


def quote_command_arg(value):
    if os.name == "nt":
        return subprocess.list2cmdline([value])
    return shlex.quote(value)


def terminate_process_tree(process):
    if process.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            process.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def run_verify_command(args, command, work_input, work_output, script_path, family, timeout, work_dir,
                       reference_path):
    environment = dict(os.environ,
                       PACK_CORPUS_INPUT=work_input,
                       PACK_CORPUS_OUTPUT=work_output,
                       PACK_CORPUS_SCRIPT=script_path,
                       PACK_CORPUS_FAMILY=family,
                       PACK_CORPUS_REFERENCE=reference_path or "")
    rendered = command
    for needle, value in (("{input}", work_input), ("{output}", work_output),
                          ("{script}", script_path), ("{family}", family),
                          ("{reference}", reference_path or "")):
        rendered = rendered.replace(needle, quote_command_arg(value))
    completed = subprocess.run(rendered, shell=True, cwd=work_dir, env=environment,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=timeout, check=False)
    if completed.returncode != 0:
        detail = completed.stdout.decode("utf-8", "replace").strip()[-800:]
        return "verification command exited with %d: %s" % (completed.returncode, detail)
    return None


def group_directory_name(group_key, script):
    script_stem = safe_component(Path(script).stem)
    configuration = json.dumps(list(group_key), sort_keys=True, ensure_ascii=True)
    configuration_id = hashlib.sha256(configuration.encode("utf-8")).hexdigest()[:12]
    return "%s_%s_%s" % (safe_component(group_key[0][:24]), script_stem, configuration_id)


def next_attempt_number(logs_root, group_dir, history):
    highest = 0
    for record in history:
        try:
            highest = max(highest, int(record.get("attempt", 0)))
        except (TypeError, ValueError):
            pass
    directory = os.path.join(logs_root, group_dir)
    try:
        names = os.listdir(directory)
    except OSError:
        names = []
    for name in names:
        if name.startswith("attempt-"):
            try:
                highest = max(highest, int(name.split("-", 1)[1]))
            except ValueError:
                pass
    return highest + 1


def run_attempt(args, row, corpus, script_path, group_key, attempt, group_dir):
    input_name = row["input"]
    input_path = input_name if os.path.isabs(input_name) else os.path.join(corpus, input_name)
    adapter_text = row.get("_adapter_text") or row.get("adapter") or "--emul"
    reference = row.get("reference") or ""
    reference_path = reference if not reference or os.path.isabs(reference) else os.path.join(corpus, reference)
    record = {
        "input": input_name,
        "family": row.get("family") or "",
        "script": script_path,
        "options": row.get("options") or "",
        "adapter": adapter_text,
        "adapter_text": adapter_text,
        "reference": reference_path,
        "sha256": group_key[0],
        "script_sha256": group_key[5],
        "reference_sha256": group_key[6],
    }
    started = time.monotonic()
    status = "failed"
    error = None
    output_path = None
    try:
        if not os.path.isfile(input_path):
            status = "missing_input"
            error = "input file does not exist"
            return_early = True
        else:
            before_size = os.path.getsize(input_path)
            before_hash = sha256_file(input_path)
            record["input_size"] = before_size
            if before_hash != group_key[0]:
                status = "input_changed"
                error = "input changed before execution"
                record["sha256"] = before_hash
                return_early = True
            else:
                return_early = False
        if not return_early:
            work_root = os.path.join(args.logs, group_dir)
            work_dir = os.path.join(work_root, "attempt-%d" % attempt)
            os.makedirs(work_dir, exist_ok=True)
            input_suffix = Path(input_path).suffix or ".exe"
            work_input = os.path.join(work_dir, "input" + input_suffix)
            work_output = os.path.join(work_dir, "out.exe")
            output_path = work_output
            stdout_log = os.path.join(work_dir, "stdout.log")
            stderr_log = os.path.join(work_dir, "stderr.log")
            record.update({
                "attempt": attempt,
                "work_dir": os.path.relpath(work_dir, args.logs).replace(os.sep, "/"),
                "stdout_log": os.path.relpath(stdout_log, args.logs).replace(os.sep, "/"),
                "stderr_log": os.path.relpath(stderr_log, args.logs).replace(os.sep, "/"),
            })
            shutil.copyfile(input_path, work_input)
            copied_hash = sha256_file(work_input)
            if copied_hash != before_hash:
                status = "input_changed"
                error = "copied input differs from corpus input"
                return_early = True
            else:
                return_early = False
        if not return_early:
            options = row.get("options") or ""
            # Appended last so a database cannot redirect output away from the
            # per-attempt directory.  Script option parsing keeps the last value.
            if options.strip():
                options = options.rstrip(";") + ';OUTFILE="out.exe"'
            else:
                options = 'OUTFILE="out.exe"'
            record["command_options"] = options
            command = [args.emulator]
            command.extend(shlex.split(adapter_text))
            command.extend(["--script", script_path, "--options", options, os.path.basename(work_input)])
            timeout = args.family_timeout.get(row.get("family") or "", args.timeout)
            record["timeout_seconds"] = timeout
            emulator_timeout = False
            verification_timeout = False
            with open(stdout_log, "wb") as out_log, open(stderr_log, "wb") as err_log:
                try:
                    popen_options = {}
                    if os.name != "nt":
                        popen_options["start_new_session"] = True
                    process = subprocess.Popen(command, cwd=work_dir, stdout=out_log,
                                               stderr=err_log, **popen_options)
                    try:
                        returncode = process.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        terminate_process_tree(process)
                        emulator_timeout = True
                        returncode = None
                except OSError as exception:
                    status = "failed"
                    error = "cannot run emulator: %s" % exception
                    returncode = None
            after_hash = sha256_file(input_path)
            after_size = os.path.getsize(input_path)
            work_hash = sha256_file(work_input)
            input_changed_reason = None
            if after_hash != before_hash or after_size != before_size:
                input_changed_reason = "corpus input changed during execution"
            elif work_hash != before_hash:
                input_changed_reason = "copied input changed during execution"
            if os.path.isfile(work_output):
                record["output_sha256"] = sha256_file(work_output)
                record["output_size"] = os.path.getsize(work_output)
            if error is None:
                if emulator_timeout:
                    status = "timeout"
                    error = "emulator timeout after %.3f seconds" % timeout
                elif input_changed_reason:
                    status = "input_changed"
                    error = input_changed_reason
                elif returncode != 0:
                    status = "failed"
                    error = "emulator exited with code %d" % returncode
                elif not os.path.isfile(work_output):
                    status = "rejected"
                    error = "rebuilt output was not written"
                else:
                    layout, checks, pe_error = inspect_pe_detailed(work_output)
                    record["checks"] = checks
                    verify_errors = []
                    if pe_error:
                        verify_errors.append(pe_error)
                    if reference_path:
                        checks["reference"]["checked"] = True
                        reference_cached = args.reference_cache.get(reference_path)
                        if reference_cached is None:
                            reference_cached = inspect_pe(reference_path)
                            args.reference_cache[reference_path] = reference_cached
                        reference_layout, reference_error = reference_cached
                        if reference_error:
                            checks["reference"]["ok"] = False
                            checks["reference"]["errors"].append("reference PE: %s" % reference_error)
                            verify_errors.append("reference PE: %s" % reference_error)
                        elif layout is None:
                            checks["reference"]["ok"] = False
                            checks["reference"]["errors"].append("output PE is invalid")
                        else:
                            match, mismatches = compare_reference(layout, reference_layout)
                            record["layout_match"] = match
                            if mismatches:
                                message = "layout mismatch: %s" % ", ".join(mismatches)
                                checks["reference"]["ok"] = False
                                checks["reference"]["errors"].append(message)
                                verify_errors.append(message)
                    if args.verify_command:
                        checks["behavior"]["checked"] = True
                        try:
                            behavior_error = run_verify_command(
                                args, args.verify_command, work_input, work_output,
                                script_path, row.get("family") or "", timeout, work_dir,
                                reference_path)
                        except subprocess.TimeoutExpired:
                            verification_timeout = True
                            behavior_error = "verification timeout after %.3f seconds" % timeout
                        except OSError as exception:
                            behavior_error = "cannot run verification command: %s" % exception
                        if behavior_error:
                            checks["behavior"]["ok"] = False
                            checks["behavior"]["errors"].append(behavior_error)
                            verify_errors.append(behavior_error)
                    if verify_errors:
                        verify_error = "; ".join(verify_errors)
                        if verification_timeout:
                            status = "timeout"
                            error = verify_error
                        else:
                            status = "rejected"
                            error = verify_error
                    else:
                        status = "verified"
    except OSError as exception:
        status = "failed"
        error = str(exception)
    finally:
        if output_path and os.path.isfile(output_path):
            try:
                record["output_sha256"] = sha256_file(output_path)
                record["output_size"] = os.path.getsize(output_path)
            except OSError:
                pass
        record["duration_seconds"] = round(time.monotonic() - started, 4)
        record["status"] = status
        record["error"] = error
        record["timestamp"] = utc_now()
    return record


def parse_family_timeouts(parser, items):
    result = {}
    for item in items:
        if "=" not in item:
            parser.error("--family-timeout expects FAMILY=SECONDS")
        family, seconds = item.rsplit("=", 1)
        try:
            value = float(seconds)
        except ValueError:
            parser.error("--family-timeout has an invalid timeout: %s" % item)
        if not math.isfinite(value) or value <= 0:
            parser.error("--family-timeout must be positive: %s" % item)
        result[family] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Resumable duplicate-aware packer corpus runner")
    parser.add_argument("--corpus", required=True, help="external corpus directory")
    parser.add_argument("--database", "--manifest",
                        help="CSV/TSV/JSON mapping input to script and optional family/options/adapter/reference")
    parser.add_argument("--script", help="default script when no database is given")
    parser.add_argument("--pattern", default="*.exe", help="corpus glob used without a database")
    parser.add_argument("--script-dir", default=DEFAULT_SCRIPT_DIR,
                        help="base directory for relative script paths")
    parser.add_argument("--emulator", default="xxdebug-script", help="xxdebug-script executable")
    parser.add_argument("--results", default="pack_corpus_results.jsonl",
                        help="append-only JSONL result file")
    parser.add_argument("--logs", default="pack_corpus_logs",
                        help="directory for preserved per-attempt logs and outputs")
    parser.add_argument("--summary", help="machine-readable JSON summary path (default: stdout)")
    parser.add_argument("--timeout", type=float, default=180.0, help="global per-input timeout in seconds")
    parser.add_argument("--family-timeout", action="append", default=[], metavar="FAMILY=SECONDS",
                        help="override timeout for one family (repeatable)")
    parser.add_argument("--verify-command",
                        help="external verification command; placeholders {input} {output} {script} {family}")
    parser.add_argument("--retry-failed", action="store_true",
                        help="retry previously failed/timeout/rejected/input_changed/missing rows")
    parser.add_argument("--limit", type=int, default=0,
                        help="run at most this many new unique groups (0 = all)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.limit < 0:
        parser.error("--limit must not be negative")
    args.family_timeout = parse_family_timeouts(parser, args.family_timeout)
    args.reference_cache = {}
    corpus = os.path.abspath(args.corpus)
    if not os.path.isdir(corpus):
        parser.error("--corpus is not a directory")
    if not args.database and not args.script:
        parser.error("--database or --script is required")
    script_dir = os.path.abspath(args.script_dir)
    results_path = os.path.abspath(args.results)
    logs_path = os.path.abspath(args.logs)
    args.logs = logs_path
    excluded = [logs_path]
    rows = (load_database(args.database, corpus, args.script) if args.database
            else discover_corpus(corpus, args.script, args.pattern, excluded))
    seen_rows = set()
    unique_rows = []
    for row in rows:
        adapter_text = row.get("adapter") or "--emul"
        try:
            shlex.split(adapter_text)
        except ValueError as error:
            parser.error("invalid adapter for %s: %s" % (row["input"], error))
        row["_adapter_text"] = adapter_text
        row["adapter"] = adapter_text
        if not os.path.isabs(row["script"]):
            row["script"] = os.path.join(script_dir, row["script"])
        row["script"] = os.path.normpath(os.path.abspath(row["script"]))
        if row.get("reference"):
            row["reference"] = os.path.normpath(os.path.abspath(os.path.join(corpus, row["reference"])))
        identity = row_identity(row)
        if identity in seen_rows:
            continue
        seen_rows.add(identity)
        unique_rows.append(row)
    rows = unique_rows
    os.makedirs(logs_path, exist_ok=True)
    result_parent = os.path.dirname(results_path)
    if result_parent:
        os.makedirs(result_parent, exist_ok=True)
    records = load_records(results_path)
    latest = latest_records(records)
    if os.path.exists(results_path) and os.path.getsize(results_path) > 0:
        with open(results_path, "rb") as check:
            check.seek(-1, os.SEEK_END)
            needs_newline = check.read(1) not in (b"\n", b"\r")
    else:
        needs_newline = False
    result_stream = open(results_path, "a", encoding="utf-8", newline="\n")
    if needs_newline:
        result_stream.write("\n")

    script_hashes = {}
    reference_hashes = {}
    groups = {}
    for row in rows:
        input_path = row["input"] if os.path.isabs(row["input"]) else os.path.join(corpus, row["input"])
        try:
            if not os.path.isfile(input_path):
                digest = "missing:" + row["input"]
            else:
                digest = sha256_file(input_path)
        except OSError as exception:
            digest = "unreadable:" + row["input"] + ":" + str(exception)
        script_path = row["script"]
        if script_path not in script_hashes:
            try:
                script_hashes[script_path] = sha256_file(script_path)
            except OSError:
                script_hashes[script_path] = ""
        reference_path = row.get("reference") or ""
        if reference_path and reference_path not in reference_hashes:
            try:
                reference_hashes[reference_path] = sha256_file(reference_path)
            except OSError:
                reference_hashes[reference_path] = ""
        script_hash = script_hashes[script_path]
        reference_hash = reference_hashes.get(reference_path, "") if reference_path else ""
        group_key = (digest, normalized_script(script_path), row["options"],
                     row["_adapter_text"], normalized_reference(reference_path),
                     script_hash, reference_hash)
        groups.setdefault(group_key, []).append(row)
    ordered_keys = sorted(groups, key=lambda key: min(row["input"] for row in groups[key]))

    started_at = utc_now()
    started_clock = time.monotonic()
    processed = 0
    new_records = 0
    skipped_resumed = 0
    new_record_rows = set()
    try:
        for group_key in ordered_keys:
            if args.limit and processed >= args.limit:
                break
            members = sorted(groups[group_key], key=lambda row: row["input"])
            verified_member = None
            verified_record = None
            for member in members:
                existing = latest.get(row_identity(member))
                if (existing is not None and existing.get("status") == "verified"
                        and existing.get("sha256") == group_key[0]
                        and existing.get("script_sha256") == group_key[5]
                        and existing.get("reference_sha256") == group_key[6]
                        and existing.get("output_sha256")):
                    verified_member = member
                    verified_record = existing
                    break
            if verified_record is not None:
                representative = verified_member
                representative_record = verified_record
                skipped_resumed += 1
            else:
                representative = members[0]
                identity = row_identity(representative)
                existing = latest.get(identity)
                skip_existing = (
                    existing is not None and not args.retry_failed
                    and existing.get("status") in FAILURE_STATUSES
                    and existing.get("script_sha256") == group_key[5]
                    and existing.get("reference_sha256") == group_key[6]
                    and (existing.get("status") == "missing_input"
                         or existing.get("sha256") == group_key[0]))
                if skip_existing:
                    representative_record = existing
                    skipped_resumed += 1
                else:
                    history = [record for record in records
                               if record_identity(record) == identity]
                    script_path = representative["script"]
                    group_dir = group_directory_name(group_key, script_path)
                    attempt = next_attempt_number(logs_path, group_dir, history)
                    representative_record = run_attempt(
                        args, representative, corpus, script_path, group_key, attempt, group_dir)
                    append_record(result_stream, representative_record)
                    records.append(representative_record)
                    latest[identity] = representative_record
                    new_record_rows.add(identity)
                    new_records += 1
                    processed += 1
            rep_input = representative_record.get("input")
            representative_status = representative_record.get("status")
            if representative_status == "verified":
                for duplicate in members:
                    if duplicate is representative:
                        continue
                    duplicate_identity = row_identity(duplicate)
                    existing = latest.get(duplicate_identity)
                    output_hash = representative_record.get("output_sha256")
                    if (existing is not None and existing.get("status") == "duplicate"
                            and existing.get("duplicate_of") == rep_input
                            and existing.get("output_sha256") == output_hash
                            and existing.get("script_sha256") == group_key[5]
                            and existing.get("reference_sha256") == group_key[6]):
                        skipped_resumed += 1
                        continue
                    duplicate_record = {
                        "input": duplicate["input"],
                        "family": duplicate.get("family") or "",
                        "script": duplicate["script"],
                        "options": duplicate.get("options") or "",
                        "adapter": duplicate["_adapter_text"],
                        "adapter_text": duplicate["_adapter_text"],
                        "reference": duplicate.get("reference") or "",
                        "sha256": group_key[0],
                        "script_sha256": group_key[5],
                        "reference_sha256": group_key[6],
                        "status": "duplicate",
                        "duplicate_of": rep_input,
                        "representative_status": "verified",
                        "output_sha256": output_hash,
                        "output_size": representative_record.get("output_size"),
                        "layout_match": representative_record.get("layout_match"),
                        "checks": representative_record.get("checks"),
                        "duration_seconds": 0.0,
                        "timestamp": utc_now(),
                    }
                    for key in ("attempt", "work_dir", "stdout_log", "stderr_log"):
                        if key in representative_record:
                            duplicate_record["representative_" + key] = representative_record[key]
                    append_record(result_stream, duplicate_record)
                    records.append(duplicate_record)
                    latest[duplicate_identity] = duplicate_record
                    new_record_rows.add(duplicate_identity)
                    new_records += 1
            else:
                for duplicate in members:
                    if duplicate is representative:
                        continue
                    duplicate_identity = row_identity(duplicate)
                    existing = latest.get(duplicate_identity)
                    if (existing is not None and existing.get("status") == "duplicate_unverified"
                            and existing.get("duplicate_of") == rep_input
                            and existing.get("representative_status") == representative_status
                            and existing.get("script_sha256") == group_key[5]
                            and existing.get("reference_sha256") == group_key[6]):
                        skipped_resumed += 1
                        continue
                    duplicate_record = {
                        "input": duplicate["input"],
                        "family": duplicate.get("family") or "",
                        "script": duplicate["script"],
                        "options": duplicate.get("options") or "",
                        "adapter": duplicate["_adapter_text"],
                        "adapter_text": duplicate["_adapter_text"],
                        "reference": duplicate.get("reference") or "",
                        "sha256": group_key[0],
                        "script_sha256": group_key[5],
                        "reference_sha256": group_key[6],
                        "status": "duplicate_unverified",
                        "duplicate_of": rep_input,
                        "representative_status": representative_status,
                        "checks": representative_record.get("checks"),
                        "duration_seconds": 0.0,
                        "timestamp": utc_now(),
                    }
                    append_record(result_stream, duplicate_record)
                    records.append(duplicate_record)
                    latest[duplicate_identity] = duplicate_record
                    new_record_rows.add(duplicate_identity)
                    new_records += 1
    finally:
        result_stream.close()

    status_counts = {}
    family_counts = {}
    exact_matches = 0
    unique_verified = 0
    duplicates = 0
    failures = 0
    timeouts = 0
    pending = 0
    reference_checked = 0
    reference_matches = 0
    check_summary = {name: {"checked": 0, "failed": 0} for name in CHECK_NAMES}
    latest_out = []
    for row in rows:
        identity = row_identity(row)
        record = latest.get(identity)
        family = row.get("family") or ""
        family_summary = family_counts.setdefault(family, {"rows": 0, "status_counts": {},
                                                          "exact_matches": 0, "failures": 0})
        family_summary["rows"] += 1
        if record is None:
            pending += 1
            continue
        status = record.get("status", "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
        family_summary["status_counts"][status] = family_summary["status_counts"].get(status, 0) + 1
        if status in SUCCESS_STATUSES:
            exact_matches += 1
            family_summary["exact_matches"] += 1
            if status == "verified":
                unique_verified += 1
            else:
                duplicates += 1
        else:
            failures += 1
            family_summary["failures"] += 1
            if status == "timeout":
                timeouts += 1
        if record.get("layout_match") is not None:
            reference_checked += 1
            if record.get("layout_match") is True or (
                    isinstance(record.get("layout_match"), dict)
                    and all(record["layout_match"].values())):
                reference_matches += 1
        for name, check in (record.get("checks") or {}).items():
            stats = check_summary.setdefault(name, {"checked": 0, "failed": 0})
            if check.get("checked"):
                stats["checked"] += 1
                if not check.get("ok"):
                    stats["failed"] += 1
        latest_out.append(record)
    summary = {
        "schema": SCHEMA,
        "started_at": started_at,
        "finished_at": utc_now(),
        "elapsed_seconds": round(time.monotonic() - started_clock, 3),
        "corpus": corpus,
        "database": os.path.abspath(args.database) if args.database else None,
        "default_script": (os.path.normpath(os.path.abspath(
            args.script if os.path.isabs(args.script) else os.path.join(script_dir, args.script)))
            if args.script else None),
        "script_dir": script_dir,
        "emulator": args.emulator,
        "results": results_path,
        "logs": logs_path,
        "timeout_seconds": args.timeout,
        "family_timeout_seconds": dict(sorted(args.family_timeout.items())),
        "rows": len(rows),
        "unique_groups": len(groups),
        "new_attempts": processed,
        "new_records": new_records,
        "skipped_resumed": skipped_resumed,
        "attempts": len(records),
        "pending": pending,
        "exact_matches": exact_matches,
        "unique_verified": unique_verified,
        "duplicates": duplicates,
        "failures": failures,
        "timeouts": timeouts,
        "reference_checked": reference_checked,
        "reference_matches": reference_matches,
        "check_summary": check_summary,
        "status_counts": status_counts,
        "families": {key: family_counts[key] for key in sorted(family_counts)},
        "latest": sorted(latest_out, key=lambda item: (item.get("input", ""),
                                                       normalized_script(item.get("script", "")),
                                                       item.get("options", ""))),
    }
    text = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.summary:
        summary_path = os.path.abspath(args.summary)
        parent = os.path.dirname(summary_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(summary_path, "w", encoding="utf-8") as stream:
            stream.write(text)
    else:
        sys.stdout.write(text)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
