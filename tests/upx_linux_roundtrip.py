#!/usr/bin/env python3
"""Unpack real UPX static Linux ELF32/64, compare PT_LOADs and execute afresh."""
import argparse
import errno
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_linux_fixtures import ELF, generate, native_run
from make_upx_fixtures import external_output


ADAPTER_FLAGS = {"direct": "--emul", "debugger": "--debug-emul", "native": "--native"}


def run(command, cwd, success=True):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            text=True, timeout=120)
    if success and result.returncode:
        raise AssertionError("command failed (%d): %s\n%s%s" %
                             (result.returncode, command, result.stdout, result.stderr))
    if not success and result.returncode == 0:
        raise AssertionError("negative control unexpectedly succeeded: " + str(command))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def packed_file_offset(data, address):
    """Map an actual stub instruction, tolerating UPX's page-rounded p_filesz."""
    is64 = data[4] == 2
    if is64:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        entry_size, count = struct.unpack_from("<HH", data, 54)
    else:
        phoff = struct.unpack_from("<I", data, 28)[0]
        entry_size, count = struct.unpack_from("<HH", data, 42)
    for index in range(count):
        offset = phoff + index * entry_size
        if is64:
            kind, flags, raw, vaddr, paddr, filesz, memsz, alignment = struct.unpack_from("<II6Q", data, offset)
        else:
            kind, raw, vaddr, paddr, filesz, memsz, flags, alignment = struct.unpack_from("<8I", data, offset)
        if kind == 1 and vaddr <= address < vaddr + filesz:
            mapped = raw + address - vaddr
            if mapped < len(data):
                return mapped
    raise AssertionError("UPX stub instruction has no file-backed PT_LOAD address")


def early_exit_image(packed, destination):
    data = bytearray(Path(packed).read_bytes())
    is64 = data[4] == 2
    entry = struct.unpack_from("<Q" if is64 else "<I", data, 24)[0]
    raw_entry = packed_file_offset(data, entry)
    prefix = b"\x50\x52\xe8" if is64 else b"\x50\xe8"
    if data[raw_entry:raw_entry + len(prefix)] != prefix:
        raise AssertionError("early-exit negative requires the real UPX initial push/call prefix")
    call = len(prefix) - 1
    displacement = struct.unpack_from("<i", data, raw_entry + call + 1)[0]
    target = entry + call + 5 + displacement
    raw_target = packed_file_offset(data, target)
    code = b"\x31\xff\xb8\x3c\0\0\0\x0f\x05" if is64 else b"\x31\xdb\xb8\x01\0\0\0\xcd\x80"
    if raw_target + len(code) > len(data):
        raise AssertionError("UPX initial call target is truncated")
    markers = [offset for offset in range(len(data)) if data[offset:offset + 4] == b"UPX!"]
    if not markers:
        raise AssertionError("early-exit negative must retain a real UPX marker")
    prefix_before = bytes(data[raw_entry:raw_entry + call + 5])
    data[raw_target:raw_target + len(code)] = code
    if bytes(data[raw_entry:raw_entry + call + 5]) != prefix_before or any(data[offset:offset + 4] != b"UPX!" for offset in markers):
        raise AssertionError("early-exit patch changed the entry prefix or UPX marker")
    destination.write_bytes(data)
    destination.chmod(destination.stat().st_mode | 0o100)
    native = {"skipped": "native execution requires a Linux host"}
    if sys.platform.startswith("linux"):
        try:
            result = subprocess.run([str(destination)], capture_output=True, timeout=10)
        except OSError as error:
            if error.errno not in (errno.ENOEXEC, errno.ENOSYS):
                raise
            native = {"skipped": "host does not execute this ELF architecture", "errno": error.errno}
        else:
            if result.returncode != 0 or result.stdout or result.stderr:
                raise AssertionError("early-exit fixture must naturally exit 0 without output")
            native = dict(returncode=0, stdout="", stderr="")
    return dict(entry=entry, patched_call_target=target, patched_file_offset=raw_target,
                patch_hex=code.hex(), retained_upx_markers=markers, native_exit=native)


def script_negative(cli, flag, sample, image, directory, diagnostic):
    directory.mkdir(parents=True, exist_ok=True)
    output = directory / "unpacked.elf"
    output.unlink(missing_ok=True)
    result = run([cli, flag, "--capture", "--script", sample, image], directory, False)
    if diagnostic not in result["stderr"].lower():
        raise AssertionError("script negative did not report %r: %s" % (diagnostic, result["stderr"]))
    if output.exists() or "wrote unpacked.elf" in (result["stdout"] + result["stderr"]).lower():
        raise AssertionError("failed Linux unpack claimed or saved a successful rebuild")
    return result


def helper_command(helper, image, fixture):
    return [helper, image, hex(fixture["base"]), hex(fixture["entry"]),
            str(fixture["pointer_width"]), hex(fixture["bss_address"]),
            str(fixture["bss_size"]), hex(fixture["after_bss_write"])]


def compare_elf(original, rebuilt):
    if rebuilt.type != 2 or rebuilt.machine != original.machine or rebuilt.width != original.width:
        raise AssertionError("rebuilt ELF is not the original static ET_EXEC architecture")
    if rebuilt.entry != original.entry:
        raise AssertionError("rebuilt ELF original entry point mismatch")
    if any(program["type"] in (2, 3) for program in rebuilt.programs):
        raise AssertionError("static ELF rebuild introduced PT_DYNAMIC/PT_INTERP")
    if rebuilt.programs != original.programs:
        raise AssertionError("ELF program-header geometry/flags/BSS changed:\nexpected=%s\nactual=%s" %
                             (original.programs, rebuilt.programs))
    # The memory rebuild strips the unmapped section table and clears the
    # reserved EI_PAD bytes where UPX can leave its syscall escape hatch.
    # Compare every PT_LOAD byte after exactly those documented header
    # transformations. Preserve EI_OSABI and EI_ABIVERSION, and include
    # e_shentsize (which can remain nonzero even for sectionless inputs).
    section_fields = ((32, 4), (46, 6)) if original.width == 4 else ((40, 8), (58, 6))
    canonical_fields = ((9, 7),) + section_fields
    for offset, size in canonical_fields:
        if rebuilt.at(offset, size) != b"\0" * size:
            raise AssertionError("rebuilt ELF retains reserved padding or stripped section-table metadata")
    hashes = []
    for segment in original.loads:
        expected = bytearray(original.at(segment["offset"], segment["filesz"]))
        for offset, size in canonical_fields:
            relative = offset - segment["offset"]
            if 0 <= relative and relative + size <= len(expected):
                expected[relative:relative + size] = b"\0" * size
        actual = rebuilt.read_virtual(segment["vaddr"], segment["filesz"])
        if actual != expected:
            first = next(index for index, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1])
            raise AssertionError("PT_LOAD bytes differ at virtual address %#x" % (segment["vaddr"] + first))
        hashes.append(dict(vaddr=segment["vaddr"], filesz=segment["filesz"],
                           memsz=segment["memsz"], flags=segment["flags"],
                           sha256=hashlib.sha256(actual).hexdigest()))
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--upx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapters", nargs="+", choices=("direct", "debugger", "native"),
                        default=("direct", "debugger"))
    parser.add_argument("--methods", nargs="+", choices=("nrv", "lzma"), default=("nrv", "lzma"))
    args = parser.parse_args()
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    cli, helper, sample = args.cli.resolve(), args.debugger_helper.resolve(), args.sample.resolve()
    manifest = generate(output / "fixtures", args.upx.resolve(), args.methods)
    report = {"sample": str(sample), "sample_sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
              "fixtures": manifest, "cases": [], "negative_controls": []}
    for fixture in manifest["cases"]:
        original_path = Path(fixture["original"])
        original = ELF(original_path.read_bytes())
        original_debugger = run(helper_command(helper, original_path, fixture), output)
        for variant in fixture["packed_variants"]:
            negative_directory = output / ("%s-%s-negative-inputs" % (fixture["architecture"], variant["method"]))
            negative_directory.mkdir(parents=True, exist_ok=True)
            early_path = negative_directory / "upx-early-exit.elf"
            early_metadata = early_exit_image(variant["packed"], early_path)
            for adapter in args.adapters:
                directory = output / ("%s-%s-%s" % (fixture["architecture"], variant["method"], adapter))
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt_path = directory / "unpacked.elf"
                rebuilt_path.unlink(missing_ok=True)
                flag = ADAPTER_FLAGS[adapter]
                unpack = run([cli, flag, "--capture", "--script", sample, variant["packed"]], directory)
                if not rebuilt_path.is_file():
                    raise AssertionError("Linux unpack script did not save " + str(rebuilt_path))
                rebuilt = ELF(rebuilt_path.read_bytes())
                hashes = compare_elf(original, rebuilt)
                debugger = run(helper_command(helper, rebuilt_path, fixture), directory)
                native = native_run(rebuilt_path)
                report["cases"].append(dict(architecture=fixture["architecture"], method=variant["method"],
                    adapter=adapter, original=str(original_path), rebuilt=str(rebuilt_path),
                    entry=rebuilt.entry, program_headers=rebuilt.programs, load_hashes=hashes,
                    unpack=unpack, original_debugger=original_debugger,
                    rebuilt_debugger=debugger, native_rebuilt=native))
                negative = script_negative(cli, flag, sample, early_path,
                    output / ("%s-%s-%s-early-exit" % (fixture["architecture"], variant["method"], adapter)),
                    "exited before")
                report["negative_controls"].append(dict(kind="packed-target-exits-before-rebuild",
                    architecture=fixture["architecture"], method=variant["method"], adapter=adapter,
                    image=str(early_path), patch=early_metadata, execution=negative))
        # Guard failures happen before execution: an unpacked file, PIE, and
        # an unsupported ELF machine must never be mistaken for unpack success.
        guard_directory = output / (fixture["architecture"] + "-guard-inputs")
        guard_directory.mkdir(parents=True, exist_ok=True)
        source = Path(fixture["packed_variants"][0]["packed"]).read_bytes()
        pie = bytearray(source)
        struct.pack_into("<H", pie, 16, 3)  # ET_DYN, retaining the real UPX marker/stub.
        pie_path = guard_directory / "unsupported-pie.elf"
        pie_path.write_bytes(pie)
        unsupported = bytearray(source)
        struct.pack_into("<H", unsupported, 18, 243)  # EM_RISCV, unsupported by this script.
        unsupported_path = guard_directory / "unsupported-machine.elf"
        unsupported_path.write_bytes(unsupported)
        guards = (("not-packed", original_path, "upx"),
                  ("unsupported-pie", pie_path, "et_exec"),
                  ("unsupported-machine", unsupported_path, "unsupported linux elf machine"))
        for adapter in args.adapters:
            for kind, image, diagnostic in guards:
                negative = script_negative(cli, ADAPTER_FLAGS[adapter], sample, image,
                    output / ("%s-%s-%s" % (fixture["architecture"], adapter, kind)), diagnostic)
                report["negative_controls"].append(dict(kind=kind, architecture=fixture["architecture"],
                    adapter=adapter, image=str(image), execution=negative))
    report["passed"] = True
    report_path = output / "linux-roundtrip-results.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: real UPX i386/AMD64 %s through %s; exact PT_LOAD bytes/OEP/flags/BSS; fresh debugger and native execution" %
          (", ".join(args.methods), ", ".join(args.adapters)))
    print("Evidence: " + str(report_path))


if __name__ == "__main__":
    main()
