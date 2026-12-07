#!/usr/bin/env python3
"""Verify typed script options change rebuilt PE32/PE64 files and execution."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_fixtures import PE, align, external_output, generate
from upx_roundtrip import helper_command, tuple_list


def run(command, directory, expected_success=True):
    result = subprocess.run(list(map(str, command)), cwd=directory, capture_output=True,
                            text=True, timeout=90)
    if (result.returncode == 0) != expected_success:
        raise AssertionError("unexpected command result (%d): %s\n%s%s" %
                             (result.returncode, command, result.stdout, result.stderr))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def raw_end(pe):
    return max([pe.header_size] + [section["raw"] + section["raw_size"]
                                  for section in pe.sections if section["raw_size"]])


def input_with_overlay(path, output, bits):
    pe = PE(path.read_bytes())
    start = raw_end(pe)
    marker = ("XXDEBUGSCRIPT_OPTIONS_OVERLAY_PE%d\n" % bits).encode() + b"\x00\xff"
    certificate = struct.pack("<IHH", align(8 + len(marker), 8), 0x200, 2) + marker
    certificate += bytes(align(len(certificate), 8) - len(certificate))
    certificate_offset = align(len(pe.data), 8)
    pe.data.extend(bytes(certificate_offset - len(pe.data)) + certificate)
    # A syntactic certificate record is sufficient to test removal of the
    # stale security file offset; this test does not claim a valid signature.
    struct.pack_into("<II", pe.data, pe.directory + 32, certificate_offset, len(certificate))
    if pe.width == 8:
        struct.pack_into("<H", pe.data, pe.opt + 70, pe.u16(pe.opt + 70) | 0x60)
    output.write_bytes(pe.data)
    return bytes(pe.data[start:]), marker, pe.u16(pe.opt + 70)


def verify_file(path, original, overlay, marker, add_relocs, add_overlay, dll_flags):
    pe = PE(path.read_bytes())
    if pe.base != original.base or pe.entry != original.entry:
        raise AssertionError("options changed the rebuilt base or original entry")
    expected = tuple_list(original) if add_relocs else []
    if tuple_list(pe) != expected:
        raise AssertionError("ADD_RELOCS did not select the expected relocation table")
    if bool(pe.u16(pe.nt + 22) & 1) == add_relocs:
        raise AssertionError("RELOCS_STRIPPED disagrees with ADD_RELOCS")
    expected_dll = dll_flags if add_relocs else dll_flags & ~0x60
    if pe.u16(pe.opt + 70) != expected_dll:
        raise AssertionError("DYNAMIC_BASE/HIGH_ENTROPY_VA flags disagree with ADD_RELOCS")
    if pe.at(pe.directory + 32, 8) != bytes(8):
        raise AssertionError("rebuilt security directory retains a stale certificate file offset")
    actual_overlay = bytes(pe.data[raw_end(pe):])
    if actual_overlay != (overlay if add_overlay else b""):
        raise AssertionError("ADD_OVERLAY did not preserve exactly the packed-input overlay")
    if not add_overlay and marker in pe.data:
        raise AssertionError("disabled overlay marker unexpectedly remains in the file")
    return dict(image=str(path), size=len(pe.data), relocation_count=len(expected),
                overlay_size=len(actual_overlay), dll_characteristics=pe.u16(pe.opt + 70))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--upx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapters", nargs="+", choices=("direct", "debugger"),
                        default=("direct", "debugger"))
    args = parser.parse_args()
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    cli, helper, sample = args.cli.resolve(), args.debugger_helper.resolve(), args.sample.resolve()
    manifest = generate(args.fixtures, output / "fixtures", args.upx.resolve())
    report = dict(sample=str(sample), sample_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
                  fixtures=manifest, cases=[], negative_controls=[])
    modes = (("defaults", None, "unpacked.exe", True, False),
             ("overlay", 'OUTFILE="custom output;overlay.exe";ADD_OVERLAY=true',
              "custom output;overlay.exe", True, True),
             ("stripped", 'OUTFILE="stripped.exe";ADD_RELOCS=false',
              "stripped.exe", False, False),
             ("combined", 'OUTFILE="stripped overlay.exe";ADD_RELOCS=false;ADD_OVERLAY=true',
              "stripped overlay.exe", False, True))
    for fixture in manifest["cases"]:
        original = PE(Path(fixture["original"]).read_bytes())
        source = output / ("pe%d-input-overlay.exe" % fixture["bits"])
        overlay, marker, dll_flags = input_with_overlay(Path(fixture["packed"]), source, fixture["bits"])
        for adapter in args.adapters:
            flag = "--emul" if adapter == "direct" else "--debug-emul"
            for label, options, name, add_relocs, add_overlay in modes:
                directory = output / ("pe%d-%s-%s" % (fixture["bits"], adapter, label))
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt = directory / name
                rebuilt.unlink(missing_ok=True)
                command = [cli, flag, "--capture", "--script", sample]
                if options is not None:
                    command += ["--options", options]
                unpack = run(command + [source], directory)
                if not rebuilt.is_file() or (name != "unpacked.exe" and (directory / "unpacked.exe").exists()):
                    raise AssertionError("OUTFILE/default did not select the output pathname")
                checked = verify_file(rebuilt, original, overlay, marker, add_relocs, add_overlay, dll_flags)
                # Relocation-disabled output is intentionally tested only at its
                # declared base. Its consumed pointers must still execute there.
                execution = run(helper_command(helper, rebuilt, original, original.base), directory)
                report["cases"].append(dict(bits=fixture["bits"], adapter=adapter, mode=label,
                    options=options, unpack=unpack, rebuilt=checked, execution=execution))
            for key, value in (("ADD_RELOCS", '"false"'), ("ADD_OVERLAY", "1")):
                directory = output / ("pe%d-%s-invalid-%s" % (fixture["bits"], adapter, key.lower()))
                directory.mkdir(parents=True, exist_ok=True)
                rejected = directory / "rejected.exe"
                rejected.unlink(missing_ok=True)
                options = 'OUTFILE="rejected.exe";%s=%s' % (key, value)
                failure = run([cli, flag, "--script", sample, "--options", options, source], directory, False)
                if rejected.exists() or key not in failure["stderr"]:
                    raise AssertionError("invalid boolean option was not rejected before output")
                report["negative_controls"].append(dict(bits=fixture["bits"], adapter=adapter,
                    option=key, execution=failure))
    report["passed"] = True
    evidence = output / "options-results.json"
    evidence.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: %d PE option/output/execution cases; %d wrong-type rejections" %
          (len(report["cases"]), len(report["negative_controls"])))
    print("Evidence: " + str(evidence))


if __name__ == "__main__":
    main()
