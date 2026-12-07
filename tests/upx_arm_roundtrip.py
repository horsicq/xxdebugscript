#!/usr/bin/env python3
"""Verify real UPX ARM32 WinCE/ARM64 Windows unpack, relocations and execution."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_arm_fixtures import generate
from make_upx_fixtures import PE, external_output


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


def relocation_list(pe):
    return [(entry["type"], entry["rva"]) for entry in pe.relocations()]


def load_bases(base):
    # WinCE's conventional 0x10000 base cannot subtract 1 MiB.
    if base < 0x100000:
        return [base, base + 0x100000, base + 0x200000]
    return [base, base + 0x100000, base - 0x100000]


def helper_command(helper, image, original, base, pointer_checks=True):
    mask = (1 << (original.width * 8)) - 1
    mode = 0x101 if original.width == 4 else 0x1040  # Public xxdebug ARM modes.
    command = [helper, image, hex(base), hex(original.entry), str(original.width), hex(mode)]
    if pointer_checks:
        for entry in original.relocations():
            expected = (entry["value"] + base - original.base) & mask
            command.append("%s:%s" % (hex(entry["rva"]), hex(expected)))
    return command


def check_rebuilt(original, path, unpack_base):
    rebuilt = PE(path.read_bytes())
    expected, actual = relocation_list(original), relocation_list(rebuilt)
    if len(expected) != 5 or actual != expected:
        raise AssertionError("complete ARM relocation mismatch for %s:\nexpected=%s\nactual=%s" %
                             (path, expected, actual))
    if rebuilt.base != unpack_base or rebuilt.entry != original.entry:
        raise AssertionError("rebuilt ARM image base or original entry mismatch")
    if rebuilt.u16(rebuilt.nt + 4) != original.u16(original.nt + 4):
        raise AssertionError("rebuilt machine changed")
    if rebuilt.u16(rebuilt.opt + 68) != original.u16(original.opt + 68):
        raise AssertionError("rebuilt Windows/WinCE subsystem changed")
    if rebuilt.u16(rebuilt.nt + 22) & 1:
        raise AssertionError("rebuilt relocations are marked stripped")
    if not rebuilt.u16(rebuilt.opt + 70) & 0x40:
        raise AssertionError("rebuilt image lost DYNAMIC_BASE")
    return rebuilt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--upx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapters", nargs="+", choices=("direct", "debugger"),
                        default=("direct", "debugger"))
    parser.add_argument("--old-upx", type=Path,
                        help="optional pre-ARM64 UPX binary for an explicit version-specific negative control")
    args = parser.parse_args()
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    cli, helper, sample = args.cli.resolve(), args.debugger_helper.resolve(), args.sample.resolve()
    manifest = generate(output / "fixtures", args.upx.resolve(),
                        old_upx=args.old_upx.resolve() if args.old_upx else None)
    report = {"sample": str(sample), "sample_sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
              "fixtures": manifest, "cases": [], "negative_controls": []}
    for fixture in manifest["cases"]:
        original_path, packed_path = Path(fixture["original"]), Path(fixture["packed"])
        original = PE(original_path.read_bytes())
        if len(original.relocations()) != 5:
            raise AssertionError("ARM fixture must contain five consumed relocation sites")
        original_runs = [run(helper_command(helper, original_path, original, base), output)
                         for base in load_bases(original.base)]
        fault_directory = output / (fixture["architecture"] + "-engine-fault")
        fault_directory.mkdir(parents=True, exist_ok=True)
        fault_image = fault_directory / "undefined-entry.exe"
        fault_bytes = bytearray(original.data)
        undefined_instruction = 0xE7F000F0 if fixture["architecture"] == "arm32" else 0x00000000
        struct.pack_into("<I", fault_bytes, original.raw(original.entry, 4), undefined_instruction)
        fault_image.write_bytes(fault_bytes)
        fault_driver = fault_directory / "fault.ds"
        fault_driver.write_text("function init() { DEBUGGER.create(ready); }\nfunction ready() {}\n")
        for adapter in args.adapters:
            flag = "--emul" if adapter == "direct" else "--debug-emul"
            for unpack_base in (original.base, original.base + 0x200000):
                label = "preferred" if unpack_base == original.base else "rebased"
                directory = output / ("%s-%s-%s" % (fixture["architecture"], adapter, label))
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt_path = directory / "unpacked.exe"
                rebuilt_path.unlink(missing_ok=True)
                unpack = run([cli, flag, "--image-base", hex(unpack_base), "--capture",
                              "--script", sample, packed_path], directory)
                if not rebuilt_path.is_file():
                    raise AssertionError("ARM unpack did not save " + str(rebuilt_path))
                rebuilt = check_rebuilt(original, rebuilt_path, unpack_base)
                runs = [run(helper_command(helper, rebuilt_path, original, base), directory)
                        for base in load_bases(unpack_base)]
                report["cases"].append(dict(architecture=fixture["architecture"], adapter=adapter,
                    unpack_base=unpack_base, rebuilt_image_base=rebuilt.base,
                    original=str(original_path), rebuilt=str(rebuilt_path),
                    expected_relocations=relocation_list(original), actual_relocations=relocation_list(rebuilt),
                    unpack=unpack, original_runs=original_runs, rebuilt_runs=runs))
                if unpack_base == original.base:
                    # The payload dereferences this relocated .data pointer to
                    # obtain its message. Keep four valid fixups and run the
                    # corrupted image without entry-value prechecks: actual
                    # execution must fail the output/exit oracle.
                    bad = PE(rebuilt_path.read_bytes())
                    selected = next(entry for entry in bad.relocations() if entry["rva"] == 0x3000)
                    struct.pack_into("<H", bad.data, selected["entry_offset"], selected["rva"] & 0xFFF)
                    broken_path = directory / "missing-consumed-fixup.exe"
                    broken_path.write_bytes(bad.data)
                    negative = run(helper_command(helper, broken_path, original, unpack_base + 0x100000, False),
                                   directory, False)
                    report["negative_controls"].append(dict(kind="missing-consumed-relocation",
                        architecture=fixture["architecture"], adapter=adapter,
                        missing_rva=selected["rva"], image=str(broken_path), execution=negative))
            # Bypass the UPX script and its architecture/packer guards. This
            # must reach an actual undefined instruction in the guest engine,
            # and the generic script driver must propagate that fault as an
            # error rather than reporting a successful stop with exit code 0.
            negative = run([cli, flag, "--capture", "--script", fault_driver, fault_image],
                           fault_directory, False)
            if "target exception" not in negative["stderr"].lower():
                raise AssertionError("guest engine fault must surface as a target-exception script error: " +
                                     negative["stderr"])
            report["negative_controls"].append(dict(kind="engine-exception-is-error",
                architecture=fixture["architecture"], adapter=adapter,
                undefined_instruction=hex(undefined_instruction), image=str(fault_image),
                driver=str(fault_driver), execution=negative))
        if "old_upx_arm64_attempt" in fixture:
            attempt = fixture["old_upx_arm64_attempt"]
            if attempt["returncode"] == 0:
                raise AssertionError("the explicitly supplied older UPX unexpectedly supports ARM64")
            report["negative_controls"].append(dict(kind="older-upx-arm64-rejection", execution=attempt))
    # x86 is a supported family in the unified script. Use a genuinely
    # unsupported PE64 machine instead: ARM64EC must be rejected by the
    # script's file-inspection guard before an engine launch is attempted.
    machine_source = next(case for case in manifest["cases"] if case["architecture"] == "arm64")
    unsupported = PE(Path(machine_source["original"]).read_bytes())
    struct.pack_into("<H", unsupported.data, unsupported.nt + 4, 0xA641)
    machine_directory = output / "unsupported-machine"
    machine_directory.mkdir(parents=True, exist_ok=True)
    unsupported_path = machine_directory / "unsupported-arm64ec.exe"
    unsupported_path.write_bytes(unsupported.data)
    for adapter in args.adapters:
        directory = output / ("unsupported-machine-" + adapter)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "unpacked.exe").unlink(missing_ok=True)
        flag = "--emul" if adapter == "direct" else "--debug-emul"
        negative = run([cli, flag, "--script", sample, unsupported_path], directory, False)
        diagnostic = (negative["stdout"] + negative["stderr"]).lower()
        if "unsupported" not in diagnostic or "machine" not in diagnostic:
            raise AssertionError("unsupported-machine rejection must identify the PE machine guard")
        if (directory / "unpacked.exe").exists():
            raise AssertionError("unsupported-machine script wrote an executable")
        report["negative_controls"].append(dict(kind="unsupported-machine-script-guard",
            adapter=adapter, machine=0xA641, image=str(unsupported_path), execution=negative))
    report["passed"] = True
    report_path = output / "arm-roundtrip-results.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: real UPX ARM32/ARM64; exact five fixups; preferred/rebased unpack through %s; independent ARM debugger execution at three bases; consumed-fixup negatives" %
          ", ".join(args.adapters))
    print("Evidence: " + str(report_path))


if __name__ == "__main__":
    main()
