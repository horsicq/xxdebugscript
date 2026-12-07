#!/usr/bin/env python3
"""Unpack PE32/PE64 through both script adapters, then debug at three bases."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_fixtures import PE, external_output, generate


def run(command, cwd, expected_success=True):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            text=True, timeout=90)
    if expected_success and result.returncode:
        raise AssertionError("command failed (%d): %s\n%s%s" %
                             (result.returncode, command, result.stdout, result.stderr))
    if not expected_success and result.returncode == 0:
        raise AssertionError("missing consumed relocation unexpectedly executed successfully")
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def tuple_list(pe):
    return [(entry["type"], entry["rva"]) for entry in pe.relocations()]


def helper_command(helper, image, original, base, pointer_checks=True):
    mask = (1 << (original.width * 8)) - 1
    delta = base - original.base
    command = [helper, image, hex(base), hex(original.entry), str(original.width)]
    if pointer_checks:
        for entry in original.relocations():
            command.append("%s:%s" % (hex(entry["rva"]), hex((entry["value"] + delta) & mask)))
    return command


def check_rebuilt(original, path, expected_base=None):
    rebuilt = PE(path.read_bytes())
    expected, actual = tuple_list(original), tuple_list(rebuilt)
    if actual != expected:
        raise AssertionError("complete relocation-list mismatch for %s:\nexpected=%s\nactual=%s" %
                             (path, expected, actual))
    if not expected:
        raise AssertionError("relocation test must not be vacuous")
    if expected_base is None:
        expected_base = original.base
    if rebuilt.base != expected_base or rebuilt.entry != original.entry:
        raise AssertionError("rebuilt image base does not match the unpack load base, or original entry changed")
    if rebuilt.u16(rebuilt.nt + 22) & 1:
        raise AssertionError("rebuilt relocations are marked stripped")
    if not (rebuilt.u16(rebuilt.opt + 70) & 0x40):
        raise AssertionError("rebuilt image lost DYNAMIC_BASE")
    return rebuilt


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
    manifest = generate(args.fixtures, output / "fixtures", args.upx.resolve())
    cli, helper, sample = args.cli.resolve(), args.debugger_helper.resolve(), args.sample.resolve()
    report = {"sample": str(sample), "sample_sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
              "fixtures": manifest, "cases": [], "negative_controls": []}
    for fixture in manifest["cases"]:
        original_path, packed_path = Path(fixture["original"]), Path(fixture["packed"])
        original = PE(original_path.read_bytes())
        original_bases = [original.base, original.base + 0x100000, original.base - 0x100000]
        original_runs = [run(helper_command(helper, original_path, original, base), output) for base in original_bases]
        for adapter in args.adapters:
            for unpack_base in (original.base, original.base + 0x200000):
                label = "preferred" if unpack_base == original.base else "rebased"
                directory = output / ("pe%d-%s-%s" % (fixture["bits"], adapter, label))
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt_path = directory / "unpacked.exe"
                rebuilt_path.unlink(missing_ok=True)
                flag = "--emul" if adapter == "direct" else "--debug-emul"
                unpack = run([cli, flag, "--image-base", hex(unpack_base), "--capture",
                              "--script", sample, packed_path], directory)
                if not rebuilt_path.is_file():
                    raise AssertionError("unpack script did not save %s" % rebuilt_path)
                rebuilt = check_rebuilt(original, rebuilt_path, unpack_base)
                bases = [unpack_base, unpack_base + 0x100000, unpack_base - 0x100000]
                runs = [run(helper_command(helper, rebuilt_path, original, base), directory) for base in bases]
                report["cases"].append(dict(bits=fixture["bits"], adapter=adapter,
                    unpack_base=unpack_base, rebuilt_image_base=rebuilt.base,
                    original=str(original_path), rebuilt=str(rebuilt_path),
                    expected_relocations=tuple_list(original), actual_relocations=tuple_list(rebuilt),
                    unpack=unpack, original_runs=original_runs, rebuilt_runs=runs))
                if fixture["bits"] == 64 and unpack_base == original.base:
                    # Clear one genuinely consumed pointer fixup. Leave a valid
                    # relocation block and another DIR64, so rejection cannot be
                    # attributed merely to an absent directory or stripped flag.
                    bad = PE(rebuilt_path.read_bytes())
                    selected = next(entry for entry in bad.relocations() if entry["rva"] == 0x2040)
                    struct.pack_into("<H", bad.data, selected["entry_offset"], selected["rva"] & 0xFFF)
                    broken_path = directory / "missing-consumed-fixup.exe"
                    broken_path.write_bytes(bad.data)
                    # Omit pointer-value assertions here: the program itself must
                    # consume the bad pointer and fail its exact output/exit check.
                    negative = run(helper_command(helper, broken_path, original, bases[1], False), directory, False)
                    report["negative_controls"].append(dict(adapter=adapter, image=str(broken_path),
                        missing_rva=selected["rva"], execution=negative))
    report["passed"] = True
    (output / "roundtrip-results.json").write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: complete PE32/PE64 relocations through %s; preferred/rebased unpack; rebuilt xxdebug execution at unpack base and +/-0x100000; consumed-fixup negative controls" %
          ", ".join(args.adapters))
    print("Evidence: " + str(output / "roundtrip-results.json"))


if __name__ == "__main__":
    main()
