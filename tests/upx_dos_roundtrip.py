#!/usr/bin/env python3
"""Unpack genuine DOS COM/MZ UPX variants, compare bytes, then debug anew."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_dos_fixtures import FORMATS, VARIANTS, MZ, compare_mz, generate
from make_upx_fixtures import external_output

LOAD_BASES = (0, 0x10000, 0x18000)


def run(command, directory, success=True):
    result = subprocess.run(list(map(str, command)), cwd=directory, capture_output=True,
                            text=True, timeout=180)
    if success and result.returncode:
        raise AssertionError("command failed (%d): %s\n%s%s" %
                             (result.returncode, command, result.stdout, result.stderr))
    if not success and not result.returncode:
        raise AssertionError("negative control unexpectedly succeeded: " + str(command))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def helper_command(helper, image, fixture, load_base=0, execute_only=False):
    command = [helper, image, fixture["format"]]
    command += [hex(fixture[key]) for key in ("cs", "ip", "ss", "sp", "data_segment", "exit_segment")]
    command += ["%#x:%#x" % (site, value) for site, value in
                zip(fixture["relocations"], fixture["relocation_values"])]
    command += ["--load-base", hex(load_base)]
    if execute_only:
        command.append("--execute-only")
    return command


def remove_relocation(data, selected):
    image = MZ(data)
    entries = [struct.unpack_from("<HH", data, image.relocation_offset + 4 * index)
               for index in range(image.relocation_count)]
    kept = [entry for entry in entries if entry[1] * 16 + entry[0] != selected]
    if len(kept) != len(entries) - 1 or not kept:
        raise AssertionError("negative control must remove exactly one fixup and retain another")
    broken = bytearray(data)
    struct.pack_into("<H", broken, 6, len(kept))
    for index, entry in enumerate(kept):
        struct.pack_into("<HH", broken, image.relocation_offset + 4 * index, *entry)
    return bytes(broken)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--com-sample", type=Path, required=True)
    parser.add_argument("--mz-sample", type=Path, required=True)
    parser.add_argument("--upx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapters", nargs="+", choices=("direct", "debugger"), default=("direct", "debugger"))
    parser.add_argument("--formats", nargs="+", choices=FORMATS, default=FORMATS)
    parser.add_argument("--variants", nargs="+", choices=VARIANTS, default=VARIANTS)
    args = parser.parse_args()
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    cli, helper = args.cli.resolve(), args.debugger_helper.resolve()
    samples = dict(com=args.com_sample.resolve(), mz=args.mz_sample.resolve())
    report = dict(samples={kind: dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                           for kind, path in samples.items()}, cases=[], negative_controls=[], unavailable_variants=[])
    manifest = generate(output / "fixtures", args.upx.resolve(), args.formats, args.variants)
    report["fixtures"] = manifest
    for fixture in manifest["cases"]:
        kind = fixture["format"]
        original_path = Path(fixture["original"])
        original_data = original_path.read_bytes()
        original = MZ(original_data) if kind == "mz" else None
        original_runs = [dict(load_base=base, execution=run(helper_command(helper, original_path, fixture, base), output))
                         for base in LOAD_BASES]
        variants = fixture["packed_variants"]
        if not any(item["supported"] for item in variants):
            raise AssertionError("no genuinely packed DOS variant for " + kind)
        for variant in variants:
            if not variant["supported"]:
                report["unavailable_variants"].append(dict(format=kind, variant=variant["variant"], packing=variant["packing"]))
                continue
            for adapter in args.adapters:
                directory = output / ("%s-%s-%s" % (kind, variant["variant"], adapter))
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt_path = directory / ("unpacked." + fixture["extension"])
                rebuilt_path.unlink(missing_ok=True)
                flag = "--emul" if adapter == "direct" else "--debug-emul"
                unpack = run([cli, flag, "--capture", "--script", samples[kind], variant["packed"]], directory)
                if not rebuilt_path.is_file():
                    raise AssertionError("DOS unpack did not save " + str(rebuilt_path))
                recovered = rebuilt_path.read_bytes()
                if kind == "com":
                    if recovered != original_data:
                        mismatch = next((index for index, pair in enumerate(zip(original_data, recovered))
                                         if pair[0] != pair[1]), min(len(original_data), len(recovered)))
                        raise AssertionError("complete COM payload differs at file offset %#x" % mismatch)
                    comparison = dict(complete_file_sha256=hashlib.sha256(recovered).hexdigest(), byte_identical=True)
                else:
                    comparison = compare_mz(original, MZ(recovered))
                rebuilt_runs = [dict(load_base=base, execution=run(helper_command(helper, rebuilt_path, fixture, base), directory))
                                for base in LOAD_BASES]
                report["cases"].append(dict(format=kind, variant=variant["variant"], adapter=adapter,
                    original=str(original_path), rebuilt=str(rebuilt_path), unpack=unpack,
                    comparison=comparison, original_executions=original_runs, rebuilt_executions=rebuilt_runs))
                if kind == "mz":
                    # Check both genuinely consumed segment fixups separately.
                    # Skip pre-execution fixup/DS assertions: the guest must run,
                    # then fail its exact output or data-dependent exit check.
                    for site in fixture["relocations"]:
                        broken_path = directory / ("missing-consumed-%x.exe" % site)
                        broken_path.write_bytes(remove_relocation(recovered, site))
                        for base in LOAD_BASES:
                            negative = run(helper_command(helper, broken_path, fixture, base, True), directory, False)
                            if "DOS execution mismatch" not in negative["stderr"]:
                                raise AssertionError("consumed-fixup control failed before guest output/exit proof: " + str(negative))
                            report["negative_controls"].append(dict(format=kind, variant=variant["variant"], adapter=adapter,
                                image=str(broken_path), removed_relocation=site, load_base=base, execution=negative))
    report["passed"] = True
    path = output / "dos-roundtrip-results.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: %d genuine UPX DOS COM/MZ unpack cases; complete payloads/fixups/entry/stack; %d fresh rebuilt debugger launches at default/0x10000/0x18000; stdout/exit7" %
          (len(report["cases"]), sum(len(case["rebuilt_executions"]) for case in report["cases"])))
    print("Consumed-fixup negative controls: %d; unavailable variants: %d" %
          (len(report["negative_controls"]), len(report["unavailable_variants"])))
    print("Evidence: " + str(path))


if __name__ == "__main__":
    main()
