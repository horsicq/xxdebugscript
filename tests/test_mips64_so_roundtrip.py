#!/usr/bin/env python3
"""n64 clean ELF reconstruction and second debugger run; no UPX success claims."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def invoke(command, work):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=180)
    row = dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    if result.returncode:
        raise AssertionError(json.dumps(row, indent=2))
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--upx", type=Path, nargs="*", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    samples = args.samples.resolve(strict=True)
    sys.path.insert(0, str(samples / "samples"))
    generator = module("n64_generator", samples / "samples/make_mips64_so_fixtures.py")
    elf = module("n64_elf", samples / "samples/make_upx_linux_fixtures.py").ELF
    compare = module("n64_compare", Path(__file__).with_name("test_upx_linux_so_roundtrip.py")).compare_elf
    output = generator.external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="n64-", dir=output))
    report = dict(work=str(work), cases=[], packing=[], upx_roundtrip="not performed: no accepted ELF64 MIPS producer output")
    report_path = work / "results.json"
    try:
        fixtures = generator.prepare(work / "fixtures", args.compiler, args.upx)
        report["fixtures"] = fixtures
        for fixture in fixtures["cases"]:
            original = Path(fixture["original"])
            baseline = invoke([args.helper, original, "0x140000000", "64"], work)
            for adapter in ("--emul", "--debug-emul"):
                case = work / (fixture["architecture"] + adapter)
                case.mkdir()
                reconstruction = invoke([args.cli, adapter, "--image-base", "0x150000000", "--script",
                    samples / "debugscripts/ELF/test_rebuild_elf_shared.ds", original], case)
                rebuilt = case / "rebuilt.so"
                geometry = compare(elf, original, rebuilt)
                exports = invoke([args.helper, rebuilt, "0x160000000", "64"], case)
                debugger = invoke([args.debugger_helper, rebuilt, "0x170000000"], case)
                cli = invoke([args.cli, "--debug-emul", "--image-base", "0x180000000", rebuilt], case)
                if "[exited] code=0" not in cli["stdout"]:
                    raise AssertionError("fresh debugger did not complete initialization")
                report["cases"].append(dict(architecture=fixture["architecture"], adapter=adapter,
                    baseline=baseline, reconstruction=reconstruction, geometry=geometry,
                    rebuilt_sha256=generator.sha(rebuilt), exports=exports, debugger=debugger,
                    second_cli_debugger=cli, passed=True))
            for attempt in fixture["packing_attempts"]:
                # Current verified capability. If a future producer accepts n64,
                # fail visibly so this test is extended to a genuine UPX cycle.
                if attempt["returncode"] == 0 or attempt["output_created"] or "UnknownExecutableFormatException" not in attempt["stderr"]:
                    raise AssertionError("UPX n64 capability changed; genuine roundtrip validation is required")
                report["packing"].append(dict(architecture=fixture["architecture"], **attempt, expected_unsupported=True))
        report["passed"] = True
    finally:
        report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(cases=len(report["cases"]), upx_rejections=len(report["packing"]), report=str(report_path))))


if __name__ == "__main__":
    main()
