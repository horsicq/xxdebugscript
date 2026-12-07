#!/usr/bin/env python3
"""Verify real UPX ARM32/ARM64/MIPS32 Linux reconstruction and fresh execution."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
from make_upx_linux_arch_fixtures import ARCHITECTURES, ELF, MESSAGE, generate
from make_upx_fixtures import external_output


def run(command, cwd):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            text=True, timeout=180)
    if result.returncode:
        raise AssertionError("command failed (%d): %s\n%s%s" %
                             (result.returncode, command, result.stdout, result.stderr))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def helper_command(helper, image, fixture):
    return [helper, image, hex(fixture["base"]), hex(fixture["entry"]),
        str(fixture["pointer_width"]), hex(fixture["mode"]), hex(fixture["bss_address"]),
        str(fixture["bss_size"]), hex(fixture["after_bss_write"])]


def qemu_run(image, emulator):
    if not emulator:
        return dict(skipped="qemu-user is not installed; official UPX integrity/unpack oracle is recorded separately")
    image = Path(image)
    image.chmod(image.stat().st_mode | 0o100)
    command = [str(emulator), str(image)]
    result = subprocess.run(command, capture_output=True, timeout=60)
    if result.returncode != 7 or result.stdout != MESSAGE or result.stderr:
        raise AssertionError("independent qemu-user execution mismatch: %s code=%d stdout=%r stderr=%r" %
                             (command, result.returncode, result.stdout, result.stderr))
    return dict(command=command, returncode=result.returncode,
                stdout=result.stdout.decode(), stderr=result.stderr.decode())


def compare_elf(original, rebuilt):
    if rebuilt.type != 2 or (rebuilt.machine, rebuilt.width, rebuilt.encoding, rebuilt.flags) != (
            original.machine, original.width, original.encoding, original.flags):
        raise AssertionError("ELF architecture, byte order or ABI flags changed")
    if rebuilt.entry != original.entry or rebuilt.programs != original.programs:
        raise AssertionError("ELF original entry/PT_LOAD metadata changed:\nexpected=%s\nactual=%s" %
                             (original.programs, rebuilt.programs))
    if any(item["type"] in (2, 3) for item in rebuilt.programs):
        raise AssertionError("static ELF acquired PT_DYNAMIC/PT_INTERP")
    fields = ((9, 7), (32, 4), (46, 6)) if original.width == 4 else ((9, 7), (40, 8), (58, 6))
    for offset, size in fields:
        if rebuilt.at(offset, size) != b"\0" * size:
            raise AssertionError("ELF reserved padding/stripped section-table metadata is not zero")
    hashes = []
    for segment in original.loads:
        expected = bytearray(original.at(segment["offset"], segment["filesz"]))
        for offset, size in fields:
            relative = offset - segment["offset"]
            if 0 <= relative and relative + size <= len(expected):
                expected[relative:relative + size] = b"\0" * size
        actual = rebuilt.read_virtual(segment["vaddr"], segment["filesz"])
        if actual != expected:
            mismatch = next(index for index, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1])
            raise AssertionError("ELF PT_LOAD payload differs at virtual address %#x" % (segment["vaddr"] + mismatch))
        hashes.append(dict(vaddr=segment["vaddr"], filesz=segment["filesz"],
            memsz=segment["memsz"], flags=segment["flags"], sha256=hashlib.sha256(actual).hexdigest()))
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--debugger-helper", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--upx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adapters", nargs="+", choices=("direct", "debugger"), default=("direct", "debugger"))
    parser.add_argument("--architectures", nargs="+", choices=ARCHITECTURES, default=ARCHITECTURES)
    parser.add_argument("--methods", nargs="+", choices=("nrv", "lzma"), default=("nrv", "lzma"))
    for architecture, executable in (("arm32", "qemu-arm"), ("arm64", "qemu-aarch64"),
                                      ("mipsel", "qemu-mipsel"), ("mips", "qemu-mips")):
        parser.add_argument("--qemu-" + architecture, type=Path, default=shutil.which(executable))
    args = parser.parse_args()
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    cli, helper, sample = args.cli.resolve(), args.debugger_helper.resolve(), args.sample.resolve()
    manifest = generate(output / "fixtures", args.upx.resolve(), args.architectures, args.methods)
    report = {"sample": str(sample), "sample_sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
              "fixtures": manifest, "cases": [], "unavailable_methods": []}
    for fixture in manifest["cases"]:
        architecture = fixture["architecture"]
        original_path = Path(fixture["original"])
        original = ELF(original_path.read_bytes())
        original_debugger = run(helper_command(helper, original_path, fixture), output)
        qemu = getattr(args, "qemu_" + architecture)
        original_qemu = qemu_run(original_path, qemu)
        supported = [variant for variant in fixture["packed_variants"] if variant["supported"]]
        if not supported:
            raise AssertionError("no genuine packed fixture available for " + architecture)
        for variant in fixture["packed_variants"]:
            if not variant["supported"]:
                report["unavailable_methods"].append(dict(architecture=architecture, method=variant["method"],
                                                         packing=variant["packing"]))
                continue
            packed_qemu = qemu_run(variant["packed"], qemu)
            for adapter in args.adapters:
                directory = output / ("%s-%s-%s" % (architecture, variant["method"], adapter))
                directory.mkdir(parents=True, exist_ok=True)
                rebuilt_path = directory / "unpacked.elf"
                rebuilt_path.unlink(missing_ok=True)
                flag = "--emul" if adapter == "direct" else "--debug-emul"
                unpack = run([cli, flag, "--capture", "--script", sample, variant["packed"]], directory)
                if not rebuilt_path.is_file():
                    raise AssertionError("Linux architecture unpack did not save " + str(rebuilt_path))
                rebuilt = ELF(rebuilt_path.read_bytes())
                hashes = compare_elf(original, rebuilt)
                debugger = run(helper_command(helper, rebuilt_path, fixture), directory)
                independent = qemu_run(rebuilt_path, qemu)
                report["cases"].append(dict(architecture=architecture, method=variant["method"], adapter=adapter,
                    original=str(original_path), rebuilt=str(rebuilt_path), entry=rebuilt.entry,
                    encoding=rebuilt.encoding, abi_flags=rebuilt.flags,
                    program_headers=rebuilt.programs, load_hashes=hashes, unpack=unpack,
                    original_debugger=original_debugger, rebuilt_debugger=debugger,
                    original_qemu=original_qemu, packed_qemu=packed_qemu, rebuilt_qemu=independent))
    report["passed"] = True
    report_path = output / "linux-arch-roundtrip-results.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: %d real UPX ARM/MIPS Linux cases; original PT_LOAD bytes/OEP/ABI/endian/BSS; fresh architecture debugger execution" % len(report["cases"]))
    print("Unavailable method requests: %d" % len(report["unavailable_methods"]))
    print("Evidence: " + str(report_path))


if __name__ == "__main__":
    main()
