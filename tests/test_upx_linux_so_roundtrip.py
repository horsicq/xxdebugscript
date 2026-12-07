#!/usr/bin/env python3
"""Pack owned ELF .so files, unpack in both adapters, reload at another bias."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import struct
import sys
import tempfile


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def invoke(command, work):
    result = subprocess.run(list(map(str, command)), cwd=work, capture_output=True,
                            text=True, timeout=180)
    row = dict(command=list(map(str, command)), returncode=result.returncode,
               stdout=result.stdout, stderr=result.stderr)
    if result.returncode:
        raise AssertionError(json.dumps(row, indent=2))
    return row


def compare_elf(elf_class, original, rebuilt):
    clean, restored = elf_class(original.read_bytes()), elf_class(rebuilt.read_bytes())
    if clean.type != 3 or restored.type != 3 or clean.entry or restored.entry:
        raise AssertionError("reconstruction must preserve ET_DYN with no ELF entry")
    if (clean.machine, clean.width, clean.byte_order, clean.programs) != (restored.machine, restored.width, restored.byte_order, restored.programs):
        raise AssertionError("restored ELF program-header geometry differs from the owned original")
    if restored.data.find(b"UPX!") >= 0:
        raise AssertionError("rebuilt owned fixture retains the UPX wrapper")
    clean_data, restored_data = bytearray(clean.data), bytearray(restored.data)
    # The rebuilder intentionally drops unmapped section-table references.
    # Compare every remaining file-backed PT_LOAD byte with the owned input.
    for data in (clean_data, restored_data):
        data[9:16] = b"\0" * 7
        offset, size = (40, 8) if clean.width == 8 else (32, 4)
        data[offset:offset + size] = b"\0" * size
        offset = 58 if clean.width == 8 else 46
        data[offset:offset + 6] = b"\0" * 6
    for load in clean.loads:
        start, end = load["offset"], load["offset"] + load["filesz"]
        if clean_data[start:end] != restored_data[start:end]:
            raise AssertionError("restored file-backed PT_LOAD bytes differ from the owned original")
    return dict(type=restored.type, machine=restored.machine, entry=restored.entry, byte_order=restored.byte_order,
                programs=restored.programs, original_bytes=len(clean.data), rebuilt_bytes=len(restored.data))


def early_return_image(elf_class, source, output):
    """Keep recognized wrapper metadata but return without decompressing.

    This owned negative proves that normal loader completion is insufficient
    for the script to claim successful unpacking.
    """
    elf = elf_class(source.read_bytes())
    data = bytearray(elf.data)

    def offset(address, size):
        for load in elf.loads:
            delta = address - load["vaddr"]
            if 0 <= delta <= load["filesz"] and size <= load["filesz"] - delta:
                return load["offset"] + delta
        raise AssertionError("owned negative address must be file backed")

    entry = offset(elf.entry, 0x41)
    # The initial CALL returns through a one-byte RET, then restores exactly
    # the wrapper's saved registers before returning to the primary loader.
    call = 9 if elf.width == 8 else 2
    struct.pack_into("<i", data, entry + call + 1, 0x40 - call - 5)
    epilogue = b"\x5d\x5b\x5f\x5e\x5a\xc3" if elf.width == 8 else b"\x61\xc3"
    data[entry + call + 5:entry + call + 5 + len(epilogue)] = epilogue
    data[entry + 0x40] = 0xc3
    dynamic = next(p for p in elf.programs if p["type"] == 2)
    word = "Q" if elf.width == 8 else "I"
    for at in range(dynamic["offset"], dynamic["offset"] + dynamic["filesz"], 2 * elf.width):
        tag = struct.unpack_from("<" + word, data, at)[0]
        if tag == 0:
            break
        if tag == 27:  # Skip constructors which the fake wrapper did not unpack.
            struct.pack_into("<" + word, data, at + elf.width, 0)
    output.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--upx32", type=Path, required=True)
    parser.add_argument("--upx64", type=Path, required=True)
    parser.add_argument("--compiler", default="gcc")
    parser.add_argument("--arm-compiler", type=Path)
    parser.add_argument("--arm64-compiler", type=Path)
    parser.add_argument("--upx-arm", type=Path)
    parser.add_argument("--upx-arm64", type=Path)
    parser.add_argument("--mips-compiler", type=Path)
    parser.add_argument("--mipsel-compiler", type=Path)
    parser.add_argument("--upx-mips", type=Path)
    parser.add_argument("--architectures", nargs="+", choices=("i386", "amd64", "arm", "thumb", "arm64", "mips", "mipsel"))
    parser.add_argument("--bits", type=int, choices=(32, 64), nargs="+", default=(32, 64))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.samples = args.samples.resolve(strict=True)
    args.cli, args.helper = args.cli.resolve(strict=True), args.helper.resolve(strict=True)
    sys.path.insert(0, str(args.samples / "samples"))
    generator = module("owned_so_generator", args.samples / "samples/make_upx_linux_so_fixtures.py")
    elf_class = module("owned_elf_reader", args.samples / "samples/make_upx_linux_fixtures.py").ELF
    output = generator.external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="roundtrip-", dir=output))
    fixtures = generator.prepare(work / "fixtures", args.compiler, args.upx32, args.upx64,
        args.arm_compiler, args.arm64_compiler, args.upx_arm, args.upx_arm64, args.architectures,
        mips_compiler=args.mips_compiler, mipsel_compiler=args.mipsel_compiler, upx_mips=args.upx_mips)
    report = dict(work=str(work), fixtures=fixtures, cases=[], negatives=[])
    report_path = work / "results.json"
    try:
        for fixture in fixtures["cases"]:
            bits = fixture["bits"]
            architecture = fixture["architecture"]
            if bits not in args.bits:
                continue
            original, packed = Path(fixture["original"]), Path(fixture["packed"])
            baseline = invoke([args.helper, original, "0x28000000", str(bits)], work)
            packed_run = invoke([args.helper, packed, "0x28000000", str(bits)], work)
            early = None
            if fixture["machine"] in (3, 62):
                early = work / ("early-return-" + architecture + ".so")
                early_return_image(elf_class, packed, early)
            for adapter in ("--emul", "--debug-emul"):
                negative_dir = work / (architecture + adapter + "-clean-negative")
                negative_dir.mkdir()
                command = list(map(str, [args.cli, adapter, "--script", args.samples / "debugscripts/ELF/packer_UPX_linux_so.ds", original]))
                result = subprocess.run(command, cwd=negative_dir, capture_output=True, text=True, timeout=60)
                if result.returncode == 0 or (negative_dir / "unpacked.so").exists():
                    raise AssertionError("clean shared library was falsely accepted as an UPX packet")
                report["negatives"].append(dict(architecture=architecture, bits=bits, adapter=adapter, command=command,
                    returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, passed=True))
                if early is not None:
                    early_dir = work / (architecture + adapter + "-early-return-negative")
                    early_dir.mkdir()
                    plain = invoke([args.cli, adapter, early], early_dir)
                    if "[exited] code=0" not in plain["stdout"]:
                        raise AssertionError("owned early-return control must finish initialization normally")
                    command = list(map(str, [args.cli, adapter, "--script", args.samples / "debugscripts/ELF/packer_UPX_linux_so.ds", early]))
                    result = subprocess.run(command, cwd=early_dir, capture_output=True, text=True, timeout=60)
                    if result.returncode == 0 or (early_dir / "unpacked.so").exists() or "before" not in result.stderr:
                        raise AssertionError("script silently accepted a wrapper which never reached its original initializer")
                    report["negatives"].append(dict(architecture=architecture, bits=bits, adapter=adapter, command=command,
                        plain_control=plain, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, passed=True))
                capture_bases = (0x10000000, 0x38000000, 0x148000000) if fixture["machine"] == 183 else (0x10000000, 0x38000000)
                for base in capture_bases:
                    case_dir = work / (architecture + adapter + "-" + hex(base))
                    case_dir.mkdir()
                    row = dict(architecture=architecture, bits=bits, adapter=adapter, capture_base=base,
                               baseline=baseline, packed_run=packed_run)
                    report["cases"].append(row)
                    row["unpack"] = invoke([args.cli, adapter, "--image-base", hex(base), "--script",
                        args.samples / "debugscripts/ELF/packer_UPX_linux_so.ds", "--options", 'OUTFILE="unpacked.so";', packed], case_dir)
                    rebuilt = case_dir / "unpacked.so"
                    if not rebuilt.is_file():
                        raise AssertionError("unpacker did not save a reconstructed library")
                    row["elf"] = compare_elf(elf_class, original, rebuilt)
                    row["rebuilt_sha256"] = generator.sha(rebuilt)
                    reload_base = "0x248000000" if fixture["machine"] == 183 else "0x48000000"
                    debugger_base = "0x358000000" if fixture["machine"] == 183 else "0x58000000"
                    row["exports_after_rebase"] = invoke([args.helper, rebuilt, reload_base, str(bits)], case_dir)
                    row["second_debugger_run"] = invoke([args.cli, "--debug-emul", "--image-base", debugger_base, rebuilt], case_dir)
                    if "[exited] code=0" not in row["second_debugger_run"]["stdout"]:
                        raise AssertionError("rebuilt .so did not finish its constructors in xxdebug")
                    row["passed"] = True
                    report_path.write_text(json.dumps(report, indent=2) + "\n")
        if {"mips", "mipsel"}.issubset({fixture["architecture"] for fixture in fixtures["cases"]}):
            guard_output = work / "header-guards"
            report["header_guards"] = invoke([sys.executable, "-B",
                Path(__file__).with_name("test_upx_linux_so_mips_headers.py"),
                "--cli", args.cli, "--script", args.samples / "debugscripts/ELF/packer_UPX_linux_so.ds",
                "--fixtures", work / "fixtures", "--output", guard_output], work)
            report["header_guard_cases"] = json.loads((guard_output / "results.json").read_text())
        report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        (output / "latest-results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(passed=True, cases=len(report["cases"]), results=str(report_path))))


if __name__ == "__main__":
    main()
