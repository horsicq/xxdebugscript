#!/usr/bin/env python3
"""Generate owned FreeBSD ABI ELF inputs and genuine UPX i386 variants.

The AMD64 input is an explicit unsupported-packing probe: UPX 4.2.4 and
5.2.1 provide a FreeBSD i386 packer, not a FreeBSD AMD64 packer. Only an
external output directory receives executables. No cross compiler is used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

from make_upx_fixtures import external_output
from make_upx_linux_arch_fixtures import ELF

MESSAGE = b"freebsd upx sample: 7\n"
METHODS = ("nrv", "lzma")


def code32(base):
    code = bytearray()
    branches = []

    def fail_if(opcode):
        code.extend(bytes((opcode, 0)))
        branches.append(len(code) - 1)

    def write(fd):
        # FreeBSD i386 int80 reads arguments after a dummy return address.
        code.extend(b"\x6a" + bytes((len(MESSAGE),)))
        code.extend(b"\x68" + struct.pack("<I", base + 0x4080))
        code.extend(b"\x6a" + bytes((fd & 255,)) + b"\x6a\x00")
        code.extend(b"\xb8\x04\0\0\0\xcd\x80")

    write(-1)
    fail_if(0x73)  # jnc: failure must set CF and return positive EBADF.
    code.extend(b"\x83\xf8\x09")
    fail_if(0x75)
    code.extend(b"\x83\xc4\x10")
    write(1)
    fail_if(0x72)  # jc: success must clear CF and return byte count.
    code.extend(b"\x83\xf8" + bytes((len(MESSAGE),)))
    fail_if(0x75)
    code.extend(b"\x83\xc4\x10")
    code.extend(b"\x0f\xb6\x1d" + struct.pack("<I", base + 0x4100))
    code.extend(b"\x0f\xb6\x0d" + struct.pack("<I", base + 0x6000))
    code.extend(b"\x01\xcb\xc6\x05" + struct.pack("<I", base + 0x6001) + b"\x42")
    proof = base + 0x1000 + len(code)
    code.extend(b"\x53\x6a\x00\xb8\x01\0\0\0\xcd\x80\x0f\x0b")
    failure = len(code)
    code.extend(b"\x6a\x63\x6a\x00\xb8\x01\0\0\0\xcd\x80\x0f\x0b")
    for offset in branches:
        delta = failure - offset - 1
        if not -128 <= delta <= 127:
            raise AssertionError("fixture branch exceeds rel8")
        code[offset] = delta & 255
    return bytes(code), proof


def code64(base):
    # This input is never counted as UPX coverage without a genuine pack.
    code = bytearray(b"\xb8\x04\0\0\0\xbf\x01\0\0\0")
    code.extend(b"\x48\xbe" + struct.pack("<Q", base + 0x4080))
    code.extend(b"\xba" + struct.pack("<I", len(MESSAGE)) + b"\x0f\x05")
    code.extend(b"\x0f\xb6\x3c\x25" + struct.pack("<I", base + 0x4100))
    code.extend(b"\x0f\xb6\x04\x25" + struct.pack("<I", base + 0x6000) + b"\x01\xc7")
    code.extend(b"\xc6\x04\x25" + struct.pack("<I", base + 0x6001) + b"\x42")
    proof = base + 0x1000 + len(code)
    code.extend(b"\xb8\x01\0\0\0\x0f\x05\x0f\x0b")
    return bytes(code), proof


def make_image(architecture):
    is64 = architecture == "amd64"
    base, width, machine = (0x400000, 8, 62) if is64 else (0x8048000, 4, 3)
    ehsize, phsize = (64, 56) if is64 else (52, 32)
    data = bytearray(0x6000)
    ident = b"\x7fELF" + bytes((2 if is64 else 1, 1, 1, 9, 0)) + b"\0" * 7
    if is64:
        struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, ident, 2, machine, 1,
            base + 0x1000, ehsize, 0, 0, ehsize, phsize, 2, 0, 0, 0)
        struct.pack_into("<II6Q", data, ehsize, 1, 5, 0, base, base, 0x4000, 0x4000, 0x1000)
        struct.pack_into("<II6Q", data, ehsize + phsize, 1, 6, 0x4000,
            base + 0x4000, base + 0x4000, 0x2000, 0x3000, 0x1000)
    else:
        struct.pack_into("<16sHHIIIIIHHHHHH", data, 0, ident, 2, machine, 1,
            base + 0x1000, ehsize, 0, 0, ehsize, phsize, 2, 0, 0, 0)
        struct.pack_into("<8I", data, ehsize, 1, 0, base, base, 0x4000, 0x4000, 5, 0x1000)
        struct.pack_into("<8I", data, ehsize + phsize, 1, 0x4000,
            base + 0x4000, base + 0x4000, 0x2000, 0x3000, 6, 0x1000)
    code, proof = code64(base) if is64 else code32(base)
    data[0x1000:0x1000 + len(code)] = code
    data[0x4080:0x4080 + len(MESSAGE)] = MESSAGE
    data[0x4100] = 7
    data[0x4200:0x4400] = bytes(range(256)) * 2
    image = ELF(data)
    return bytes(data), dict(architecture=architecture, machine=machine, pointer_width=width,
        osabi=9, abi_version=0, base=base, entry=image.entry, flags=image.flags,
        bss_address=base + 0x6000, bss_size=4096, after_bss_write=proof,
        expected_stdout=MESSAGE.decode("ascii"), expected_exit_code=7,
        errno_carry_check=not is64, programs=image.programs, code_size=len(code))


def invoke(command, required=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, timeout=120)
    if required and result.returncode:
        raise RuntimeError("command failed: %s\n%s%s" % (command, result.stdout, result.stderr))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def probe_producers(output, tools, originals, methods):
    records = []
    for index, tool in enumerate(tools):
        tool = Path(tool).resolve()
        record = dict(tool=str(tool), tool_sha256=hashlib.sha256(tool.read_bytes()).hexdigest(),
                      version=invoke([tool, "--version"]), packing=[])
        directory = output / "producer-probes" / str(index)
        directory.mkdir(parents=True, exist_ok=True)
        for architecture, original in originals.items():
            for method in methods:
                packed = directory / (architecture + "-" + method + ".elf")
                packed.unlink(missing_ok=True)
                packing = invoke([tool, "--best", "--nrv2e" if method == "nrv" else "--lzma",
                    "--no-progress", "-q", "-o", packed, original], False)
                item = dict(architecture=architecture, method=method, packing=packing)
                if not packing["returncode"]:
                    item["packed_test"] = invoke([tool, "-t", packed])
                record["packing"].append(item)
        records.append(record)
    return records


def generate(output, upx, methods=METHODS, comparison_upx=None, probe_upx=()):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest = dict(upx_version=invoke([upx, "--version"]),
        upx_sha256=hashlib.sha256(Path(upx).read_bytes()).hexdigest(), cases=[], unsupported_architectures=[])
    originals = {}
    for architecture in ("i386", "amd64"):
        directory = output / architecture
        directory.mkdir(parents=True, exist_ok=True)
        data, record = make_image(architecture)
        original = directory / "original.elf"
        original.write_bytes(data)
        original.chmod(0o700)
        originals[architecture] = original
        record.update(original=str(original), original_sha256=hashlib.sha256(data).hexdigest(), packed_variants=[])
        for method in methods:
            packed = directory / ("packed-" + method + ".elf")
            packed.unlink(missing_ok=True)
            packing = invoke([upx, "--best", "--nrv2e" if method == "nrv" else "--lzma",
                "--no-progress", "-q", "-o", packed, original], False)
            if architecture == "amd64":
                if packing["returncode"] == 0:
                    raise AssertionError("UPX now packs FreeBSD AMD64; add real roundtrip coverage before changing the supported scope")
                record["packed_variants"].append(dict(method=method, supported=False, packing=packing))
                continue
            if packing["returncode"]:
                raise RuntimeError("genuine FreeBSD i386 packing failed: " + str(packing))
            tested = invoke([upx, "-t", packed])
            oracle = directory / ("upx-oracle-" + method + ".elf")
            oracle.unlink(missing_ok=True)
            unpacked = invoke([upx, "-d", "-q", "-o", oracle, packed])
            if oracle.read_bytes() != data:
                raise AssertionError("official UPX decompression changed FreeBSD input bytes")
            record["packed_variants"].append(dict(method=method, supported=True, packed=str(packed),
                packed_sha256=hashlib.sha256(packed.read_bytes()).hexdigest(), packing=packing,
                packed_test=tested, upx_oracle=str(oracle), official_unpack=unpacked))
        if architecture == "amd64":
            if comparison_upx:
                record["comparison_version"] = invoke([comparison_upx, "--version"])
                probe = directory / "comparison-packed.elf"
                probe.unlink(missing_ok=True)
                record["comparison_packing"] = invoke([comparison_upx, "--best", "--no-progress", "-q", "-o", probe, original], False)
                if record["comparison_packing"]["returncode"] == 0:
                    raise AssertionError("comparison UPX packs FreeBSD AMD64; it needs supported-architecture tests")
            record["reason"] = "UPX provides freebsd/i386 only; AMD64 OSABI9 packing was rejected, not counted as unpack coverage"
            manifest["unsupported_architectures"].append(record)
        else:
            manifest["cases"].append(record)
    if probe_upx:
        manifest["producer_probes"] = probe_producers(output, probe_upx, originals, methods)
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--upx", type=Path, default=shutil.which("upx"))
    parser.add_argument("--comparison-upx", type=Path)
    parser.add_argument("--probe-upx", type=Path, action="append", default=[],
                        help="record actual i386/AMD64 producer outcomes; may be repeated")
    parser.add_argument("--methods", nargs="+", choices=METHODS, default=METHODS)
    args = parser.parse_args()
    if not args.upx:
        parser.error("UPX is required")
    print(json.dumps(generate(args.output, args.upx.resolve(), args.methods,
                             args.comparison_upx.resolve() if args.comparison_upx else None,
                             args.probe_upx), indent=2))


if __name__ == "__main__":
    main()
