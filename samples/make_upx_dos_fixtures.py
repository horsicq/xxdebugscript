#!/usr/bin/env python3
"""Generate owned 16-bit DOS COM/MZ programs and genuine UPX fixtures.

Only the required external output directory receives executable artifacts.
The payload uses DOS write/exit, prints one exact line and exits with a
data-dependent status 7. MZ has distinct CS/DS/ES/SS and two consumed fixups.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

from make_upx_fixtures import external_output

MESSAGE = b"dos upx sample: 7\r\n"
FORMATS = ("com", "mz")
VARIANTS = ("default", "8086")


class MZ:
    def __init__(self, data):
        self.data = bytes(data)
        if len(data) < 32 or data[:2] != b"MZ":
            raise ValueError("not a DOS MZ executable")
        names = ("magic", "last_page", "pages", "relocation_count", "header_paragraphs",
                 "minalloc", "maxalloc", "ss", "sp", "checksum", "ip", "cs", "relocation_offset", "overlay")
        for name, value in zip(names, struct.unpack_from("<14H", data)):
            setattr(self, name, value)
        self.header_size = self.header_paragraphs * 16
        self.declared_size = self.pages * 512 - (512 - self.last_page if self.last_page else 0)
        if (not self.pages or self.last_page > 511 or self.header_size < 28 or
                self.header_size > self.declared_size or self.declared_size > len(data) or
                self.relocation_offset > self.header_size or
                self.relocation_count > (self.header_size - self.relocation_offset) // 4):
            raise ValueError("invalid DOS MZ bounds")
        self.body = self.data[self.header_size:self.declared_size]
        self.relocations = []
        for index in range(self.relocation_count):
            offset, segment = struct.unpack_from("<HH", data, self.relocation_offset + 4 * index)
            position = segment * 16 + offset
            if position + 2 > len(self.body):
                raise ValueError("MZ relocation outside load module")
            self.relocations.append(position)
        if len(set(self.relocations)) != len(self.relocations):
            raise ValueError("duplicate MZ relocation")
        self.relocations.sort()


def make_com():
    data = bytearray(0x6000)
    # Push CS/pop DS makes the payload independent of the incoming data segment.
    code = bytes.fromhex("0e 1f bb 01 00 b9") + struct.pack("<H", len(MESSAGE))
    code += bytes.fromhex("ba 00 03 b4 40 cd 21 a0 40 03 b4 4c cd 21 f4")
    data[:len(code)] = code
    data[0x200:0x200 + len(MESSAGE)] = MESSAGE
    data[0x240] = 7
    data[0x3000:0x3200] = bytes(range(256)) * 2
    return bytes(data), dict(format="com", extension="com", body_size=len(data),
        cs=0, ip=0x100, ss=0, sp=0xfffe, data_segment=0, exit_segment=0,
        message_offset=0x300, exit_offset=0x340, relocations=[], relocation_values=[])


def make_mz():
    body = bytearray(0x6000)
    code = bytes.fromhex("b8 00 02 8e d8 b8 10 02 8e c0 bb 01 00 b9")
    code += struct.pack("<H", len(MESSAGE))
    code += bytes.fromhex("ba 20 00 b4 40 cd 21 26 a0 00 00 b4 4c cd 21 f4")
    body[0x120:0x120 + len(code)] = code
    body[0x2020:0x2020 + len(MESSAGE)] = MESSAGE
    body[0x2100] = 7
    body[0x3000:0x3200] = bytes(range(256)) * 2
    header = bytearray(64)
    size = len(header) + len(body)
    struct.pack_into("<14H", header, 0, 0x5a4d, size % 512, (size + 511) // 512,
                     2, 4, 0x20, 0x20, 0x400, 0x2000, 0, 0x20, 0x10, 0x20, 0)
    # Two immediate segment operands, each genuinely consumed by the program.
    struct.pack_into("<4H", header, 0x20, 0x21, 0x10, 0x26, 0x10)
    data = bytes(header + body)
    image = MZ(data)
    return data, dict(format="mz", extension="exe", body_size=len(body),
        cs=image.cs, ip=image.ip, ss=image.ss, sp=image.sp, minalloc=image.minalloc,
        maxalloc=image.maxalloc, data_segment=0x200, exit_segment=0x210,
        message_offset=0x20, exit_offset=0, relocations=image.relocations,
        relocation_values=[struct.unpack_from("<H", body, site)[0] for site in image.relocations])


def invoke(command, required=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, timeout=120)
    if required and result.returncode:
        raise RuntimeError("command failed: %s\n%s%s" % (command, result.stdout, result.stderr))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def compare_mz(original, rebuilt):
    names = ("cs", "ip", "ss", "sp", "minalloc", "maxalloc")
    if any(getattr(original, name) != getattr(rebuilt, name) for name in names):
        raise AssertionError("DOS MZ entry/stack/allocation fields changed")
    if rebuilt.relocations != original.relocations:
        raise AssertionError("complete DOS MZ relocation sites changed: expected=%r actual=%r" %
                             (original.relocations, rebuilt.relocations))
    if rebuilt.body != original.body:
        mismatch = next((index for index, pair in enumerate(zip(original.body, rebuilt.body))
                         if pair[0] != pair[1]), min(len(original.body), len(rebuilt.body)))
        raise AssertionError("DOS MZ complete load module differs at offset %#x" % mismatch)
    return dict(body_sha256=hashlib.sha256(rebuilt.body).hexdigest(),
                relocations=rebuilt.relocations, header_normalized=original.data != rebuilt.data)


def generate(output, upx, formats=FORMATS, variants=VARIANTS):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest = dict(upx_version=invoke([upx, "--version"]), cases=[])
    for kind in formats:
        directory = output / kind
        directory.mkdir(parents=True, exist_ok=True)
        data, record = make_com() if kind == "com" else make_mz()
        original = directory / ("original." + record["extension"])
        original.write_bytes(data)
        original.chmod(0o700)
        record.update(original=str(original), original_sha256=hashlib.sha256(data).hexdigest(),
                      expected_stdout=MESSAGE.decode("ascii"), expected_exit_code=7, packed_variants=[])
        for variant in variants:
            packed = directory / ("packed-" + variant + "." + record["extension"])
            packed.unlink(missing_ok=True)
            command = [upx, "-9", "--no-progress", "-q"]
            if variant == "8086":
                command.append("--8086")
            packing = invoke(command + ["-o", packed, original], False)
            if packing["returncode"]:
                record["packed_variants"].append(dict(variant=variant, supported=False, packing=packing))
                continue
            tested = invoke([upx, "-t", packed])
            oracle = directory / ("upx-oracle-" + variant + "." + record["extension"])
            oracle.unlink(missing_ok=True)
            unpacked = invoke([upx, "-d", "-q", "-o", oracle, packed])
            recovered = oracle.read_bytes()
            comparison = compare_mz(MZ(data), MZ(recovered)) if kind == "mz" else {}
            if kind == "com" and recovered != data:
                raise AssertionError("official UPX decompression changed COM bytes")
            record["packed_variants"].append(dict(variant=variant, supported=True, packed=str(packed),
                packed_sha256=hashlib.sha256(packed.read_bytes()).hexdigest(), packing=packing,
                packed_test=tested, upx_oracle=str(oracle), official_unpack=unpacked,
                oracle_byte_identical=recovered == data, oracle_comparison=comparison))
        manifest["cases"].append(record)
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--upx", type=Path, default=shutil.which("upx"))
    parser.add_argument("--formats", nargs="+", choices=FORMATS, default=FORMATS)
    parser.add_argument("--variants", nargs="+", choices=VARIANTS, default=VARIANTS)
    args = parser.parse_args()
    if not args.upx:
        parser.error("UPX is required")
    print(json.dumps(generate(args.output, args.upx.resolve(), args.formats, args.variants), indent=2))


if __name__ == "__main__":
    main()
