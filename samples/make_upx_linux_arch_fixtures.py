#!/usr/bin/env python3
"""Generate owned static ARM/MIPS Linux ELFs and genuine UPX variants.

ARM32 EABI/A32, ARM64 and MIPS32 o32 in both byte orders use only write/exit
syscalls. Each input has separate RX/RW loads, initialized data and a 4 KiB
BSS. All executable artifacts require an explicit output outside ownCloud.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

from make_upx_fixtures import external_output


MESSAGE = b"linux upx sample: 7\n"
ARCHITECTURES = ("arm32", "arm64", "mipsel", "mips")


class ELF:
    def __init__(self, data):
        self.data = bytes(data)
        if len(data) < 16 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ValueError("expected ELF32/64 with a supported byte order")
        self.width = 8 if data[4] == 2 else 4
        self.encoding = data[5]
        self.endian = "<" if self.encoding == 1 else ">"
        header_size = 64 if self.width == 8 else 52
        self.at(0, header_size)
        self.type, self.machine = self.unpack("HH", 16)
        if self.width == 8:
            self.entry, self.phoff = self.unpack("QQ", 24)
            self.flags, ehsize, self.phentsize, self.phnum = self.unpack("IHHH", 48)
            phsize = 56
        else:
            self.entry, self.phoff = self.unpack("II", 24)
            self.flags, ehsize, self.phentsize, self.phnum = self.unpack("IHHH", 36)
            phsize = 32
        if ehsize != header_size or self.phentsize != phsize or not 0 < self.phnum <= 256:
            raise ValueError("invalid ELF program-header geometry")
        self.programs = []
        for index in range(self.phnum):
            position = self.phoff + index * self.phentsize
            if self.width == 8:
                kind, flags, raw, va, pa, filesz, memsz, alignment = self.unpack("II6Q", position)
            else:
                kind, raw, va, pa, filesz, memsz, flags, alignment = self.unpack("8I", position)
            self.at(raw, filesz)
            if filesz > memsz or va + memsz >= 1 << (self.width * 8):
                raise ValueError("invalid ELF mapped range")
            self.programs.append(dict(type=kind, flags=flags, offset=raw, vaddr=va,
                paddr=pa, filesz=filesz, memsz=memsz, align=alignment))
        self.loads = [item for item in self.programs if item["type"] == 1]
        if not self.loads:
            raise ValueError("missing PT_LOAD")
        self.base = min(item["vaddr"] for item in self.loads)

    def at(self, offset, size):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError("ELF field outside file")
        return self.data[offset:offset + size]

    def unpack(self, format, offset):
        return struct.unpack(self.endian + format, self.at(offset, struct.calcsize(self.endian + format)))

    def read_virtual(self, address, size):
        for segment in self.loads:
            relative = address - segment["vaddr"]
            if 0 <= relative <= segment["filesz"] and size <= segment["filesz"] - relative:
                return self.at(segment["offset"] + relative, size)
        raise ValueError("virtual range is not file backed")


def arm32_code(base):
    words = []
    entry, pool = base + 0x1000, base + 0x1100

    def emit(word):
        words.append(word)

    def literal(register, slot):
        delta = pool + slot * 4 - (entry + len(words) * 4 + 8)
        if not 0 <= delta <= 4095:
            raise ValueError("A32 literal displacement")
        emit(0xE59F0000 | (register << 12) | delta)

    emit(0xE3A00001)  # mov r0,#1 (stdout).
    literal(1, 0)
    emit(0xE3A02000 | len(MESSAGE))
    emit(0xE3A07004)  # mov r7,#4 (write).
    emit(0xEF000000)  # svc #0.
    literal(3, 1)
    emit(0xE5D30000)  # ldrb r0,[r3]: initialized exit value 7.
    literal(3, 2)
    emit(0xE5D31000)  # ldrb r1,[r3]: initially zero BSS.
    emit(0xE0800001)  # add r0,r0,r1.
    emit(0xE3A01042)
    emit(0xE5C31001)  # strb r1,[r3,#1]: observable BSS write.
    proof = entry + len(words) * 4
    emit(0xE3A07001)  # mov r7,#1 (exit).
    emit(0xEF000000)
    emit(0xE7F000F0)  # UDF if exit unexpectedly returns.
    code = struct.pack("<" + "I" * len(words), *words)
    literals = struct.pack("<3I", base + 0x4080, base + 0x4100, base + 0x6000)
    return code, literals, proof


def arm64_code(base):
    words = []
    entry, pool = base + 0x1000, base + 0x1100

    def emit(word):
        words.append(word)

    def literal(register, slot):
        delta = pool + slot * 8 - (entry + len(words) * 4)
        emit(0x58000000 | (((delta // 4) & 0x7FFFF) << 5) | register)

    emit(0xD2800020)  # mov x0,#1.
    literal(1, 0)
    emit(0xD2800002 | (len(MESSAGE) << 5))
    emit(0xD2800808)  # mov x8,#64 (write).
    emit(0xD4000001)  # svc #0.
    literal(3, 1)
    emit(0x39400060)  # ldrb w0,[x3].
    literal(3, 2)
    emit(0x39400061)  # ldrb w1,[x3].
    emit(0x0B010000)  # add w0,w0,w1.
    emit(0x52800841)  # mov w1,#0x42.
    emit(0x39000461)  # strb w1,[x3,#1].
    proof = entry + len(words) * 4
    emit(0xD2800BA8)  # mov x8,#93 (exit).
    emit(0xD4000001)
    emit(0xD4200000)
    code = struct.pack("<" + "I" * len(words), *words)
    literals = struct.pack("<3Q", base + 0x4080, base + 0x4100, base + 0x6000)
    return code, literals, proof


def mips_code(base, endian):
    words = []

    def emit(word):
        words.append(word)

    def immediate(register, value):
        emit(0x34000000 | (register << 16) | value)  # ori register,$zero,value.

    def address(register, value):
        emit(0x3C000000 | (register << 16) | (value >> 16))
        emit(0x34000000 | (register << 21) | (register << 16) | (value & 0xFFFF))

    immediate(4, 1)
    address(5, base + 0x4080)
    immediate(6, len(MESSAGE))
    immediate(2, 4004)  # Linux o32 write.
    emit(0x0000000C)
    address(8, base + 0x4100)
    emit(0x91040000)  # lbu a0,0(t0): initialized exit value.
    address(9, base + 0x6000)
    emit(0x912A0000)  # lbu t2,0(t1): initially zero BSS.
    emit(0x008A2021)  # addu a0,a0,t2.
    immediate(10, 0x42)
    emit(0xA12A0001)  # sb t2,1(t1).
    proof = base + 0x1000 + len(words) * 4
    immediate(2, 4001)  # Linux o32 exit.
    emit(0x0000000C)
    emit(0x0000000D)  # break if exit unexpectedly returns.
    return struct.pack(endian + "I" * len(words), *words), b"", proof


def make_image(architecture):
    is64 = architecture == "arm64"
    big = architecture == "mips"
    endian = ">" if big else "<"
    width = 8 if is64 else 4
    machine = 183 if is64 else (40 if architecture == "arm32" else 8)
    flags = 0 if is64 else (0x05000200 if architecture == "arm32" else 0x50001000)
    base = 0x10000 if architecture == "arm32" else 0x400000
    modes = {"arm32": 0x101, "arm64": 0x1040, "mipsel": 0x201, "mips": 0x202}
    ehsize, phsize = (64, 56) if is64 else (52, 32)
    ident = b"\x7fELF" + bytes((2 if is64 else 1, 2 if big else 1, 1, 0, 0)) + b"\0" * 7
    data = bytearray(0x6000)
    if is64:
        struct.pack_into(endian + "16sHHIQQQIHHHHHH", data, 0, ident, 2, machine, 1,
            base + 0x1000, ehsize, 0, flags, ehsize, phsize, 2, 0, 0, 0)
        struct.pack_into(endian + "II6Q", data, ehsize, 1, 5, 0, base, base, 0x4000, 0x4000, 0x1000)
        struct.pack_into(endian + "II6Q", data, ehsize + phsize, 1, 6, 0x4000,
            base + 0x4000, base + 0x4000, 0x2000, 0x3000, 0x1000)
    else:
        struct.pack_into(endian + "16sHHIIIIIHHHHHH", data, 0, ident, 2, machine, 1,
            base + 0x1000, ehsize, 0, flags, ehsize, phsize, 2, 0, 0, 0)
        struct.pack_into(endian + "8I", data, ehsize, 1, 0, base, base, 0x4000, 0x4000, 5, 0x1000)
        struct.pack_into(endian + "8I", data, ehsize + phsize, 1, 0x4000,
            base + 0x4000, base + 0x4000, 0x2000, 0x3000, 6, 0x1000)
    if architecture == "arm32":
        code, literals, proof = arm32_code(base)
    elif is64:
        code, literals, proof = arm64_code(base)
    else:
        code, literals, proof = mips_code(base, endian)
    data[0x1000:0x1000 + len(code)] = code
    data[0x1100:0x1100 + len(literals)] = literals
    data[0x4080:0x4080 + len(MESSAGE)] = MESSAGE
    data[0x4100] = 7
    data[0x4200:0x4400] = bytes(range(256)) * 2
    elf = ELF(data)
    return bytes(data), dict(architecture=architecture, machine=machine, pointer_width=width,
        encoding=elf.encoding, flags=flags, mode=modes[architecture], base=base, entry=elf.entry,
        after_bss_write=proof, bss_address=base + 0x6000, bss_size=4096,
        expected_stdout=MESSAGE.decode("ascii"), expected_exit_code=7, programs=elf.programs,
        code_size=len(code), literal_pool=base + 0x1100 if literals else None)


def invoke(command, required=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, timeout=120)
    if required and result.returncode:
        raise RuntimeError("command failed: %s\n%s%s" % (command, result.stdout, result.stderr))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def generate(output, upx, architectures=ARCHITECTURES, methods=("nrv", "lzma")):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"upx_version": invoke([upx, "--version"]), "cases": []}
    for architecture in architectures:
        directory = output / architecture
        directory.mkdir(parents=True, exist_ok=True)
        data, record = make_image(architecture)
        original = directory / "original.elf"
        original.write_bytes(data)
        original.chmod(0o700)  # UPX requires executable permission even for cross-architecture inputs.
        record.update(original=str(original), original_sha256=hashlib.sha256(data).hexdigest(), packed_variants=[])
        for method in methods:
            packed = directory / ("packed-" + method + ".elf")
            packed.unlink(missing_ok=True)
            packing = invoke([upx, "--best", "--nrv2e" if method == "nrv" else "--lzma",
                "--no-progress", "-q", "-o", packed, original], False)
            if packing["returncode"]:
                record["packed_variants"].append(dict(method=method, supported=False, packing=packing))
                continue
            tested = invoke([upx, "-t", packed])
            oracle = directory / ("upx-oracle-" + method + ".elf")
            oracle.unlink(missing_ok=True)
            unpacked = invoke([upx, "-d", "-q", "-o", oracle, packed])
            if oracle.read_bytes() != data:
                raise AssertionError("official UPX unpack changed generated ELF bytes")
            record["packed_variants"].append(dict(method=method, supported=True, packed=str(packed),
                packed_sha256=hashlib.sha256(packed.read_bytes()).hexdigest(), packing=packing,
                packed_test=tested, upx_oracle=str(oracle), official_unpack=unpacked))
        manifest["cases"].append(record)
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--upx", type=Path, default=shutil.which("upx"))
    parser.add_argument("--architectures", nargs="+", choices=ARCHITECTURES, default=ARCHITECTURES)
    parser.add_argument("--methods", nargs="+", choices=("nrv", "lzma"), default=("nrv", "lzma"))
    args = parser.parse_args()
    if not args.upx:
        parser.error("UPX is required")
    print(json.dumps(generate(args.output, args.upx.resolve(), args.architectures, args.methods), indent=2))


if __name__ == "__main__":
    main()
