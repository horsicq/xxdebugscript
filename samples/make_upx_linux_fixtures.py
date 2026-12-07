#!/usr/bin/env python3
"""Generate tiny owned Linux ET_EXEC inputs and genuine UPX-packed variants.

No compiler is required. i386 and AMD64 payloads use only write/exit system
calls. Executables are generated only in an explicitly supplied directory
outside ownCloud. Each input has separate RX/RW PT_LOADs and a 4 KiB BSS.
"""
import argparse
import errno
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from make_upx_fixtures import external_output


MESSAGE = b"linux upx sample: 7\n"
FILE_SIZE = 0x6000
BSS_SIZE = 0x1000


class ELF:
    """Independent bounds-checked ELF32/ELF64 program-header reader."""

    def __init__(self, data):
        self.data = bytes(data)
        if len(data) < 16 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ValueError("expected an ELF32/ELF64 file with a supported byte order")
        self.byte_order = "little" if data[5] == 1 else "big"
        endian = "<" if data[5] == 1 else ">"
        self.width = 4 if data[4] == 1 else 8
        header_size = 52 if self.width == 4 else 64
        header = self.at(0, header_size)
        self.type, self.machine = struct.unpack_from(endian + "HH", header, 16)
        if self.width == 4:
            self.entry, self.phoff = struct.unpack_from(endian + "II", header, 24)
            ehsize, self.phentsize, self.phnum = struct.unpack_from(endian + "HHH", header, 40)
            expected_phsize = 32
        else:
            self.entry, self.phoff = struct.unpack_from(endian + "QQ", header, 24)
            ehsize, self.phentsize, self.phnum = struct.unpack_from(endian + "HHH", header, 52)
            expected_phsize = 56
        if ehsize != header_size or self.phentsize != expected_phsize or not 0 < self.phnum <= 256:
            raise ValueError("invalid ELF program-header geometry")
        self.programs = []
        for index in range(self.phnum):
            raw = self.at(self.phoff + self.phentsize * index, self.phentsize)
            if self.width == 4:
                kind, offset, vaddr, paddr, filesz, memsz, flags, alignment = struct.unpack(endian + "8I", raw)
            else:
                kind, flags, offset, vaddr, paddr, filesz, memsz, alignment = struct.unpack(endian + "II6Q", raw)
            self.at(offset, filesz)
            if filesz > memsz or vaddr + memsz >= 1 << (self.width * 8):
                raise ValueError("invalid ELF mapped range")
            self.programs.append(dict(type=kind, flags=flags, offset=offset, vaddr=vaddr,
                                      paddr=paddr, filesz=filesz, memsz=memsz, align=alignment))
        self.loads = [item for item in self.programs if item["type"] == 1]
        if not self.loads:
            raise ValueError("ELF has no PT_LOAD")
        self.base = min(item["vaddr"] for item in self.loads)

    def at(self, offset, size):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError("ELF range outside file")
        return self.data[offset:offset + size]

    def read_virtual(self, address, size):
        for segment in self.loads:
            offset = address - segment["vaddr"]
            if 0 <= offset <= segment["filesz"] and size <= segment["filesz"] - offset:
                return self.at(segment["offset"] + offset, size)
        raise ValueError("ELF virtual range is not file backed")


def code32(base):
    message, exit_value, bss = base + 0x4080, base + 0x4100, base + 0x6000
    code = b"\xb8\x04\0\0\0\xbb\x01\0\0\0"
    code += b"\xb9" + struct.pack("<I", message) + b"\xba" + struct.pack("<I", len(MESSAGE)) + b"\xcd\x80"
    code += b"\x0f\xb6\x1d" + struct.pack("<I", exit_value)  # movzx ebx,[exit_value]
    code += b"\x0f\xb6\x0d" + struct.pack("<I", bss)         # movzx ecx,[zero BSS]
    code += b"\x01\xcb"                                    # add ebx,ecx
    code += b"\xc6\x05" + struct.pack("<I", bss + 1) + b"\x42"
    code += b"\xb8\x01\0\0\0\xcd\x80\x0f\x0b"
    return code


def code64(base):
    entry = base + 0x1000
    code = bytearray(b"\xb8\x01\0\0\0\xbf\x01\0\0\0")

    def relative(opcode, address, suffix=b""):
        displacement = address - (entry + len(code) + len(opcode) + 4 + len(suffix))
        code.extend(opcode + struct.pack("<i", displacement) + suffix)

    relative(b"\x48\x8d\x35", base + 0x4080)  # lea rsi,[message]
    code.extend(b"\xba" + struct.pack("<I", len(MESSAGE)) + b"\x0f\x05")
    relative(b"\x0f\xb6\x3d", base + 0x4100)  # movzx edi,[exit_value]
    relative(b"\x0f\xb6\x05", base + 0x6000)  # movzx eax,[zero BSS]
    code.extend(b"\x01\xc7")
    relative(b"\xc6\x05", base + 0x6001, b"\x42")
    code.extend(b"\xb8\x3c\0\0\0\x0f\x05\x0f\x0b")
    return bytes(code)


def make_image(architecture):
    is64 = architecture == "amd64"
    base = 0x400000 if is64 else 0x08048000
    width = 8 if is64 else 4
    machine = 62 if is64 else 3
    header_size, phsize = (64, 56) if is64 else (52, 32)
    data = bytearray(FILE_SIZE)
    ident = b"\x7fELF" + bytes((2 if is64 else 1, 1, 1, 0, 0)) + b"\0" * 7
    if is64:
        struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, ident, 2, machine, 1,
                         base + 0x1000, header_size, 0, 0, header_size, phsize, 2, 64, 0, 0)
        struct.pack_into("<II6Q", data, header_size, 1, 5, 0, base, base, 0x4000, 0x4000, 0x1000)
        struct.pack_into("<II6Q", data, header_size + phsize, 1, 6, 0x4000,
                         base + 0x4000, base + 0x4000, 0x2000, 0x3000, 0x1000)
    else:
        struct.pack_into("<16sHHIIIIIHHHHHH", data, 0, ident, 2, machine, 1,
                         base + 0x1000, header_size, 0, 0, header_size, phsize, 2, 40, 0, 0)
        struct.pack_into("<8I", data, header_size, 1, 0, base, base, 0x4000, 0x4000, 5, 0x1000)
        struct.pack_into("<8I", data, header_size + phsize, 1, 0x4000,
                         base + 0x4000, base + 0x4000, 0x2000, 0x3000, 6, 0x1000)
    code = code64(base) if is64 else code32(base)
    data[0x1000:0x1000 + len(code)] = code
    data[0x4080:0x4080 + len(MESSAGE)] = MESSAGE
    data[0x4100] = 7
    data[0x4200:0x4400] = bytes(range(256)) * 2
    elf = ELF(data)
    return bytes(data), dict(architecture=architecture, machine=machine, pointer_width=width,
        base=base, entry=elf.entry, bss_address=base + 0x6000, bss_size=BSS_SIZE,
        expected_stdout=MESSAGE.decode("ascii"), expected_exit_code=7,
        programs=elf.programs, code_size=len(code), after_bss_write=elf.entry + len(code) - 9)


def invoke(command, timeout=90):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError("command failed: %s\n%s%s" %
                           (command, result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout.decode(errors="replace"), stderr=result.stderr.decode(errors="replace"))


def native_run(path):
    if not sys.platform.startswith("linux"):
        return dict(skipped="native execution requires a Linux host")
    path = Path(path)
    path.chmod(path.stat().st_mode | 0o100)
    try:
        result = subprocess.run([str(path)], capture_output=True, timeout=10)
    except OSError as error:
        if error.errno in (errno.ENOEXEC, errno.ENOSYS):
            return dict(skipped="host does not execute this ELF architecture", errno=error.errno)
        raise
    if result.returncode != 7 or result.stdout != MESSAGE or result.stderr:
        raise AssertionError("native ELF mismatch %s: code=%d stdout=%r stderr=%r" %
                             (path, result.returncode, result.stdout, result.stderr))
    return dict(command=[str(path)], returncode=result.returncode,
                stdout=result.stdout.decode(), stderr=result.stderr.decode())


def generate(output, upx, methods=("nrv", "lzma")):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"upx_version": invoke([upx, "--version"]), "cases": []}
    for architecture in ("i386", "amd64"):
        directory = output / architecture
        directory.mkdir(parents=True, exist_ok=True)
        data, record = make_image(architecture)
        original = directory / "original.elf"
        original.write_bytes(data)
        record.update(original=str(original), original_sha256=hashlib.sha256(data).hexdigest(),
                      native_original=native_run(original), packed_variants=[])
        for method in methods:
            packed = directory / ("packed-" + method + ".elf")
            packed.unlink(missing_ok=True)
            packing = invoke([upx, "--best", "--nrv2e" if method == "nrv" else "--lzma",
                              "--no-progress", "-q", "-o", packed, original])
            tested = invoke([upx, "-t", packed])
            oracle = directory / ("upx-oracle-" + method + ".elf")
            oracle.unlink(missing_ok=True)
            unpacked = invoke([upx, "-d", "-q", "-o", oracle, packed])
            if oracle.read_bytes() != data:
                raise AssertionError("official UPX unpack is not byte-identical to the generated ELF")
            record["packed_variants"].append(dict(method=method, packed=str(packed),
                packed_sha256=hashlib.sha256(packed.read_bytes()).hexdigest(), upx_oracle=str(oracle),
                packing=packing, packed_test=tested, official_unpack=unpacked, native_packed=native_run(packed)))
        manifest["cases"].append(record)
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--upx", type=Path, default=shutil.which("upx"))
    parser.add_argument("--methods", nargs="+", choices=("nrv", "lzma"), default=("nrv", "lzma"))
    args = parser.parse_args()
    if not args.upx:
        parser.error("UPX is required")
    print(json.dumps(generate(args.output, args.upx.resolve(), args.methods), indent=2))


if __name__ == "__main__":
    main()
