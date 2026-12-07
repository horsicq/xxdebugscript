#!/usr/bin/env python3
"""Generate owned ARM32 WinCE/ARM64 Windows UPX fixtures outside ownCloud.

The PE images and A32/A64 instructions are encoded here, without a cross
compiler or external executable input. Each program consumes five genuine
base relocations, writes ``trace sample: 5\r\n`` and calls ExitProcess(5).
ARM64 packing requires a UPX release which implements win64/arm64 (5.2.1
is used by this sample); the installed UPX 4.2.4 supports the WinCE case.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

from make_upx_fixtures import PE, external_output


MESSAGE = b"trace sample: 5\r\n"
SECTION_SIZE = 0x1000
HEADER_SIZE = 0x400


def put16(data, offset, value):
    struct.pack_into("<H", data, offset, value)


def put32(data, offset, value):
    struct.pack_into("<I", data, offset, value)


def put64(data, offset, value):
    struct.pack_into("<Q", data, offset, value)


def arm32_code(pool):
    words = []

    def emit(word):
        words.append(word)

    def literal(register, address):
        instruction = 0x1000 + 4 * len(words)
        delta = address - (instruction + 8)
        if not 0 <= delta <= 0xFFF:
            raise ValueError("A32 literal outside instruction range")
        emit(0xE59F0000 | (register << 12) | delta)

    def call(slot):
        literal(12, slot)
        emit(0xE59CC000)  # ldr ip, [ip]: resolve the imported function.
        emit(0xE1A0E00F)  # mov lr, pc
        emit(0xE12FFF1C)  # bx ip

    emit(0xE92D4010)      # push {r4, lr}
    emit(0xE24DD008)      # sub sp, sp, #8: OVERLAPPED + bytes-written DWORD.
    emit(0xE3E0000A)      # mvn r0, #10: STD_OUTPUT_HANDLE (-11).
    call(pool[0])
    literal(1, pool[1])
    emit(0xE5911000)      # ldr r1, [r1]: consume relocated message pointer.
    emit(0xE3A02000 | len(MESSAGE))
    emit(0xE3A04000)      # mov r4, #0
    emit(0xE58D4000)      # str r4, [sp]: fifth WriteFile argument.
    emit(0xE28D3004)      # add r3, sp, #4: bytes-written pointer.
    call(pool[2])
    emit(0xE3A00005)      # mov r0, #5
    call(pool[3])
    emit(0xE1200070)      # bkpt #0: ExitProcess must not return.
    return struct.pack("<" + "I" * len(words), *words)


def arm64_code(pool):
    words = []

    def emit(word):
        words.append(word)

    def literal(register, address):
        instruction = 0x1000 + 4 * len(words)
        delta = address - instruction
        if delta & 3 or not -(1 << 20) <= delta < (1 << 20):
            raise ValueError("A64 literal outside instruction range")
        emit(0x58000000 | (((delta // 4) & 0x7FFFF) << 5) | register)

    def call(slot):
        literal(16, slot)
        emit(0xF9400210)  # ldr x16, [x16]
        emit(0xD63F0200)  # blr x16

    emit(0xA9BF7BFD)      # stp x29, x30, [sp, #-16]!
    emit(0x910003FD)      # mov x29, sp
    emit(0xD10043FF)      # sub sp, sp, #16
    emit(0x12800140)      # movn w0, #10: STD_OUTPUT_HANDLE (-11).
    call(pool[0])
    literal(1, pool[1])
    emit(0xF9400021)      # ldr x1, [x1]: consume relocated message pointer.
    emit(0x52800002 | (len(MESSAGE) << 5))
    emit(0x910023E3)      # add x3, sp, #8: bytes-written pointer.
    emit(0xAA1F03E4)      # mov x4, xzr: fifth WriteFile argument.
    call(pool[2])
    emit(0x528000A0)      # mov w0, #5
    call(pool[3])
    emit(0xD4200000)      # brk #0: ExitProcess must not return.
    return struct.pack("<" + "I" * len(words), *words)


def make_image(architecture):
    is64 = architecture == "arm64"
    width = 8 if is64 else 4
    base = 0x140000000 if is64 else 0x10000
    machine = 0xAA64 if is64 else 0x1C0
    subsystem = 3 if is64 else 9
    module = b"KERNEL32.dll\0" if is64 else b"COREDLL.dll\0"
    nt, opt = 0x80, 0x98
    optional_size = 240 if is64 else 224
    directory = opt + (112 if is64 else 96)
    section_table = opt + optional_size
    image = bytearray(HEADER_SIZE + 5 * SECTION_SIZE)

    def raw(rva):
        if not 0x1000 <= rva < 0x6000:
            raise ValueError("unexpected fixture RVA")
        return HEADER_SIZE + rva - 0x1000

    image[:2] = b"MZ"
    put16(image, 2, 0x90)
    put16(image, 4, 3)
    put16(image, 8, 4)
    put16(image, 0x18, 0x40)
    put32(image, 0x3C, nt)
    image[nt:nt + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, nt + 4, machine, 5, 0, 0, 0,
                     optional_size, 0x22 if is64 else 0x102)
    put16(image, opt, 0x20B if is64 else 0x10B)
    image[opt + 2] = 14
    put32(image, opt + 4, SECTION_SIZE)
    put32(image, opt + 8, SECTION_SIZE * 4)
    put32(image, opt + 16, 0x1000)
    put32(image, opt + 20, 0x1000)
    if is64:
        put64(image, opt + 24, base)
    else:
        put32(image, opt + 24, 0x3000)
        put32(image, opt + 28, base)
    put32(image, opt + 32, SECTION_SIZE)
    put32(image, opt + 36, 0x200)
    put16(image, opt + 40, 6 if is64 else 4)
    put16(image, opt + 48, 6 if is64 else 4)
    put32(image, opt + 56, 0x6000)
    put32(image, opt + 60, HEADER_SIZE)
    put16(image, opt + 68, subsystem)
    put16(image, opt + 70, 0x140)  # DYNAMIC_BASE | NX_COMPAT.
    if is64:
        for offset, value in ((72, 0x100000), (80, 0x1000), (88, 0x100000), (96, 0x1000)):
            put64(image, opt + offset, value)
        put32(image, opt + 108, 16)
    else:
        for offset, value in ((72, 0x100000), (76, 0x1000), (80, 0x100000), (84, 0x1000)):
            put32(image, opt + offset, value)
        put32(image, opt + 92, 16)
    sections = ((b".text", 0x60000020), (b".rdata", 0x40000040),
                (b".data", 0xC0000040), (b".idata", 0xC0000040), (b".reloc", 0x42000040))
    for index, (name, flags) in enumerate(sections):
        rva = 0x1000 * (index + 1)
        struct.pack_into("<8sIIIIIIHHI", image, section_table + index * 40,
                         name.ljust(8, b"\0"), SECTION_SIZE, rva, SECTION_SIZE,
                         raw(rva), 0, 0, 0, 0, flags)

    # One valid import descriptor plus its zero terminator.
    ilt, iat, dll_name, names = 0x4040, 0x4080, 0x40C0, 0x40E0
    struct.pack_into("<IIIII", image, raw(0x4000), ilt, 0, 0, dll_name, iat)
    image[raw(dll_name):raw(dll_name) + len(module)] = module
    for index, name in enumerate((b"ExitProcess", b"GetStdHandle", b"WriteFile")):
        encoded = b"\0\0" + name + b"\0"
        image[raw(names):raw(names) + len(encoded)] = encoded
        image[raw(ilt + width * index):raw(ilt + width * index) + width] = names.to_bytes(width, "little")
        image[raw(iat + width * index):raw(iat + width * index) + width] = names.to_bytes(width, "little")
        names += (len(encoded) + 1) & ~1
    struct.pack_into("<II", image, directory + 8, 0x4000, 40)
    struct.pack_into("<II", image, directory + 12 * 8, iat, width * 4)
    image[raw(0x2000):raw(0x2000) + len(MESSAGE)] = MESSAGE
    image[raw(0x3000):raw(0x3000) + width] = (base + 0x2000).to_bytes(width, "little")
    pool = [0x1100 + index * width for index in range(4)]
    pointers = (base + iat + width, base + 0x3000, base + iat + width * 2, base + iat)
    for address, value in zip(pool, pointers):
        image[raw(address):raw(address) + width] = value.to_bytes(width, "little")
    code = arm64_code(pool) if is64 else arm32_code(pool)
    if len(code) > 0x100:
        raise ValueError("fixture code overlaps literal pool")
    image[raw(0x1000):raw(0x1000) + len(code)] = code

    relocation_type = 10 if is64 else 3
    entries = [(relocation_type << 12) | (address & 0xFFF) for address in pool]
    relocation_data = struct.pack("<II4H", 0x1000, 16, *entries)
    relocation_data += struct.pack("<II2H", 0x3000, 12, relocation_type << 12, 0)
    image[raw(0x5000):raw(0x5000) + len(relocation_data)] = relocation_data
    struct.pack_into("<II", image, directory + 5 * 8, 0x5000, len(relocation_data))
    pe = PE(image)
    expected = [(relocation_type, address) for address in [*pool, 0x3000]]
    if [(entry["type"], entry["rva"]) for entry in pe.relocations()] != expected:
        raise ValueError("fixture relocation oracle mismatch")
    return bytes(image), dict(architecture=architecture, machine=machine,
        image_base=base, entry_rva=0x1000, pointer_width=width, subsystem=subsystem,
        expected_stdout=MESSAGE.decode("ascii"), expected_exit_code=5,
        literal_pool_rvas=pool, message_pointer_rva=0x3000,
        relocations=pe.relocations())


def invoke(command, success=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, timeout=90)
    if success and result.returncode:
        raise RuntimeError("command failed: %s\n%s%s" % (command, result.stdout, result.stderr))
    return dict(command=list(map(str, command)), returncode=result.returncode,
                stdout=result.stdout, stderr=result.stderr)


def generate(output, upx, architectures=("arm32", "arm64"), old_upx=None):
    output = external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"upx_version": invoke([upx, "--version"]), "cases": []}
    for architecture in architectures:
        case = output / architecture
        case.mkdir(parents=True, exist_ok=True)
        data, record = make_image(architecture)
        original, packed = case / "original.exe", case / "packed.exe"
        original.write_bytes(data)
        packed.unlink(missing_ok=True)
        record["packing"] = invoke([upx, "--best", "--strip-relocs=0", "--no-progress", "-q",
                                     "-o", packed, original])
        record["packed_test"] = invoke([upx, "-t", packed])
        oracle = case / "upx-oracle.exe"
        oracle.unlink(missing_ok=True)
        record["upx_unpack"] = invoke([upx, "-d", "-q", "-o", oracle, packed])
        oracle_pe = PE(oracle.read_bytes())
        if [(entry["type"], entry["rva"]) for entry in oracle_pe.relocations()] != [
                (entry["type"], entry["rva"]) for entry in record["relocations"]]:
            raise ValueError("official UPX unpack changed the relocation oracle")
        record.update(original=str(original), packed=str(packed), upx_oracle=str(oracle),
            original_sha256=hashlib.sha256(data).hexdigest(),
            packed_sha256=hashlib.sha256(packed.read_bytes()).hexdigest())
        if old_upx and architecture == "arm64":
            old_packed = case / "old-upx-attempt.exe"
            old_packed.unlink(missing_ok=True)
            record["old_upx_arm64_attempt"] = invoke([old_upx, "--best", "--strip-relocs=0",
                                                       "-q", "-o", old_packed, original], False)
        manifest["cases"].append(record)
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="external directory; executable output under ownCloud is rejected")
    parser.add_argument("--upx", type=Path, default=shutil.which("upx"))
    parser.add_argument("--architectures", nargs="+", choices=("arm32", "arm64"), default=("arm32", "arm64"))
    parser.add_argument("--old-upx", type=Path, help="optionally record an older UPX's ARM64 result")
    args = parser.parse_args()
    if not args.upx:
        parser.error("a UPX executable is required")
    print(json.dumps(generate(args.output, args.upx.resolve(), args.architectures,
                              args.old_upx.resolve() if args.old_upx else None), indent=2))


if __name__ == "__main__":
    main()
