#!/usr/bin/env python3
"""Create owned UPX PE fixtures in an explicitly selected external directory."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess


def align(value, alignment):
    if alignment <= 0:
        raise ValueError("invalid PE alignment")
    return (value + alignment - 1) // alignment * alignment


class PE:
    """Small, bounds-checked reader for the fixture oracle, independent of C code."""

    def __init__(self, data):
        self.data = bytearray(data)
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("missing DOS header")
        self.nt = self.u32(0x3C)
        if self.at(self.nt, 4) != b"PE\0\0":
            raise ValueError("missing PE signature")
        self.opt = self.nt + 24
        magic = self.u16(self.opt)
        if magic not in (0x10B, 0x20B):
            raise ValueError("unsupported PE optional header")
        self.width = 8 if magic == 0x20B else 4
        self.directory = self.opt + (112 if self.width == 8 else 96)
        self.base = self.number(self.opt + (24 if self.width == 8 else 28), self.width)
        self.entry = self.u32(self.opt + 16)
        self.section_alignment = self.u32(self.opt + 32)
        self.file_alignment = self.u32(self.opt + 36)
        self.image_size = self.u32(self.opt + 56)
        self.header_size = self.u32(self.opt + 60)
        self.section_table = self.opt + self.u16(self.nt + 20)
        self.sections = []
        for i in range(self.u16(self.nt + 6)):
            offset = self.section_table + i * 40
            name = self.at(offset, 8).split(b"\0", 1)[0].decode("ascii")
            virtual_size, rva, raw_size, raw = struct.unpack("<IIII", self.at(offset + 8, 16))
            self.at(raw, raw_size)
            self.sections.append(dict(name=name, header=offset, virtual_size=virtual_size,
                                      rva=rva, raw_size=raw_size, raw=raw))

    def at(self, offset, size):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError("PE field outside file: %x+%x" % (offset, size))
        return bytes(self.data[offset:offset + size])

    def number(self, offset, width):
        return int.from_bytes(self.at(offset, width), "little")

    def u16(self, offset):
        return self.number(offset, 2)

    def u32(self, offset):
        return self.number(offset, 4)

    def raw(self, rva, size=1):
        if rva < self.header_size and size <= self.header_size - rva:
            self.at(rva, size)
            return rva
        for section in self.sections:
            relative = rva - section["rva"]
            if 0 <= relative <= section["raw_size"] and size <= section["raw_size"] - relative:
                self.at(section["raw"] + relative, size)
                return section["raw"] + relative
        raise ValueError("RVA is not file-backed: %x+%x" % (rva, size))

    def relocations(self):
        """Return nonpadding entries, retaining file offsets for negative controls."""
        rva, size = struct.unpack("<II", self.at(self.directory + 40, 8))
        if not rva and not size:
            return []
        if not rva or not size:
            raise ValueError("incomplete relocation directory")
        cursor, end = 0, size
        result = []
        while cursor < end:
            block = self.raw(rva + cursor, 8)
            page, length = struct.unpack("<II", self.at(block, 8))
            if page & 0xFFF or length < 8 or length & 1 or length > end - cursor:
                raise ValueError("malformed base-relocation block")
            for index in range((length - 8) // 2):
                entry_offset = self.raw(rva + cursor + 8 + index * 2, 2)
                encoded = self.u16(entry_offset)
                kind, target = encoded >> 12, page + (encoded & 0xFFF)
                if kind == 0:
                    continue
                width = {3: 4, 10: 8}.get(kind)
                if width is None or width != self.width:
                    raise ValueError("unexpected relocation type %d for PE%d" % (kind, self.width * 8))
                if target > self.image_size or width > self.image_size - target:
                    raise ValueError("relocation target outside image")
                value = self.number(self.raw(target, width), width)
                result.append(dict(type=kind, rva=target, value=value, entry_offset=entry_offset))
            cursor += length
        return sorted(result, key=lambda item: (item["rva"], item["type"]))


def external_output(path):
    path = Path(path).expanduser().resolve()
    synced = (Path.home() / "ownCloud").resolve()
    if path == synced or synced in path.parents or any(p.name == "ownCloud" for p in [path, *path.parents]):
        raise ValueError("executable fixtures must be generated outside ownCloud")
    return path


def patch_pe64(data):
    """Add two consumed DIR64 pointers to the committed no-CRT trace sample."""
    pe = PE(data)
    if pe.width != 8 or pe.base != 0x140000000 or pe.entry != 0x103A or pe.relocations():
        raise ValueError("unexpected PE64 baseline fixture")
    instructions = ((0x1050, bytes.fromhex("48 8d 0d b1 0f 00 00"), 0x2040, 0x2008),
                    (0x1093, bytes.fromhex("48 8d 0d 66 0f 00 00"), 0x2048, 0x2000))
    for address, expected, pointer_rva, pointee in instructions:
        raw = pe.raw(address, len(expected))
        if pe.at(raw, len(expected)) != expected:
            raise ValueError("PE64 baseline instruction changed at RVA %x" % address)
        pointer_raw = pe.raw(pointer_rva, 8)
        if pe.at(pointer_raw, 8) != b"\0" * 8:
            raise ValueError("PE64 pointer slot is not unused padding")
        pe.data[raw:raw + 7] = b"\x48\x8b\x0d" + struct.pack("<i", pointer_rva - (address + 7))
        struct.pack_into("<Q", pe.data, pointer_raw, pe.base + pointee)
    rdata = next(section for section in pe.sections if section["name"] == ".rdata")
    if rdata["rva"] != 0x2000 or rdata["virtual_size"] != 0x40:
        raise ValueError("PE64 .rdata layout changed")
    struct.pack_into("<I", pe.data, rdata["header"] + 8, 0x50)
    header = pe.section_table + len(pe.sections) * 40
    if header + 40 > pe.header_size or any(pe.at(header, 40)):
        raise ValueError("no unused section-header slot")
    relocation_rva = align(pe.image_size, pe.section_alignment)
    relocation_raw = align(len(pe.data), pe.file_alignment)
    raw_size = align(12, pe.file_alignment)
    pe.data.extend(b"\0" * (relocation_raw + raw_size - len(pe.data)))
    struct.pack_into("<IIHH", pe.data, relocation_raw, 0x2000, 12, 0xA040, 0xA048)
    struct.pack_into("<8sIIIIIIHHI", pe.data, header, b".reloc\0\0", 12,
                     relocation_rva, raw_size, relocation_raw, 0, 0, 0, 0, 0x42000040)
    struct.pack_into("<H", pe.data, pe.nt + 6, len(pe.sections) + 1)
    struct.pack_into("<H", pe.data, pe.nt + 22, pe.u16(pe.nt + 22) & ~1)
    struct.pack_into("<I", pe.data, pe.opt + 8, pe.u32(pe.opt + 8) + raw_size)
    struct.pack_into("<I", pe.data, pe.opt + 56, align(relocation_rva + 12, pe.section_alignment))
    struct.pack_into("<I", pe.data, pe.opt + 64, 0)  # Recompute or leave checksum optional.
    struct.pack_into("<II", pe.data, pe.directory + 40, relocation_rva, 12)
    actual = [(entry["type"], entry["rva"]) for entry in PE(pe.data).relocations()]
    if actual != [(10, 0x2040), (10, 0x2048)]:
        raise ValueError("PE64 fixture does not have exactly the two consumed DIR64 entries")
    return bytes(pe.data)


def generate(fixtures, output, upx):
    fixtures, output = Path(fixtures).resolve(), external_output(output)
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"upx": str(upx), "cases": []}
    for bits in (32, 64):
        case = output / ("pe%d" % bits)
        case.mkdir(parents=True, exist_ok=True)
        baseline = (fixtures / ("test_trace%d.exe" % bits)).read_bytes()
        data = patch_pe64(baseline) if bits == 64 else baseline
        pe = PE(data)
        entries = pe.relocations()
        if bits == 32 and [(entry["type"], entry["rva"]) for entry in entries] != [
                (3, value) for value in (0x1012, 0x1036, 0x104D, 0x1059, 0x1064, 0x1096, 0x10A0, 0x10A9)]:
            raise ValueError("PE32 baseline relocation list changed")
        original, packed = case / "original.exe", case / "packed.exe"
        original.write_bytes(data)
        packed.unlink(missing_ok=True)
        result = subprocess.run([str(upx), "--best", "--no-progress", "-q", "-o", str(packed), str(original)],
                                capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError("UPX packing failed: " + result.stdout + result.stderr)
        subprocess.run([str(upx), "-t", str(packed)], check=True, capture_output=True, timeout=30)
        manifest["cases"].append(dict(bits=bits, original=str(original), packed=str(packed),
            original_sha256=hashlib.sha256(data).hexdigest(),
            packed_sha256=hashlib.sha256(packed.read_bytes()).hexdigest(),
            image_base=pe.base, entry_rva=pe.entry, relocations=entries))
    (output / "fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="external directory for generated executable fixtures")
    parser.add_argument("--fixtures", type=Path,
                        default=Path(__file__).resolve().parents[2] / "xxdebug/tests/fixtures/bin")
    parser.add_argument("--upx", default=shutil.which("upx"))
    args = parser.parse_args()
    if not args.upx:
        parser.error("UPX executable is required")
    print(json.dumps(generate(args.fixtures, args.output, args.upx), indent=2))


if __name__ == "__main__":
    main()
