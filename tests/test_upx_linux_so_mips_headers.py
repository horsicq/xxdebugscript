#!/usr/bin/env python3
"""Exercise bounded MIPS UPX header-decoder failures with owned packet copies."""
import argparse
import json
from pathlib import Path
import struct
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--script", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if "ownCloud" in output.parts or output.exists():
        raise ValueError("choose a fresh external directory")
    output.mkdir(parents=True)
    rows = []
    for architecture, endian in (("mipsel", "<"), ("mips", ">")):
        original = (args.fixtures / architecture / "libowned-upx.so").read_bytes()
        # Resolve DT_INIT and its descriptor through the packet's own PHDRs.
        phoff = struct.unpack_from(endian + "I", original, 28)[0]
        phnum = struct.unpack_from(endian + "H", original, 44)[0]
        programs = [struct.unpack_from(endian + "8I", original, phoff + i * 32) for i in range(phnum)]
        loads = [p for p in programs if p[0] == 1]
        dynamic = next(p for p in programs if p[0] == 2)

        def file_offset(address, size):
            matches = [p[1] + address - p[2] for p in loads
                       if p[2] <= address and address - p[2] <= p[4] and size <= p[4] - (address - p[2])]
            if len(matches) != 1:
                raise ValueError("ambiguous owned mapping")
            return matches[0]

        entries = list(struct.iter_unpack(endian + "2I", original[dynamic[1]:dynamic[1] + dynamic[4]]))
        init = next(value for tag, value in entries if tag == 12)
        descriptor = file_offset(init - 16, 16)
        prefix = struct.unpack_from(endian + "I", original, descriptor + 12)[0]
        info = file_offset(prefix, 36)
        for name in ("codec", "filter", "short-input", "invalid-offset", "oversized-prefix"):
            data = bytearray(original)
            if name == "codec":
                data[info + 32] = 8
            elif name == "filter":
                data[info + 33] = 1
            elif name == "short-input":
                struct.pack_into(endian + "I", data, info + 28, 1)
            elif name == "invalid-offset":
                data[info + 36:info + 40] = b"\0" * 4
            else:
                struct.pack_into(endian + "I", data, info + 24, 0x100001)
            for adapter in ("--emul", "--debug-emul"):
                work = output / (architecture + adapter + "-" + name)
                work.mkdir()
                packet = work / "invalid.so"
                packet.write_bytes(data)
                command = list(map(str, [args.cli.resolve(), adapter, "--script", args.script.resolve(), packet]))
                result = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=30)
                if result.returncode == 0 or (work / "unpacked.so").exists() or not result.stderr:
                    raise AssertionError("malformed header accepted: " + str(work))
                rows.append(dict(architecture=architecture, adapter=adapter, case=name, command=command,
                                 returncode=result.returncode, stdout=result.stdout, stderr=result.stderr, passed=True))
    (output / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(json.dumps(dict(cases=len(rows), passed=True, results=str(output / "results.json"))))


if __name__ == "__main__":
    main()
