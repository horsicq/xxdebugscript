#!/usr/bin/env python3
"""Verify bounded, known-size LZMA buffers through both script adapters."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    if 'ownCloud' in work.parts:
        raise ValueError('generated fixtures must stay outside ownCloud')
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix='lzma-', dir=work))
    plain = (b'owned lzma buffer\0\xff\x80' * 0x400) + bytes(range(0x100))
    encoded = bytearray(lzma.compress(plain, format=lzma.FORMAT_ALONE))
    encoded[5:13] = struct.pack('<Q', len(plain))
    valid = run / 'input.lzma'
    valid.write_bytes(encoded)
    script = run / 'decode.ds'
    script.write_text('function init(){var a=Binary.copy(),b=a.decompressLzma(0x1000000);'
        'if(b==null||b.size()!=' + str(len(plain)) + ')throw "decode";'
        'if(!b.save("decoded.bin"))throw "save";'
        'if(a.size()!=Binary.size()||a.read(0)!=Binary.readU8(0))throw "input changed";'
        'if(a.decompressLzma(0)!=null||a.decompressLzma(1)!=null||a.decompressLzma(-1)!=null||'
        'a.decompressLzma(1.5)!=null||a.decompressLzma("1")!=null||a.decompressLzma(0x10000001)!=null||'
        'a.decompressLzma()!=null||a.decompressLzma(0x1000000,1)!=null)throw "bounds";}')
    negatives = [('short', encoded[:17])]
    for name, offset, value in [('bad-properties', 0, b'\xff'), ('dictionary-cap', 1, struct.pack('<I', 0x2000000)),
                               ('unknown-size', 5, b'\xff' * 8), ('zero-size', 5, b'\0' * 8),
                               ('output-cap', 5, struct.pack('<Q', 0x1000001)), ('bad-range-start', 13, b'\xff')]:
        data = bytearray(encoded)
        data[offset:offset + len(value)] = value
        negatives.append((name, data))
    negatives.append(('cut-stream', encoded[:len(encoded) // 2]))
    failed = run / 'reject.ds'
    failed.write_text('function init(){if(Binary.copy().decompressLzma(0x1000000)!=null)throw "invalid stream accepted";}')
    rows = []
    for adapter in ('--emul', '--debug-emul'):
        folder = run / adapter[2:]
        folder.mkdir()
        for name, data in [('valid', encoded), *negatives]:
            sample = folder / (name + '.lzma')
            sample.write_bytes(data)
            command = list(map(str, [args.cli, adapter, '--script', script if name == 'valid' else failed, sample]))
            result = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=30)
            if result.returncode:
                raise AssertionError(json.dumps(dict(command=command, stdout=result.stdout, stderr=result.stderr)))
            if name == 'valid' and (folder / 'decoded.bin').read_bytes() != plain:
                raise AssertionError('decoded bytes differ')
            rows.append(dict(adapter=adapter, case=name, passed=True))
    (run / 'results.json').write_text(json.dumps(rows, indent=2) + '\n')
    print(json.dumps(dict(passed=True, cases=len(rows), report=str(run / 'results.json'))))


if __name__ == '__main__':
    main()
