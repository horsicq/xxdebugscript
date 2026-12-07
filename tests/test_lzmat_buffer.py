#!/usr/bin/env python3
"""Owned raw LZMAT Binary APIs on both adapters; never launch target code."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zlib


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, cwd):
    p = subprocess.run([str(x) for x in command], cwd=cwd, capture_output=True, text=True, timeout=40)
    result = {'command': [str(x) for x in command], 'cwd': str(cwd), 'exit_code': p.returncode,
              'stdout': p.stdout, 'stderr': p.stderr}
    assert p.returncode == 0 and not p.stderr, result
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cli', type=Path, required=True)
    ap.add_argument('--codec', type=Path, required=True)
    ap.add_argument('--work', type=Path, required=True)
    a = ap.parse_args()
    a.work = a.work.resolve()
    assert not a.work.is_relative_to(Path('/home/hors/ownCloud'))
    a.work.mkdir(parents=True, exist_ok=True)
    vectors = a.work / 'vectors'
    vectors.mkdir(exist_ok=True)
    generated = run([a.codec.resolve(), '--vectors', vectors], a.work)
    assert 'page_guards=1' in generated['stdout'] or 'linux' not in __import__('sys').platform
    cases = json.loads((vectors / 'vectors.json').read_text())
    assert len(cases) == 26
    report = {'scope': 'Owned byte buffers only; neither adapter launches a target, VM, or CLR/BCL.',
              'generator': generated, 'records': []}
    for adapter in ['emul', 'debug-emul']:
        root = a.work / adapter
        root.mkdir(exist_ok=True)
        for index, case in enumerate(cases):
            source = vectors / case['input']
            expected = (vectors / case['expected']).read_bytes()
            before = sha(source)
            output = root / ('decoded-' + str(index) + '.bin')
            output.unlink(missing_ok=True)
            script = root / 'decode.ds'
            maximum = 0x1000000 if index == 0 else len(expected) + 4096
            crc = zlib.crc32(source.read_bytes())
            script.write_text('function init(){var s=Binary.copy(),a=Binary.decompressLzmat(' + str(maximum) + '),'
                'b=s.decompressLzmat(' + str(maximum) + '),c=Binary.slice(0,Binary.size()).decompressLzmat(' + str(maximum) + ');'
                'if(a==null||b==null||c==null||a.size()!=' + str(len(expected)) + '||a.crc32()!=b.crc32()||a.crc32()!=c.crc32())throw "LZMAT output";'
                'if(s.crc32()!=' + str(crc) + '||Binary.copy().crc32()!=' + str(crc) + ')throw "source changed";'
                'if(!a.save(' + json.dumps(str(output)) + '))throw "save";'
                'if(s.decompressLzmat(0)!=null||s.decompressLzmat(-1)!=null||s.decompressLzmat(1.5)!=null||'
                's.decompressLzmat("1")!=null||s.decompressLzmat(null)!=null||s.decompressLzmat()!=null||'
                's.decompressLzmat(0x10000001)!=null||s.decompressLzmat(10,1)!=null||'
                'Binary.decompressLzmat(0)!=null||Binary.decompressLzmat()!=null)throw "arguments";'
                + ('if(s.decompressLzmat(' + str(len(expected) - 1) + ')!=null)throw "capacity is not an early stop";' if len(expected) > 1 else '')
                + '}\n')
            record = run([a.cli.resolve(), '--' + adapter, '--script', script, source], root)
            assert output.read_bytes() == expected and sha(source) == before
            record.update({'adapter': adapter, 'case': case['name'], 'input_sha256': before,
                           'output_sha256': sha(output), 'output_bytes': len(expected), 'passed': True})
            report['records'].append(record)
        invalid = {'empty': b'', 'missing-length': b'A\x80\x00', 'short-distance-truncated': b'A\x80\x01',
                   'length8-truncated': b'A\x80\x00\x0f', 'length16-truncated': b'A\x80\x00\xff\x0f',
                   'distance-before-output': b'A\x80\xfe\x00',
                   'raw-copy-truncated': b'A\x80\x00\xff\xff\xff\x0f' + bytes(31)}
        script = root / 'reject.ds'
        script.write_text('function init(){if(Binary.decompressLzmat(0x1000)!=null||Binary.copy().decompressLzmat(0x1000)!=null)throw "malformed raw stream";}\n')
        for name, data in invalid.items():
            source = root / (name + '.lzmat')
            source.write_bytes(data)
            before = sha(source)
            record = run([a.cli.resolve(), '--' + adapter, '--script', script, source], root)
            assert sha(source) == before
            record.update({'adapter': adapter, 'case': name, 'input_sha256': before, 'rejected': True, 'passed': True})
            report['records'].append(record)
    report['passed'] = True
    (a.work / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': True, 'cases': len(report['records']), 'report': str(a.work / 'results.json')}))


if __name__ == '__main__':
    main()
