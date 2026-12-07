#!/usr/bin/env python3
"""Additional DOS UPX coverage; all generated executable files stay external."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--helper', type=Path, required=True)
    parser.add_argument('--legacy-fixtures', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--upx', type=Path, default=Path('/usr/bin/upx'))
    parser.add_argument('--skip-lzma', action='store_true')
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.source / 'samples'))
    from make_upx_dos_fixtures import MESSAGE, MZ, generate, compare_mz
    from make_upx_fixtures import external_output
    sys.path.insert(0, str(args.source / 'tests'))
    from upx_dos_roundtrip import helper_command
    output = external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    evidence = dict(cases=[], rejected=[])

    def run(command, cwd, success=True):
        result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True, timeout=120)
        record = dict(command=list(map(str, command)), returncode=result.returncode,
                      stdout=result.stdout.decode('utf-8', 'replace'), stderr=result.stderr.decode('utf-8', 'replace'))
        if bool(result.returncode == 0) != success:
            raise AssertionError(record)
        return record

    fixtures = generate(output / 'fixtures', args.upx, variants=('default',))
    for fixture in fixtures['cases']:
        kind = fixture['format']
        original = Path(fixture['original']).read_bytes()
        packed = Path(fixture['packed_variants'][0]['packed'])
        variants = [('rebased-nrv', packed)]
        if kind == 'mz' and not args.skip_lzma:
            lzma = output / 'packed-lzma.exe'
            lzma.unlink(missing_ok=True)
            run([args.upx, '-9', '--lzma', '-q', '-o', lzma, fixture['original']], output)
            run([args.upx, '-t', lzma], output)
            variants.append(('rebased-lzma', lzma))
        for name, source in variants:
            for flag in ('--emul', '--debug-emul'):
                directory = output / (kind + '-' + name + flag)
                directory.mkdir(exist_ok=True)
                target = directory / ('unpacked.' + fixture['extension'])
                target.unlink(missing_ok=True)
                sample = args.source / 'debugscripts' / ('COM/packer_UPX_com.ds' if kind == 'com' else 'MSDOS/packer_UPX_msdos.ds')
                unpack = run([args.cli, flag, '--image-base', '0x10000', '--script', sample, source], directory)
                rebuilt = target.read_bytes()
                if kind == 'com':
                    assert rebuilt == original
                else:
                    compare_mz(MZ(original), MZ(rebuilt))
                executions = [run(helper_command(args.helper, target, fixture, base), directory)
                              for base in (0, 0x10000, 0x18000)]
                evidence['cases'].append(dict(name=kind + '-' + name, adapter=flag, unpack=unpack,
                    sha256=hashlib.sha256(rebuilt).hexdigest(), executions=executions))

        # A checksum failure or mistyped option must fail before creating a file.
        damaged = bytearray(packed.read_bytes())
        header = damaged.index(b'UPX!')
        damaged[header + (22 if kind == 'com' else 27)] ^= 0x40
        corrupt = output / ('corrupt.' + fixture['extension'])
        corrupt.write_bytes(damaged)
        for name, source, options in [('checksum', corrupt, ''), ('typed-option', packed, 'MAX_IMAGE_SIZE=true')]:
            directory = output / (kind + '-reject-' + name)
            directory.mkdir(exist_ok=True)
            target = directory / ('unpacked.' + fixture['extension'])
            target.unlink(missing_ok=True)
            sample = args.source / 'debugscripts' / ('COM/packer_UPX_com.ds' if kind == 'com' else 'MSDOS/packer_UPX_msdos.ds')
            rejected = run([args.cli, '--emul', '--options', options, '--script', sample, source], directory, False)
            assert not target.exists()
            evidence['rejected'].append(dict(format=kind, name=name, execution=rejected))

        if kind == 'mz':
            tail = b'DOS OVERLAY\x00\xff\x10\x00\x7f'
            with_overlay = output / 'packed-overlay.exe'
            with_overlay.write_bytes(packed.read_bytes() + tail)
            for keep in (False, True):
                directory = output / ('overlay-' + str(keep))
                directory.mkdir(exist_ok=True)
                target = directory / 'unpacked.exe'
                target.unlink(missing_ok=True)
                unpack = run([args.cli, '--debug-emul', '--options', 'ADD_OVERLAY=' + str(keep).lower(),
                    '--script', args.source / 'debugscripts/MSDOS/packer_UPX_msdos.ds', with_overlay], directory)
                rebuilt = MZ(target.read_bytes())
                compare_mz(MZ(original), rebuilt)
                assert rebuilt.data[rebuilt.declared_size:] == (tail if keep else b'')
                execution = run(helper_command(args.helper, target, fixture, 0x18000), directory)
                evidence['cases'].append(dict(name='overlay-' + str(keep), unpack=unpack, execution=execution))

    # The existing original is an independent zero-relocation program with a guest INT3.
    original = MZ((args.legacy_fixtures / 'test_mz.exe').read_bytes())
    assert not original.relocations
    packed = output / 'zero-packed.exe'
    packed.write_bytes((args.legacy_fixtures / 'test_mz_upx.exe').read_bytes())
    for flag in ('--emul', '--debug-emul'):
        directory = output / ('zero-relocs' + flag)
        directory.mkdir(exist_ok=True)
        target = directory / 'unpacked.exe'
        target.unlink(missing_ok=True)
        unpack = run([args.cli, flag, '--script', args.source / 'debugscripts/MSDOS/packer_UPX_msdos.ds', packed], directory)
        compare_mz(original, MZ(target.read_bytes()))
        executions = []
        for base in (0, 0x10000, 0x18000):
            result = run([args.cli, '--debug-emul', '--capture', '--image-base', hex(base), target], directory)
            assert 'hello from mz' in result['stdout'] and '[exited] code=7' in result['stdout']
            executions.append(result)
        evidence['cases'].append(dict(name='zero-relocations', adapter=flag, unpack=unpack, executions=executions))

    # Also use no relocations with a file-backed stack at the module end.
    # Derive DS/ES from CS, so no segment immediate requires a fixup.
    original_data = bytearray((output / 'fixtures/mz/original.exe').read_bytes())
    image = MZ(original_data)
    code = bytes.fromhex('0e 58 05 f0 01 8e d8 05 10 00 8e c0 bb 01 00 b9')
    code += struct.pack('<H', len(MESSAGE))
    code += bytes.fromhex('ba 20 00 b4 40 cd 21 26 a0 00 00 b4 4c cd 21 f4')
    struct.pack_into('<H', original_data, 6, 0)
    original_data[image.header_size + 0x120:image.header_size + 0x120 + len(code)] = code
    original_path = output / 'zero-stack-original.exe'
    original_path.write_bytes(original_data)
    original = MZ(original_data)
    for method in (('default', []) , ('lzma', ['--lzma'])):
        if args.skip_lzma and method[0] == 'lzma':
            continue
        packed = output / ('zero-stack-' + method[0] + '.exe')
        packed.unlink(missing_ok=True)
        run([args.upx, '-9', '-q'] + method[1] + ['-o', packed, original_path], output)
        run([args.upx, '-t', packed], output)
        for flag in ('--emul', '--debug-emul'):
            directory = output / ('zero-stack-' + method[0] + flag)
            directory.mkdir(exist_ok=True)
            target = directory / 'unpacked.exe'
            target.unlink(missing_ok=True)
            unpack = run([args.cli, flag, '--image-base', '0x10000', '--script',
                          args.source / 'debugscripts/MSDOS/packer_UPX_msdos.ds', packed], directory)
            compare_mz(original, MZ(target.read_bytes()))
            executions = []
            for base in (0, 0x10000, 0x18000):
                result = run([args.cli, '--debug-emul', '--capture', '--image-base', hex(base), target], directory)
                assert 'dos upx sample: 7' in result['stdout'] and '[exited] code=7' in result['stdout']
                executions.append(result)
            evidence['cases'].append(dict(name='zero-stack-' + method[0], adapter=flag, unpack=unpack, executions=executions))
    evidence['passed'] = True
    (output / 'extra-results.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('PASS %d additional unpack cases; %d rejected invalid scripts/inputs' %
          (len(evidence['cases']), len(evidence['rejected'])))


if __name__ == '__main__':
    main()
