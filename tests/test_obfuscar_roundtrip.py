#!/usr/bin/env python3
"""Genuine Obfuscar -> .ds inverse -> independent metadata and behavior checks."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


def invoke(command, work, success=True):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=180)
    row = dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    if success and result.returncode:
        raise AssertionError(json.dumps(row, indent=2))
    return row


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def controls(image, info):
    data = image.read_bytes()
    rows = [('truncated', data[:0x40])]
    def change(name, offset, value):
        copy = bytearray(data)
        copy[offset:offset + len(value)] = value
        rows.append((name, bytes(copy)))
    change('bad-dos', 0, b'NZ')
    change('bad-metadata-signature', info['metadataOffset'], b'BSJX')
    cli = info['cliOffset']
    change('strong-name-flag', cli + 16, struct.pack('<I', struct.unpack_from('<I', data, cli + 16)[0] | 8))
    change('native-entry-flag', cli + 16, struct.pack('<I', struct.unpack_from('<I', data, cli + 16)[0] | 0x10))
    change('mixed-mode', cli + 16, struct.pack('<I', struct.unpack_from('<I', data, cli + 16)[0] & ~1))
    change('strong-name-directory', cli + 32, struct.pack('<II', 0x2000, 0x80))
    ctor = next(m for m in info['methods'] if m['name'] == '.cctor')
    key = next(i for i in ctor['instructions'] if i['op'] == 'ldc.i4' and
               struct.unpack_from('<I', data, ctor['ilOffset'] + i['offset'] + 1)[0] == 0xaa)
    change('wrong-string-codec-key', ctor['ilOffset'] + key['offset'] + 1, b'\xab')
    worker = next(m for m in info['methods'] if m['signature'] == '00030E080808')
    first = next(i for i in worker['instructions'] if i['op'] == 'call')
    change('wrong-string-worker', worker['ilOffset'] + first['offset'], b'\x00')
    getter = next(m for m in info['methods'] if m['signature'] == '00000E')
    change('invalid-getter-token', getter['ilOffset'] + getter['instructions'][-2]['offset'] + 1, b'\xff\xff\xff\x06')
    # The hidden getter's last three ldc.i4 constants are index/start/count.
    constants = [i for i in getter['instructions'] if i['op'] == 'ldc.i4']
    change('out-of-range-string', getter['ilOffset'] + constants[-1]['offset'] + 1, b'\xff\xff\xff\x7f')
    rows.append(('overlay', data + b'owned-negative-overlay'))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--samples', type=Path, required=True)
    parser.add_argument('--obfuscar', type=Path, required=True)
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fixtures', type=int, default=2)
    args = parser.parse_args()
    samples = args.samples.resolve(strict=True)
    sys.path.insert(0, str(samples / "samples"))
    generator = module('obfuscar_fixture', samples / 'samples/make_obfuscar_fixtures.py')
    output = generator.external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='obfuscar-', dir=output))
    report = dict(work=str(work), cases=[], negatives=[], fixtures=[], static_only=True)
    report_path = work / 'results.json'
    try:
        oracle_source = Path(__file__).with_name('obfuscar_oracle')
        oracle_project = work / 'oracle-project'
        shutil.copytree(oracle_source, oracle_project)
        oracle_output = work / 'oracle'
        report['oracle_build'] = invoke([args.dotnet, 'build', oracle_project / 'ObfuscarOracle.csproj',
            '-c', 'Release', '-o', oracle_output, '--nologo'], work)
        oracle = oracle_output / 'ObfuscarOracle.dll'
        for ordinal in range(args.fixtures):
            fixture = generator.prepare(work / ('fixture-%u' % ordinal), args.obfuscar, args.dotnet)
            report['fixtures'].append(fixture)
            clean, protected = Path(fixture['original']), Path(fixture['obfuscated'])
            inspection = invoke([args.dotnet, oracle, 'inspect', protected], work)
            info = json.loads(inspection['stdout'])
            for adapter in ('--emul', '--debug-emul'):
                case = work / ('case-%u%s' % (ordinal, adapter))
                case.mkdir()
                outfile = 'deobfuscated.dll' if adapter == '--emul' else 'custom-name.dll'
                command = [args.cli, adapter, '--script', samples / 'debugscripts/PE/protector_Obfuscar_dotnet.ds']
                if outfile != 'deobfuscated.dll':
                    command += ['--options', 'OUTFILE="custom-name.dll";']
                script = invoke([*command, protected], case)
                recovered = case / outfile
                comparison = invoke([args.dotnet, oracle, 'compare', clean, protected, recovered], case)
                compared = json.loads(comparison['stdout'])
                runs = []
                for execution in fixture['executions']:
                    row = invoke([args.dotnet, 'exec', '--runtimeconfig', fixture['runtimeconfig'],
                        recovered, *execution['arguments']], case)
                    if row['stdout'] != execution['expected_stdout']:
                        raise AssertionError('recovered managed program behavior differs')
                    runs.append(row)
                report['cases'].append(dict(ordinal=ordinal, adapter=adapter, script=script,
                    output=str(recovered), output_sha256=generator.sha(recovered),
                    comparison=compared, comparison_command=comparison['command'], executions=runs, passed=True))
            if ordinal == 0:
                for name, content in [('clean', clean.read_bytes()), *controls(protected, info)]:
                    for adapter in ('--emul', '--debug-emul'):
                        negative = work / ('negative-' + name + adapter)
                        negative.mkdir()
                        sample = negative / 'input.dll'
                        sample.write_bytes(content)
                        row = invoke([args.cli, adapter, '--script', samples / 'debugscripts/PE/protector_Obfuscar_dotnet.ds', sample], negative, False)
                        if row['returncode'] == 0 or (negative / 'deobfuscated.dll').exists():
                            raise AssertionError('unsupported/malformed input was accepted: ' + name + adapter)
                        report['negatives'].append(dict(name=name, adapter=adapter, **row, passed=True))
        report['passed'] = True
    finally:
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps(dict(passed=True, cases=len(report['cases']), negatives=len(report['negatives']), report=str(report_path))))


if __name__ == '__main__':
    main()
