#!/usr/bin/env python3
"""Run genuine GitHub .NET producers, their .ds inverses and a separate CIL oracle."""
import argparse
import importlib.util
import json
from pathlib import Path
from script_paths import resolve_script
import shutil
import struct
import subprocess
import sys
import tempfile


def invoke(command, cwd, success=True):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=240)
    row = dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    if success and result.returncode:
        raise AssertionError(json.dumps(row, indent=2))
    return row


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare(samples, output, profile, dotnet, ordinal):
    kind = profile['generator']
    if kind == 'modern':
        m = load('modern_fixture', samples / 'samples/make_dotnet_modern_fixtures.py')
        return m.prepare(output, profile['kind'], profile['tool'], dotnet, **({'producer_version': profile['producer_version']} if 'producer_version' in profile else {}))
    if kind == 'cloak':
        m = load('cloak_fixture', samples / 'samples/make_cloak_fixtures.py')
        return m.prepare(output, profile['source'], dotnet, **({'source_commit': profile['source_commit']} if 'source_commit' in profile else {}))
    if kind == 'legacy':
        m = load('legacy_fixture', samples / 'samples/make_dotnet_legacy_fixtures.py')
        return m.prepare(output, profile['kind'], profile['source'], profile['mono'], profile['mcs'], profile.get('dnlib'))
    if kind == 'confuser':
        m = load('confuser_fixture', samples / 'samples/make_confuser_fixtures.py')
        options = {key: profile[key] for key in ('producer_version', 'reference_directory') if key in profile}
        return m.prepare(output, profile['mono'], profile['mcs'], profile['tool'], 'github-owned-%u' % ordinal, profile['family'], **options)
    if kind == 'murky':
        m = load('murky_fixture', samples / 'samples/make_murkystrings_fixtures.py')
        return m.prepare(output, profile['source'], dotnet, **({'source_commit': profile['source_commit']} if 'source_commit' in profile else {}))
    if kind == 'obfuscar':
        m = load('obfuscar_fixture', samples / 'samples/make_obfuscar_fixtures.py')
        options = {key: profile[key] for key in ('version', 'mono', 'mcs', 'tool_sha256', 'roll_forward', 'assembly_search_paths', 'producer_options') if key in profile}
        return m.prepare(output, profile['tool'], dotnet, **options)
    raise ValueError('unknown producer generator')


def negatives(source, inspection):
    data = source.read_bytes()
    rows = [('truncated', data[:0x40])]
    for name, offset, value in [('bad-dos', 0, b'NZ'),
        ('bad-metadata', inspection['metadataOffset'], b'BSJX'),
        ('signed', inspection['cliOffset'] + 16, struct.pack('<I', struct.unpack_from('<I', data, inspection['cliOffset'] + 16)[0] | 8)),
        ('native-entry', inspection['cliOffset'] + 16, struct.pack('<I', struct.unpack_from('<I', data, inspection['cliOffset'] + 16)[0] | 0x10))]:
        copy = bytearray(data)
        copy[offset:offset + len(value)] = value
        rows.append((name, bytes(copy)))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--samples', type=Path, required=True)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fixtures', type=int, default=2)
    args = parser.parse_args()
    samples = args.samples.resolve(strict=True)
    sys.path.insert(0, str(samples / "samples"))
    output = load('external_guard', samples / 'samples/make_upx_fixtures.py').external_output(args.output)
    output.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='github-dotnet-', dir=output))
    inputs = json.loads(args.inputs.read_text())
    report = dict(work=str(work), inputs=str(args.inputs), cases=[], negatives=[], fixtures=[], profiles=inputs['profiles'])
    try:
        project = work / 'oracle-project'
        shutil.copytree(Path(__file__).with_name('obfuscar_oracle'), project)
        report['oracle_build'] = invoke([args.dotnet, 'build', project / 'ObfuscarOracle.csproj', '-c', 'Release', '-o', work / 'oracle', '--nologo'], work)
        oracle = work / 'oracle/ObfuscarOracle.dll'
        for profile in inputs['profiles']:
            for ordinal in range(args.fixtures):
                fixture = prepare(samples, work / (profile['id'] + '-%u' % ordinal), profile, args.dotnet, ordinal)
                report['fixtures'].append(dict(profile_id=profile['id'], ordinal=ordinal, fixture=fixture))
                clean, protected = Path(fixture['original']), Path(fixture['obfuscated'])
                inspection = json.loads(invoke([args.dotnet, oracle, 'inspect', protected], work)['stdout'])
                for adapter in ('--emul', '--debug-emul'):
                    folder = work / ('case-' + profile['id'] + '-%u' % ordinal + adapter)
                    folder.mkdir()
                    outfile = 'recovered.exe' if profile.get('mono') else 'recovered.dll'
                    script = invoke([args.cli, adapter, '--script', resolve_script(samples / 'debugscripts/PE', profile['script']), '--options', 'OUTFILE="' + outfile + '";', protected], folder)
                    recovered = folder / outfile
                    comparison = invoke([args.dotnet, oracle, 'compare-profile', profile['id'], clean, protected, recovered], folder)
                    rows = []
                    for execution in fixture['executions']:
                        if profile.get('mono'):
                            command = [profile['mono'], recovered, *execution['arguments']]
                        else:
                            command = [args.dotnet, 'exec', '--runtimeconfig', fixture['runtimeconfig'], recovered, *execution['arguments']]
                        row = invoke(command, folder)
                        if row['stdout'] != execution['expected_stdout']:
                            raise AssertionError('recovered behavior differs: ' + profile['id'])
                        rows.append(row)
                    report['cases'].append(dict(profile=profile['id'], ordinal=ordinal, adapter=adapter, script=script,
                        comparison=json.loads(comparison['stdout']), comparison_command=comparison['command'],
                        recovered=str(recovered), executions=rows, passed=True))
                if ordinal == 0:
                    for name, data in [('clean', clean.read_bytes()), *negatives(protected, inspection), ('bad-option', protected.read_bytes())]:
                        for adapter in ('--emul', '--debug-emul'):
                            folder = work / ('negative-' + profile['id'] + '-' + name + adapter)
                            folder.mkdir()
                            sample = folder / 'input.dll'
                            sample.write_bytes(data)
                            command = [args.cli, adapter, '--script', resolve_script(samples / 'debugscripts/PE', profile['script'])]
                            if name == 'bad-option':
                                command += ['--options', 'OUTFILE=false;']
                            row = invoke([*command, sample], folder, False)
                            if row['returncode'] == 0 or (folder / 'deobfuscated.dll').exists() or (folder / 'deobfuscated.exe').exists():
                                raise AssertionError('invalid input accepted: ' + profile['id'] + '/' + name + adapter)
                            report['negatives'].append(dict(profile=profile['id'], name=name, adapter=adapter, **row, passed=True))
        report['passed'] = True
    finally:
        path = work / 'results.json'
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps(dict(passed=True, profiles=len(inputs['profiles']), cases=len(report['cases']), negatives=len(report['negatives']), report=str(path))))


if __name__ == '__main__':
    main()
