#!/usr/bin/env python3
"""Build owned .NET Framework input and genuine ConfuserEx normal/S output.

Use existing Mono/mcs and the pinned ConfuserEx/Neo producer interfaces. Only the
owned program is run; downloaded tools and generated assemblies stay external.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET
from make_upx_fixtures import external_output
from make_obfuscar_fixtures import expected


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def invoke(command, cwd, timeout=180, env=None):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    row = dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    if result.returncode:
        raise RuntimeError(json.dumps(row, indent=2))
    return row


VERSIONS = {
    'mkaring': ('1.1.0', '1.2.0', '1.3.0', '1.3.1', '1.4.0', '1.4.1', '1.5.0', '1.6.0'),
    'yck': ('0.1.0', '0.1.1', '0.1.2', '0.2.0', '0.2.1', '0.2.2', '0.2.3', '0.3.0', '0.4.0', '0.5.0', '0.6.0', '1.0.0'),
    'neo': ('bundled snapshot d3ecbe33',),
}


def prepare(output, mono, mcs, confuser, seed='owned-confuser-01', family='mkaring', producer_version=None, reference_directory=None):
    output = external_output(output)
    if output.exists():
        raise ValueError('choose a fresh external output directory')
    output.mkdir(parents=True)
    mono, mcs, confuser = (Path(shutil.which(str(p)) or p).resolve(strict=True) for p in (mono, mcs, confuser))
    source = Path(__file__).with_name('dotnet') / 'owned_obfuscar.cs'
    copied = output / 'OwnedDotNet.cs'
    shutil.copyfile(source, copied)
    clean, protected = output / 'clean', output / 'obfuscated'
    clean.mkdir()
    protected.mkdir()
    original, obfuscated = clean / 'OwnedDotNet.exe', protected / 'OwnedDotNet.exe'
    ns = 'http://confuser.codeplex.com'
    root = ET.Element('project', outputDir=str(protected), baseDir=str(clean), seed=str(seed), xmlns=ns)
    rule = ET.SubElement(root, 'rule', pattern='true', preset='none')
    protection = ET.SubElement(rule, 'protection', id='constants')
    for key, value in dict(mode='normal', elements='S', cfg='false', decoderCount='1').items():
        ET.SubElement(protection, 'argument', name=key, value=value)
    ET.SubElement(root, 'module', path=original.name)
    if reference_directory:
        reference_directory = Path(reference_directory).resolve(strict=True)
        if not (reference_directory / 'mscorlib.dll').is_file():
            raise ValueError('reference directory must contain the matching mscorlib.dll')
        ET.SubElement(root, 'probePath').text = str(reference_directory)
    # Mono/mcs compile against their own runtime, whose references must be
    # available to ConfuserEx. For the supplied local wrapper this lives here.
    mono_info = invoke([mono, '--version'], output)
    ET.indent(root)
    project = output / 'fixture.crproj'
    project.write_text(ET.tostring(root, encoding='unicode') + '\n')
    report = dict(name='ConfuserEx', family=family, version=None, profile='constants: normal/S; cfg=false; decoderCount=1',
        seed=str(seed), source=str(source), source_sha256=sha(source), mono=str(mono), mcs=str(mcs),
        producer=str(confuser), producer_sha256=sha(confuser), mono_info=mono_info, executions=[])
    try:
        version = producer_version or {'mkaring': '1.6.0', 'yck': '1.0.0', 'neo': 'bundled snapshot d3ecbe33'}.get(family)
        old_cli = family == 'yck' and version in VERSIONS['yck'][:9]
        if old_cli and reference_directory:
            # Early dnlib probePath parsing uses XmlNode.Value (null for an
            # element). A local exact runtime reference avoids that broken path.
            shutil.copyfile(reference_directory / 'mscorlib.dll', clean / 'mscorlib.dll')
            report['reference_sha256'] = sha(clean / 'mscorlib.dll')
        report['compilation'] = invoke([mcs, '-optimize+', '-out:' + str(original), copied], output)
        # The original pre-0.5 CLI takes only a project path; -n was added later.
        report['reference_directory'] = str(reference_directory) if reference_directory else None
        environment = dict(os.environ, MONO_IOMAP='all') if old_cli else None
        if old_cli:
            report['compatibility'] = 'Mono filesystem separator mapping for the upstream Windows output routing; exact local mscorlib reference for early dnlib probePath parsing.'
        legacy_output = output / original.name
        if legacy_output.exists():
            raise ValueError('ambiguous existing legacy output')
        report['obfuscation'] = invoke([mono, confuser, *([] if old_cli else ['-n']), project], output, env=environment)
        # Early ConfuserEngine appends a Windows backslash before computing a
        # relative output path. On Unix its genuine bytes land beside the
        # project. Collect that exact newly produced file without changing it.
        if old_cli and not obfuscated.exists() and legacy_output.is_file():
            shutil.copyfile(legacy_output, obfuscated)
            report['producer_output'] = str(legacy_output)
            report['producer_output_sha256'] = sha(legacy_output)
        logs = report['obfuscation']['stdout']
        banners = ('ConfuserEx v1.0.0-51-gc4535ff',) if family == 'neo' else (
            'Confuser.Core ' + str(version), 'ConfuserEx v' + str(version))
        if family == 'yck' and version in ('0.1.1', '0.1.2'):
            banners = ('ConfuserEx v' + {'0.1.1': '0.1.0-12-g4371de1', '0.1.2': '0.1.0-21-g8d974cf'}[version],)
        if family not in VERSIONS or version not in VERSIONS[family] or not any(banner in logs for banner in banners):
            raise AssertionError('unexpected producer build for the requested family')
        report['version'] = version
        for alternate in (False, True):
            arguments = ['alternate'] if alternate else []
            runs = [invoke([mono, path, *arguments], output) for path in (original, obfuscated)]
            if any(run['stdout'] != expected(alternate) for run in runs):
                raise AssertionError('owned clean/protected behavior differs')
            report['executions'].append(dict(arguments=arguments, expected_stdout=expected(alternate), clean=runs[0], obfuscated=runs[1], passed=True))
        report.update(original=str(original), original_sha256=sha(original), obfuscated=str(obfuscated),
            obfuscated_sha256=sha(obfuscated), passed=True)
    finally:
        (output / 'fixtures.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--mono', type=Path, required=True)
    parser.add_argument('--mcs', type=Path, required=True)
    parser.add_argument('--confuser', type=Path, required=True)
    parser.add_argument('--seed', default='owned-confuser-01')
    parser.add_argument('--family', choices=('mkaring', 'yck', 'neo'), default='mkaring')
    parser.add_argument('--producer-version', help='Explicit historical release; default retains the original pinned family version')
    parser.add_argument('--reference-directory', type=Path, help='Explicit matching Framework reference directory for older dnlib resolvers')
    args = parser.parse_args()
    result = prepare(args.output, args.mono, args.mcs, args.confuser, args.seed, args.family, args.producer_version, args.reference_directory)
    print(json.dumps(dict(passed=result['passed'], manifest=str(args.output / 'fixtures.json'))))


if __name__ == '__main__':
    main()
