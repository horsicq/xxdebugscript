#!/usr/bin/env python3
"""Build an owned .NET sample and protect strings with official Obfuscar.

Provide an existing pinned Obfuscar GlobalTools.dll or Obfuscar.Console.exe. Only the owned sample and
trusted compiler/obfuscator run. All generated binaries stay outside ownCloud.
The selected profile hides strings while preserving original API names.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from make_upx_fixtures import external_output


PROJECT = '''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType><TargetFramework>{framework}</TargetFramework>
    <AssemblyName>OwnedObfuscar</AssemblyName><UseAppHost>false</UseAppHost>
    <ImplicitUsings>disable</ImplicitUsings><Nullable>disable</Nullable>
    <DebugType>none</DebugType><DebugSymbols>false</DebugSymbols>
    <Deterministic>true</Deterministic><Optimize>true</Optimize>
  </PropertyGroup>
</Project>
'''


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def invoke(command, cwd, timeout=180, env=None, check=True):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    row = dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    if check and result.returncode:
        raise RuntimeError(json.dumps(row, indent=2))
    return row


def expected(alternate=False):
    return ('Owned .NET obfuscation sample\nanswer=' + ('63' if alternate else '42') + '\n' +
            ('Alternate message: open source .NET' if alternate else 'Hello from an owned .NET sample!') +
            '\nUnicode: Привет, 世界 🌍\nRepeated marker\nRepeated marker\n\n')


def prepare(output, obfuscar, dotnet='dotnet', framework='net10.0', *, version='2.2.50',
            mono=None, mcs=None, tool_sha256=None, roll_forward=None,
            assembly_search_paths=(), producer_options=()):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?', version):
        raise ValueError('expected an explicit Obfuscar package version')
    if bool(mono) != bool(mcs):
        raise ValueError('provide both mono and mcs for a framework fixture')
    output = external_output(output)
    if output.exists():
        raise ValueError('choose a fresh output directory')
    output.mkdir(parents=True)
    dotnet = Path(shutil.which(str(dotnet)) or dotnet).resolve(strict=True)
    obfuscar = Path(obfuscar).expanduser().resolve(strict=True)
    if tool_sha256 is not None and sha(obfuscar) != tool_sha256.lower():
        raise ValueError('Obfuscar executable differs from its pinned SHA256')
    # Older releases have no version switch; prereleases all report 3.0.0.0.
    # Their exact executable must therefore be pinned by the acquisition manifest.
    if version != '2.2.50' and tool_sha256 is None:
        raise ValueError('historical/prerelease fixtures require --tool-sha256')
    if mono:
        mono, mcs = (Path(shutil.which(str(p)) or p).expanduser().resolve(strict=True) for p in (mono, mcs))
    source = Path(__file__).with_name('dotnet') / 'owned_obfuscar.cs'
    if not mcs and (not framework.startswith('net') or not framework[3:].replace('.', '').isdigit()):
        raise ValueError('expected an installed framework such as net10.0')
    project = output / 'project'
    project.mkdir()
    clean, protected = output / 'clean', output / 'obfuscated'
    clean.mkdir()
    protected.mkdir()
    copied_source = project / 'OwnedObfuscar.cs'
    shutil.copyfile(source, copied_source)
    project_file = project / 'OwnedObfuscar.csproj'
    project_file.write_text(PROJECT.format(framework=framework))
    configuration = ET.Element('Obfuscator')
    # These two official releases accidentally inverted their HideStrings test.
    hide_strings = 'false' if version in ('2.0.2', '2.0.3') else 'true'
    settings = dict(InPath=str(clean), OutPath=str(protected), HideStrings=hide_strings,
        KeepPublicApi='true', HidePrivateApi='false', RenameProperties='false',
        RenameEvents='false', RenameFields='false', OptimizeMethods='false')
    for name, value in settings.items():
        ET.SubElement(configuration, 'Var', name=name, value=value)
    for path in assembly_search_paths:
        ET.SubElement(configuration, 'AssemblySearchPath', path=str(Path(path).expanduser().resolve(strict=True)))
    original = clean / ('OwnedObfuscar.exe' if mcs else 'OwnedObfuscar.dll')
    obfuscated = protected / original.name
    ET.SubElement(configuration, 'Module', file=str(original))
    config = output / 'obfuscar.xml'
    ET.indent(configuration)
    config.write_text(ET.tostring(configuration, encoding='unicode') + '\n')
    producer_runtime = mono if obfuscar.suffix.lower() == '.exe' else dotnet
    if producer_runtime is None:
        raise ValueError('Obfuscar.Console.exe requires --mono and --mcs')
    producer = [producer_runtime, obfuscar, *producer_options]
    execution_runtime = mono if mcs else dotnet
    producer_env = os.environ.copy()
    if roll_forward:
        if roll_forward not in ('Major', 'LatestMajor', 'Minor', 'LatestMinor', 'LatestPatch', 'Disable'):
            raise ValueError('invalid dotnet roll-forward policy')
        producer_env['DOTNET_ROLL_FORWARD'] = roll_forward
    report = dict(profile='Obfuscar ' + version + ' string hiding; renaming disabled', version=version, settings=settings,
        source=str(source), source_sha256=sha(source), output=str(output), dotnet=str(dotnet),
        tool=str(obfuscar), tool_sha256=sha(obfuscar), framework='mono-4.5' if mcs else framework,
        runtime=[str(execution_runtime)], producer_options=list(producer_options),
        producer_env={'DOTNET_ROLL_FORWARD': roll_forward} if roll_forward else {}, executions=[])
    manifest = output / 'fixtures.json'
    try:
        report['tool_version'] = invoke([producer_runtime, obfuscar, '--version'], output, env=producer_env, check=False)
        if tool_sha256 is None and (report['tool_version']['returncode'] or report['tool_version']['stdout'].strip() != '2.2.50.0'):
            raise ValueError('default fixture profile requires pinned Obfuscar 2.2.50')
        report['sdk'] = invoke([dotnet, '--info'], output)
        if mcs:
            report['mono_info'] = invoke([mono, '--version'], output)
            report['compilation'] = invoke([mcs, '-noconfig', '-optimize+', '-debug-', '-out:' + str(original), copied_source], project)
        else:
            report['compilation'] = invoke([dotnet, 'build', project_file, '-c', 'Release', '-o', clean, '--nologo'], project)
        report['obfuscation'] = invoke([*producer, config], output, env=producer_env)
        if not mcs:
            runtime = clean / 'OwnedObfuscar.runtimeconfig.json'
            shutil.copyfile(runtime, protected / runtime.name)
            deps = clean / 'OwnedObfuscar.deps.json'
            if deps.exists():
                shutil.copyfile(deps, protected / deps.name)
            report.update(runtimeconfig=str(runtime), runtimeconfig_sha256=sha(runtime))
        for alternate in (False, True):
            arguments = ['alternate'] if alternate else []
            runs = []
            for image in (original, obfuscated):
                row = invoke([execution_runtime, image, *arguments], image.parent)
                if row['stdout'] != expected(alternate):
                    raise AssertionError('owned sample behavior differs from its independent expected output')
                runs.append(row)
            report['executions'].append(dict(arguments=arguments, expected_stdout=expected(alternate),
                clean=runs[0], obfuscated=runs[1], passed=True))
        report.update(original=str(original), original_sha256=sha(original),
            obfuscated=str(obfuscated), obfuscated_sha256=sha(obfuscated), passed=True)
    finally:
        manifest.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--obfuscar', type=Path, required=True, help='official GlobalTools.dll or Obfuscar.Console.exe')
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--framework', default='net10.0')
    parser.add_argument('--version', default='2.2.50', help='exact official package version')
    parser.add_argument('--tool-sha256', help='required exact executable digest for historical/prerelease versions')
    parser.add_argument('--mono', type=Path)
    parser.add_argument('--mcs', type=Path)
    parser.add_argument('--roll-forward', help='explicit policy for old GlobalTool runtimes')
    parser.add_argument('--assembly-search-path', type=Path, action='append', default=[])
    parser.add_argument('--producer-option', action='append', default=[], help='repeat for producer flags, e.g. --producer-option=-s')
    args = parser.parse_args()
    result = prepare(args.output, args.obfuscar, args.dotnet, args.framework, version=args.version,
        mono=args.mono, mcs=args.mcs, tool_sha256=args.tool_sha256, roll_forward=args.roll_forward,
        assembly_search_paths=args.assembly_search_path, producer_options=args.producer_option)
    print(json.dumps(dict(passed=result['passed'], executions=len(result['executions']),
        manifest=str(args.output / 'fixtures.json'))))


if __name__ == '__main__':
    main()
