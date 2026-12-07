#!/usr/bin/env python3
"""Compile owned programs and run pinned BitMono/Obfy producer profiles.

Downloaded producer packages and all generated assemblies remain external.
Only the owned sample and trusted compiler/producer tools are executed.
"""
import argparse
import json
import re
from pathlib import Path
import shutil
import subprocess
from make_upx_fixtures import external_output
from make_obfuscar_fixtures import PROJECT, expected, invoke, sha

EXTRACTOR = r'''using System.Reflection;
using System.IO.Compression;
var asm=Assembly.LoadFile(Path.GetFullPath(args[0]));
foreach(var name in asm.GetManifestResourceNames()) {
 if(!name.StartsWith("costura.")||!name.EndsWith(".dll.compressed"))continue;
 using var stream=asm.GetManifestResourceStream(name)!;
 using var deflate=new DeflateStream(stream,CompressionMode.Decompress);
 var path=Path.Combine(args[1],name.Substring(8).Replace(".compressed",""));
 using(var output=File.Create(path))deflate.CopyTo(output);
 var actual=Path.Combine(args[1],AssemblyName.GetAssemblyName(path).Name+".dll");
 if(path!=actual)File.Move(path,actual,true);Console.WriteLine(actual);
}
'''


# Known producer versions accepted for reproducible attempts. A version listed
# here can still fail producer/behavior validation; only a passed manifest is a
# valid recovery fixture. Current versions remain the first/default entries.
VERSIONS = {
    'BitMono': ('0.45.0', '0.44.1', '0.43.0', '0.35.6', '0.26.0'),
    'Obfy': ('1.3.0', '1.2.0', '1.0.6', '1.0.3', '1.0.0'),
}


def prepare(output, kind, tool, dotnet='dotnet', producer_version=None):
    if kind not in ('BitMono', 'Obfy'):
        raise ValueError('expected BitMono or Obfy')
    producer_version = producer_version or VERSIONS[kind][0]
    if producer_version not in VERSIONS[kind]:
        raise ValueError('unsupported producer version: ' + producer_version)
    output = external_output(output)
    if output.exists():
        raise ValueError('choose a fresh output directory')
    output.mkdir(parents=True)
    dotnet = Path(shutil.which(str(dotnet)) or dotnet).resolve(strict=True)
    tool = Path(tool).expanduser().resolve(strict=True)
    project, clean, protected = [output / name for name in ('project', 'clean', 'protected')]
    project.mkdir()
    clean.mkdir()
    source = Path(__file__).with_name('dotnet') / 'owned_obfuscar.cs'
    shutil.copyfile(source, project / 'OwnedObfuscar.cs')
    (project / 'OwnedObfuscar.csproj').write_text(PROJECT.format(framework='net10.0'))
    (project / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>\n')
    report = dict(kind=kind, producer_version=producer_version, source=str(source), source_sha256=sha(source),
        original_tool=str(tool), original_tool_sha256=sha(tool), executions=[])
    manifest = output / 'fixtures.json'
    try:
        report['sdk'] = invoke([dotnet, '--info'], output)
        report['compilation'] = invoke([dotnet, 'build', project / 'OwnedObfuscar.csproj',
            '-c', 'Release', '-o', clean, '--nologo'], project)
        original = clean / 'OwnedObfuscar.dll'
        if kind == 'BitMono':
            # The release embeds its own DLLs with Costura. On Linux .NET 10,
            # loading the embedded Runtime assembly gives no module base address.
            # Extract the unchanged producer's own resource bytes beside a copy.
            producer = output / 'producer'
            shutil.copytree(tool.parent, producer)
            tool = producer / tool.name
            extraction = output / 'dependency-extractor'
            extraction.mkdir()
            (extraction / 'extractor.csproj').write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n')
            (extraction / 'Program.cs').write_text(EXTRACTOR)
            (extraction / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>\n')
            report['dependency_extraction'] = invoke([dotnet, 'run', '--project', extraction / 'extractor.csproj',
                '-c', 'Release', '--', tool, producer], output)
            report['original_producer_unchanged'] = sha(tool) == report['original_tool_sha256']
            if not report['original_producer_unchanged']:
                raise AssertionError('BitMono producer code changed during dependency extraction')
            version_command = list(map(str, [dotnet, tool, '--version']))
            version = subprocess.run(version_command, cwd=output, capture_output=True, text=True, timeout=30)
            report['tool_version'] = dict(command=version_command, returncode=version.returncode,
                stdout=version.stdout, stderr=version.stderr)
            # This release's CommandLineParser writes --version to stderr and
            # returns one; retain the exact result rather than hiding it.
            if version.returncode not in (0, 1) or not re.search(
                    r'(?<![0-9.])' + re.escape(producer_version) + r'(?=[+\s]|$)',
                    version.stdout + version.stderr):
                raise ValueError('BitMono version differs from requested ' + producer_version)
            runtimes = invoke([dotnet, '--list-runtimes'], output)['stdout'].splitlines()
            runtime = next(line for line in runtimes if line.startswith('Microsoft.NETCore.App 10.'))
            runtime_path = Path(runtime.split('[', 1)[1].rstrip(']')) / runtime.split()[1]
            command = [dotnet, tool, '-f', original, '-o', protected, '-l', runtime_path]
            if producer_version in ('0.35.6', '0.26.0'):
                # Older CLIs select profiles in their documented JSON files.
                # Change configuration only; retain every producer DLL byte.
                settings_file = producer / 'obfuscation.json'
                settings = settings_file.read_text(encoding='utf-8-sig')
                settings = re.sub(r'("Watermark"\s*:\s*)true', r'\1false', settings)
                settings_file.write_text(settings)
                protection_file = producer / 'protections.json'
                protections = json.loads(protection_file.read_text(encoding='utf-8-sig'))
                for protection in protections['Protections']:
                    protection['Enabled'] = protection['Name'] == 'CallToCalli'
                protection_file.write_text(json.dumps(protections, indent=2) + '\n')
                report['producer_configuration'] = dict(obfuscation=settings, protections=protections)
                if producer_version == '0.35.6':
                    command += ['-p', 'CallToCalli']
            else:
                command += ['-p', 'CallToCalli', '--no-watermark', '--nologo']
            report['profile'] = 'CallToCalli only; watermark disabled'
        else:
            report['tool_version'] = invoke([dotnet, tool, '--version'], output)
            if not re.search(r'(?<![0-9.])' + re.escape(producer_version) + r'(?=[+\s]|$)',
                    report['tool_version']['stdout']):
                raise ValueError('Obfy version differs from requested ' + producer_version)
            config = dict(level=3,
                stringEncryption=dict(enabled=True, algorithm=0, encryptConstantStrings=True,
                    encryptResourceStrings=False, minStringLength=1),
                controlFlow=dict(enabled=False), symbolRenaming=dict(enabled=False),
                protection=dict(antiDebug=False, antiTamper=dict(enabled=False),
                    antiDecompiler=dict(enabled=False), antiDump=False, referenceProxy=False,
                    proxyExternalCalls=False, methodEncryption=False),
                metadata=dict(removeDebugInfo=False, removeAttributes=False, stripDocumentation=False),
                resourceEncryption=dict(enabled=False), constantEncryption=dict(enabled=False),
                assemblyMerge=dict(enabled=False), dependencyEmbedding=dict(enabled=False),
                watermark=dict(enabled=False), incremental=dict(enabled=False),
                virtualization=dict(enabled=False), packing=dict(enabled=False))
            if producer_version.startswith('1.0.'):
                # Obfy 1.0 models these switches as booleans, before 1.3
                # introduced nested anti-tamper/decompiler option objects.
                config['protection']['antiTamper'] = False
                config['protection']['antiDecompiler'] = False
            config_file = output / 'obfy.json'
            config_file.write_text(json.dumps(config, indent=2) + '\n')
            command = [dotnet, tool, original, '-c', config_file, '-l', 'custom', '-o', protected, '--no-logo']
            if not producer_version.startswith('1.0.'):
                command += ['--report', output / 'producer-report.json']
            report['profile'] = 'XOR string encryption only; names and other protections disabled'
            report['settings'] = config
        report['obfuscation'] = invoke(command, output)
        obfuscated = protected / original.name
        if not obfuscated.is_file():
            raise AssertionError('producer did not create the requested output')
        runtime = clean / 'OwnedObfuscar.runtimeconfig.json'
        shutil.copyfile(runtime, protected / runtime.name)
        for args in ([], ['alternate']):
            runs = [invoke([dotnet, image, *args], image.parent) for image in (original, obfuscated)]
            passed = all(row['stdout'] == expected(bool(args)) for row in runs)
            report['executions'].append(dict(arguments=args, expected_stdout=expected(bool(args)),
                clean=runs[0], obfuscated=runs[1], passed=passed))
            if not passed:
                raise AssertionError('owned producer output changed program behavior')
        report.update(original=str(original), original_sha256=sha(original), obfuscated=str(obfuscated),
            obfuscated_sha256=sha(obfuscated), runtimeconfig=str(runtime), passed=True)
    finally:
        manifest.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kind', choices=('BitMono', 'Obfy'), required=True)
    parser.add_argument('--tool', type=Path, required=True)
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--producer-version', help='explicit known producer version; defaults to the current profile')
    args = parser.parse_args()
    report = prepare(args.output, args.kind, args.tool, args.dotnet, args.producer_version)
    print(json.dumps(dict(passed=True, kind=args.kind, manifest=str(args.output / 'fixtures.json'))))


if __name__ == '__main__':
    main()
