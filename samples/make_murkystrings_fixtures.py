#!/usr/bin/env python3
"""Build unchanged MurkyStrings source and its owned simple-padding fixture.

The original project targets net48; this portable driver targets net10.0 with
its original AsmResolver 5.0.0 dependency and unchanged upstream source files.
The BMP-only fixture avoids the producer's demonstrated surrogate-pair loss.
"""
import argparse
import json
from pathlib import Path
import shutil
from make_upx_fixtures import external_output
from make_obfuscar_fixtures import PROJECT, expected, invoke, sha

COMMIT = 'b8134667db8dd5aa54b306466592e6e3f914cf0e'
SOURCES = {
    'Program.cs': 'd26d5d57f2eb92a112eeb98fb019d39e7bc559b72d0c06d572060645a71fd61b',
    'Obfuscator.cs': 'd0a7636b2abf5d213a361dd0c51df1862219e8e0ac473164ca8c1f5863984475',
    'ReplaceObfuscator.cs': '0090ae4cda32742756210a682058fedb3dc9113d4ced796012e357403f3e63e6',
    'RemoveObfuscator.cs': '56ab95ed831f64b43237bdc571aff14b70858d98e74ad8784fd2e135d56b329d',
}
SOURCE_REVISIONS = {
    COMMIT: SOURCES,
    'eb766a7a31589bc73e9ed245f99d6761083e55bd': dict(SOURCES, **{
        'ReplaceObfuscator.cs': '0d87573248ed78183799b2f62c610f2a954bab9c0b732cfdeb78915fb6b6e4fd'}),
}
PRODUCER_PROJECT = '''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework>
    <AssemblyName>MurkyStrings</AssemblyName><UseAppHost>false</UseAppHost>
    <ImplicitUsings>disable</ImplicitUsings><Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup><PackageReference Include="AsmResolver.DotNet" Version="5.0.0" /></ItemGroup>
</Project>
'''


def prepare(output, producer_source, dotnet='dotnet', source_commit=COMMIT):
    if source_commit not in SOURCE_REVISIONS:
        raise ValueError('unknown MurkyStrings source revision')
    pins = SOURCE_REVISIONS[source_commit]
    output = external_output(output)
    if output.exists():
        raise ValueError('choose a fresh output directory')
    output.mkdir(parents=True)
    dotnet = Path(shutil.which(str(dotnet)) or dotnet).resolve(strict=True)
    producer_source = Path(producer_source).expanduser().resolve(strict=True)
    if (producer_source / 'MurkyStrings').is_dir():
        producer_source = producer_source / 'MurkyStrings'
    producer_project = output / 'producer-project'
    producer_project.mkdir()
    source_records = []
    for name, digest in pins.items():
        path = producer_source / name
        if not path.is_file() or sha(path) != digest:
            raise ValueError('producer source differs from pinned MurkyStrings: ' + str(path))
        shutil.copyfile(path, producer_project / name)
        source_records.append(dict(path=str(path), sha256=digest))
    (producer_project / 'MurkyStrings.csproj').write_text(PRODUCER_PROJECT)
    (producer_project / 'NuGet.Config').write_text('<configuration><packageSources><clear /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>\n')
    project, clean, protected = [output / name for name in ('project', 'clean', 'protected')]
    project.mkdir()
    clean.mkdir()
    protected.mkdir()
    source = Path(__file__).with_name('dotnet') / 'owned_obfuscar.cs'
    # Padding is inserted per UTF-16 unit upstream. Splitting a surrogate pair
    # makes AsmResolver 5 replace it before runtime String.Replace can rejoin it.
    copied_source = project / 'OwnedObfuscar.cs'
    copied_source.write_text(source.read_text().replace('🌍', '☀'))
    (project / 'OwnedObfuscar.csproj').write_text(PROJECT.format(framework='net10.0'))
    (project / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>\n')
    original = clean / 'OwnedObfuscar.dll'
    generated = clean / 'OwnedObfuscar_murked.dll'
    obfuscated = protected / original.name
    report = dict(kind='MurkyStrings', source=str(copied_source), source_sha256=sha(copied_source),
        base_source=str(source), base_source_sha256=sha(source),
        fixture_variant='BMP Unicode (☀ replaces the surrogate-pair emoji)',
        source_commit=source_commit, producer_sources=source_records, profile='replace[simple]',
        producer_port='net48 project retargeted to net10.0; four upstream source files and AsmResolver.DotNet 5.0.0 unchanged',
        executions=[])
    try:
        report['sdk'] = invoke([dotnet, '--info'], output)
        tool_folder = output / 'producer'
        report['producer_build'] = invoke([dotnet, 'build', producer_project / 'MurkyStrings.csproj',
            '-c', 'Release', '-o', tool_folder, '--nologo'], producer_project)
        tool = tool_folder / 'MurkyStrings.dll'
        report.update(tool=str(tool), tool_sha256=sha(tool), producer_sources_unchanged=True)
        report['compilation'] = invoke([dotnet, 'build', project / 'OwnedObfuscar.csproj',
            '-c', 'Release', '-o', clean, '--nologo'], project)
        report['obfuscation'] = invoke([dotnet, tool, original, '--mode=replace[simple]'], output)
        if not generated.is_file():
            raise AssertionError('MurkyStrings did not produce the expected assembly')
        shutil.move(generated, obfuscated)
        runtime = clean / 'OwnedObfuscar.runtimeconfig.json'
        shutil.copyfile(runtime, protected / runtime.name)
        deps = clean / 'OwnedObfuscar.deps.json'
        if deps.exists():
            shutil.copyfile(deps, protected / deps.name)
        for alternate in (False, True):
            arguments = ['alternate'] if alternate else []
            runs = []
            wanted = expected(alternate).replace('🌍', '☀')
            for image in (original, obfuscated):
                row = invoke([dotnet, image, *arguments], image.parent)
                if row['stdout'] != wanted:
                    raise AssertionError('MurkyStrings changed owned program behavior')
                runs.append(row)
            report['executions'].append(dict(arguments=arguments,
                expected_stdout=wanted, clean=runs[0], obfuscated=runs[1], passed=True))
        report.update(original=str(original), original_sha256=sha(original),
            obfuscated=str(obfuscated), obfuscated_sha256=sha(obfuscated),
            runtimeconfig=str(runtime), runtimeconfig_sha256=sha(runtime), passed=True)
    finally:
        (output / 'fixtures.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--producer-source', type=Path, required=True)
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--source-commit', choices=tuple(SOURCE_REVISIONS), default=COMMIT)
    args = parser.parse_args()
    result = prepare(args.output, args.producer_source, args.dotnet, args.source_commit)
    print(json.dumps(dict(passed=result['passed'], manifest=str(args.output / 'fixtures.json'))))


if __name__ == '__main__':
    main()
