#!/usr/bin/env python3
"""Build pinned unmodified Cloak source and select its integer-only profile."""
import argparse
import json
from pathlib import Path
import shutil
from xml.sax.saxutils import escape
from make_upx_fixtures import external_output
from make_obfuscar_fixtures import PROJECT, expected, invoke, sha

COMMIT = '48d9b44cfa920aaf1d8a951923e8441bee23efe7'
SOURCE_PINS = {
    'Cloak.Core/Cloak.cs': 'c35ba2b1e8ae7d23a0f2f9eda4fd21455f78ea1aff9038aa9e1a1a5529b609b4',
    'Cloak.Core/Protections/Impl/IntEncryption.cs': '31dfa3579008ff18ff4943831a4856eb49db3a066fd57c5a5d827fa171f1ca66',
}
SOURCE_REVISIONS = {
    COMMIT: SOURCE_PINS,
    'd8cdb2a9ac55264d62c63c80551475836dd76fc2': SOURCE_PINS,
    '6a84725466f57cf1e85c613943e838e231d08c5f': dict(SOURCE_PINS, **{
        'Cloak.Core/Cloak.cs': '91fc36eddbdc12fee2564eb1f22b5dbde7c56c3d8d295f2cd8cbd2fac79bf433'}),
}
DRIVER = '''var cloak=new Cloak.Core.Cloak();
foreach(var p in cloak.Protections)p.Enabled=p.Name=="Int Encryption";
if(cloak.Protections.Count(p=>p.Enabled)!=1)throw new Exception("Integer protection missing");
cloak.Protect(args[0],args[1]);
'''


def prepare(output, producer_source, dotnet='dotnet', source_commit=COMMIT):
    if source_commit not in SOURCE_REVISIONS:
        raise ValueError('unknown Cloak source revision')
    pins = SOURCE_REVISIONS[source_commit]
    output = external_output(output)
    source = Path(producer_source).expanduser().resolve(strict=True)
    if 'ownCloud' in source.parts:
        raise ValueError('producer source/build outputs must stay outside ownCloud')
    for name, digest in pins.items():
        if sha(source / name) != digest:
            raise ValueError('producer source differs from pinned Cloak commit: ' + name)
    if output.exists():
        raise ValueError('choose a fresh output directory')
    output.mkdir(parents=True)
    dotnet = Path(shutil.which(str(dotnet)) or dotnet).resolve(strict=True)
    driver, producer, project, clean, protected = [output / name for name in ('driver', 'producer', 'project', 'clean', 'protected')]
    for folder in (driver, project, clean, protected):
        folder.mkdir()
    driver_project = driver / 'driver.csproj'
    driver_project.write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup><ItemGroup><ProjectReference Include="' + escape(str(source / 'Cloak.Core/Cloak.Core.csproj')) + '" /></ItemGroup></Project>\n')
    driver_code = DRIVER
    if source_commit == '6a84725466f57cf1e85c613943e838e231d08c5f':
        driver_code = DRIVER.replace('new Cloak.Core.Cloak()', 'new Cloak.Core.Cloak(args[0])').replace(
            'cloak.Protect(args[0],args[1])', 'cloak.Protect(args[1])')
    (driver / 'Program.cs').write_text(driver_code)
    sample = Path(__file__).with_name('dotnet') / 'owned_obfuscar.cs'
    shutil.copyfile(sample, project / 'OwnedObfuscar.cs')
    (project / 'OwnedObfuscar.csproj').write_text(PROJECT.format(framework='net10.0'))
    (project / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>\n')
    report = dict(kind='Cloak', source_commit=source_commit, producer_source=str(source), source_pins=pins,
        profile='Int Encryption only; all other Cloak protections disabled', source=str(sample),
        source_sha256=sha(sample), executions=[])
    manifest = output / 'fixtures.json'
    try:
        report['sdk'] = invoke([dotnet, '--info'], output)
        report['producer_build'] = invoke([dotnet, 'build', driver_project, '-c', 'Release', '-o', producer, '--nologo'], output)
        report['compilation'] = invoke([dotnet, 'build', project / 'OwnedObfuscar.csproj', '-c', 'Release', '-o', clean, '--nologo'], output)
        original, obfuscated = clean / 'OwnedObfuscar.dll', protected / 'OwnedObfuscar.dll'
        report['obfuscation'] = invoke([dotnet, producer / 'driver.dll', original, obfuscated], producer)
        for name, digest in pins.items():
            if sha(source / name) != digest:
                raise AssertionError('producer code changed during build')
        runtime = clean / 'OwnedObfuscar.runtimeconfig.json'
        shutil.copyfile(runtime, protected / runtime.name)
        for args in ([], ['alternate']):
            runs = [invoke([dotnet, image, *args], image.parent) for image in (original, obfuscated)]
            if any(row['stdout'] != expected(bool(args)) for row in runs):
                raise AssertionError('Cloak changed owned program behavior')
            report['executions'].append(dict(arguments=args, expected_stdout=expected(bool(args)),
                clean=runs[0], obfuscated=runs[1], passed=True))
        report.update(original=str(original), original_sha256=sha(original), obfuscated=str(obfuscated),
            obfuscated_sha256=sha(obfuscated), runtimeconfig=str(runtime), passed=True,
            producer_artifacts=[dict(path=str(p), sha256=sha(p)) for p in (producer / 'driver.dll', producer / 'Cloak.Core.dll', producer / 'Cloak.Runtime.dll')])
    finally:
        manifest.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--producer-source', type=Path, required=True)
    parser.add_argument('--dotnet', default='dotnet')
    parser.add_argument('--source-commit', choices=tuple(SOURCE_REVISIONS), default=COMMIT)
    args = parser.parse_args()
    prepare(args.output, args.producer_source, args.dotnet, args.source_commit)
    print(json.dumps(dict(passed=True, manifest=str(args.output / 'fixtures.json'))))


if __name__ == '__main__':
    main()
