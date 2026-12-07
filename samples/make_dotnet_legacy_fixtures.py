#!/usr/bin/env python3
"""Select genuine Noisette/LoGiC.NET engine profiles over owned Mono fixtures.

Source snapshots and trusted dnlib DLLs are supplied externally. The Noisette
host invokes its original outlining method while bypassing unused Windows-only
constructor setup. LoGiC.NET changes only module loading from an HINSTANCE to
its original assembly file path; its string transform is unmodified.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from make_upx_fixtures import external_output
from make_obfuscar_fixtures import expected

NOISETTE_HOST = r'''using System; using System.Linq; using System.Reflection;
using dnlib.DotNet; using dnlib.DotNet.Emit;
class Host { static int Main(string[] a) { try {
 var module=ModuleDefMD.Load(a[0]); var assembly=Assembly.LoadFrom(a[2]);
 var type=assembly.GetType("NoisetteCore.Protection.Constant.ConstantProtection",true);
 var protection=System.Runtime.Serialization.FormatterServices.GetUninitializedObject(type);
 type.GetField("ProxyMethodConst").SetValue(protection,new System.Collections.Generic.List<MethodDef>());
 type.GetField("ProxyMethodStr").SetValue(protection,new System.Collections.Generic.List<MethodDef>());
 var outline=type.GetMethod("OutelineValue");int count=0;
 foreach(var td in module.Types.ToArray()) { if(td.IsGlobalModuleType)continue;
  foreach(var method in td.Methods.ToArray()) { if(!method.HasBody)continue;
   method.Body.SimplifyMacros(method.Parameters);
   if(!method.Body.Instructions.Any(i=>i.OpCode==OpCodes.Ldstr))continue;
   count+=method.Body.Instructions.Count(i=>i.OpCode==OpCodes.Ldstr);
   outline.Invoke(protection,new object[]{method,0});
  }
 }
 module.Write(a[1]);Console.WriteLine("outlined_string_sites="+count);return 0;
} catch(Exception e){Console.Error.WriteLine(e);return 1;} } }'''
LOGIC_HOST = r'''using dnlib.DotNet; namespace LoGiC.NET { public static class Program {
public static ModuleDefMD Module;public static int Main(string[] a) {
Module=ModuleDefMD.Load(a[0]);new Protections.StringEncryption().Execute();Module.Write(a[1]);return 0;}}}'''


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def invoke(command, cwd):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
    row = dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    if result.returncode:
        raise RuntimeError(json.dumps(row, indent=2))
    return row


def prepare(output, kind, source_root, mono, mcs, dnlib=None):
    output = external_output(output)
    if output.exists():
        raise ValueError('choose a fresh output directory')
    output.mkdir(parents=True)
    source_root = Path(source_root).expanduser().resolve(strict=True)
    mono, mcs = [Path(shutil.which(str(p)) or p).resolve(strict=True) for p in (mono, mcs)]
    producer, clean, protected = [output / p for p in ('producer', 'clean', 'protected')]
    for p in (producer, clean, protected):
        p.mkdir()
    source = Path(__file__).with_name('dotnet') / 'owned_obfuscar.cs'
    original, obfuscated = clean / 'OwnedObfuscar.exe', protected / 'OwnedObfuscar.exe'
    report = dict(kind=kind, output=str(output), source=str(source), source_sha256=sha(source),
        source_root=str(source_root), runtime=str(mono), compiler=str(mcs), executions=[], compatibility=[], producer_sources=[])
    try:
        if kind == 'Noisette':
            for name in ('dnlib.dll', 'NoisetteCore.dll'):
                src = source_root / 'Debug/bin' / name
                shutil.copyfile(src, producer / name)
                report['producer_sources'].append(dict(path=str(src), sha256=sha(src)))
            (producer / 'Host.cs').write_text(NOISETTE_HOST)
            report['compatibility'].append('Original OutelineValue API invoked without unrelated Windows HINSTANCE/Collatz constructor; its two list fields initialized as upstream.')
            sources = [producer / 'Host.cs']
        elif kind == 'LoGiC.NET':
            if not dnlib:
                raise ValueError('provide the original dnlib 3.3.3 net45 DLL')
            dnlib = Path(dnlib).resolve(strict=True)
            shutil.copyfile(dnlib, producer / 'dnlib.dll')
            report['producer_sources'].append(dict(path=str(dnlib), sha256=sha(dnlib)))
            sources = []
            for name in ('Protections/Protection.cs', 'Protections/StringEncryption.cs',
                         'InjectHelper.cs', 'InjectContext.cs', 'Randomizer.cs', 'MemberRenamer.cs', 'StringDecoder.cs'):
                src = source_root / 'LoGiC.NET.v1' / name
                text = src.read_text(encoding='utf-8-sig')
                if name == 'Protections/StringEncryption.cs':
                    old = 'ModuleDefMD.Load(typeof(StringDecoder).Module)'
                    if old not in text:
                        raise ValueError('unexpected LoGiC.NET source revision')
                    text = text.replace(old, 'ModuleDefMD.Load(typeof(StringDecoder).Module.FullyQualifiedName)')
                copied = producer / Path(name).name
                copied.write_text(text)
                sources.append(copied)
                report['producer_sources'].append(dict(path=str(src), sha256=sha(src), compiled_copy_sha256=sha(copied)))
            (producer / 'Host.cs').write_text(LOGIC_HOST)
            sources.append(producer / 'Host.cs')
            report['compatibility'].append('Module reflection-HINSTANCE lookup replaced by equivalent original assembly file-path load for Mono; string encryption/decoder unchanged.')
        else:
            raise ValueError('unsupported legacy profile')
        host = producer / 'ProfileHost.exe'
        report['producer_build'] = invoke([mcs, '-optimize+', '-r:' + str(producer / 'dnlib.dll'), '-out:' + str(host), *sources], producer)
        report['compilation'] = invoke([mcs, '-optimize+', '-out:' + str(original), source], output)
        args = [mono, host, original, obfuscated]
        if kind == 'Noisette':
            args.append(producer / 'NoisetteCore.dll')
        report['obfuscation'] = invoke(args, producer)
        for alternate in (False, True):
            arguments = ['alternate'] if alternate else []
            runs = [invoke([mono, path, *arguments], path.parent) for path in (original, obfuscated)]
            if any(row['stdout'] != expected(alternate) for row in runs):
                raise AssertionError('legacy producer changed owned program behavior')
            report['executions'].append(dict(arguments=arguments, expected_stdout=expected(alternate), clean=runs[0], obfuscated=runs[1], passed=True))
        report.update(original=str(original), original_sha256=sha(original), obfuscated=str(obfuscated), obfuscated_sha256=sha(obfuscated), passed=True)
    finally:
        (output / 'fixtures.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kind', choices=('Noisette', 'LoGiC.NET'), required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--mono', type=Path, required=True)
    parser.add_argument('--mcs', type=Path, required=True)
    parser.add_argument('--dnlib', type=Path)
    args = parser.parse_args()
    result = prepare(args.output, args.kind, args.source_root, args.mono, args.mcs, args.dnlib)
    print(json.dumps(dict(passed=result['passed'], manifest=str(args.output / 'fixtures.json'))))


if __name__ == '__main__':
    main()
