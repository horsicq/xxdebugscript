#!/usr/bin/env python3
"""Real owned managed PE -> guest DLL/TLS/native exports through both adapters."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli',type=Path,required=True)
    parser.add_argument('--native-generator',type=Path,required=True)
    parser.add_argument('--managed-generator',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--report',type=Path)
    args=parser.parse_args();args.work.mkdir(parents=True,exist_ok=True);rows=[]
    with tempfile.TemporaryDirectory(prefix='pinvoke-integration-',dir=args.work) as temporary:
        root=Path(temporary)
        for generator,extra in ((args.native_generator,[]),(args.managed_generator,[]),(args.managed_generator,['--last-error'])):
            option='--output' if generator==args.native_generator else '--out'
            command=[sys.executable,'-B',str(generator.resolve()),option,str(root),*extra]
            result=subprocess.run(command,capture_output=True,text=True,timeout=30)
            if result.returncode:raise RuntimeError(str(command)+'\n'+result.stdout+result.stderr)
        script=root/'run.ds';script.write_text('function init(){DEBUGGER.create(function(){});}\n')
        for bits in (32,64):
            folder=root/str(bits)
            for name in ('owned-managed.exe','owned-managed-last-error.exe'):
                target=folder/name
                for adapter in ('emul','debug-emul'):
                    command=[str(args.cli.resolve()),'--'+adapter,'--capture','--script',str(script),str(target)]
                    result=subprocess.run(command,cwd=folder,capture_output=True,text=True,timeout=30)
                    row=dict(bits=bits,name=name,adapter=adapter,returncode=result.returncode,stdout=result.stdout,stderr=result.stderr,
                             input_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),dll_sha256=hashlib.sha256((folder/'owned-scalar.dll').read_bytes()).hexdigest())
                    rows.append(row)
                    if result.returncode or 'exit code 23' not in result.stdout:
                        raise RuntimeError(json.dumps(row,indent=2))
    report=dict(passed=len(rows),total=len(rows),cases=rows,cli_sha256=hashlib.sha256(args.cli.read_bytes()).hexdigest(),
                scope='Source-defined PE32/64 callers, actual guest TLS/DllMain/native scalar functions and LastError; both emulator adapters; no host DLL execution.')
    if args.report:args.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
