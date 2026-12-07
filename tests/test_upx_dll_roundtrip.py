#!/usr/bin/env python3
"""Optional portable CTest: genuine UPX DLLs must reconstruct and load normally.

Requires an already installed UPX; performs no download or native guest run.
All executable artifacts are generated below the explicit test output folder.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec)
    sys.modules[name]=result
    spec.loader.exec_module(result)
    return result


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli',type=Path,required=True)
    parser.add_argument('--script',type=Path,required=True)
    parser.add_argument('--upx',type=Path,required=True)
    parser.add_argument('--tls-fixture-source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    args.cli,args.script,args.upx=args.cli.resolve(),args.script.resolve(),args.upx.resolve()
    args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=True)
    module('owned_pe_tls_fixture',args.tls_fixture_source)
    source=Path(__file__).resolve().parent
    fixture=module('owned_primary_dll_fixture',source/'owned_primary_dll_fixture.py')
    comparator=module('owned_dll_compare',source/'owned_dll_compare.py')
    inputs={str(p):sha(p)for p in(args.cli,args.script,args.upx,args.tls_fixture_source,Path(__file__).resolve(),source/'owned_primary_dll_fixture.py',source/'owned_dll_compare.py')}
    work=Path(tempfile.mkdtemp(prefix='upx-dll-',dir=args.output))
    cases=[]
    def run(command,cwd):
        process=subprocess.run(list(map(str,command)),cwd=cwd,capture_output=True,text=True,timeout=60)
        return dict(command=list(map(str,command)),cwd=str(cwd),returncode=process.returncode,stdout=process.stdout,stderr=process.stderr)
    def load(source,caller,folder,bases):
        folder.mkdir();shutil.copy2(source,folder/'owned.dll');shutil.copy2(caller,folder/'caller.exe');rows=[]
        for adapter in('emul','debug-emul'):
            for base in bases:
                record=run([args.cli,'--'+adapter,'--capture','--image-base',hex(base),folder/'caller.exe'],folder)
                record.update(adapter=adapter,base=base,passed=record['returncode']==0 and '[exited] code=42'in record['stdout'])
                rows.append(record)
        assert all(r['passed']for r in rows),rows
        return rows
    for bits,entry in((32,True),(32,False),(64,True),(64,False)):
        folder=work/(str(bits)+('-entry'if entry else'-entryless'));folder.mkdir()
        original,packet,caller=folder/'original.dll',folder/'packed.dll',folder/'caller.exe'
        original.write_bytes(fixture.dll_image(bits,entry=entry));caller.write_bytes(fixture.caller_image(bits,expected_events=3 if entry else 2))
        packing=run([args.upx,'--best','--strip-relocs=0','--no-progress','-o',packet,original],folder)
        assert packing['returncode']==0 and packet.exists()and sha(packet)!=sha(original),packing
        caller_bases=(0x400000,0x600000)if bits==32 else(0x140000000,0x150000000)
        unpack_bases=(0x10000000,0x11000000)if bits==32 else(0x180000000,0x190000000)
        case=dict(bits=bits,entry=entry,original_sha256=sha(original),packet_sha256=sha(packet),packing=packing,
                  clean_loads=load(original,caller,folder/'clean-loads',caller_bases),
                  packed_loads=load(packet,caller,folder/'packed-loads',caller_bases),unpacks=[])
        for adapter in('emul','debug-emul'):
            for base in unpack_bases:
                out=folder/('unpack-'+adapter+'-'+hex(base));out.mkdir();rebuilt=out/'unpacked.dll'
                options='OUTFILE='+json.dumps(str(rebuilt))+'; ADD_RELOCS=true; ADD_OVERLAY=false;'
                result=run([args.cli,'--'+adapter,'--capture','--image-base',hex(base),'--options',options,'--script',args.script,packet],out)
                assert result['returncode']==0 and rebuilt.exists(),result
                result.update(adapter=adapter,base=base,comparison=comparator.compare(original,rebuilt))
                assert result['comparison']['passed'],result
                result['rebuilt_loads']=load(rebuilt,caller,out/'rebuilt-loads',caller_bases)
                case['unpacks'].append(result)
        cases.append(case)
        print('UPX DLL',bits,'entry'if entry else'entryless','named/ordinal/data exports + TLS + complete reconstruction + real LoadLibrary PASS',flush=True)
    assert inputs=={path:sha(path)for path in inputs},'test input changed during execution'
    result=dict(passed=True,identities=inputs,raw_directory=str(work),cases=cases,
                counts=dict(genuine_producers=len(cases),clean_loads=sum(len(c['clean_loads'])for c in cases),
                            packed_loads=sum(len(c['packed_loads'])for c in cases),unpack_sessions=sum(len(c['unpacks'])for c in cases),
                            complete_comparisons=sum(len(c['unpacks'])for c in cases),
                            rebuilt_loads=sum(sum(len(u['rebuilt_loads'])for u in c['unpacks'])for c in cases)))
    (args.output/'results.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    main()
