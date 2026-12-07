#!/usr/bin/env python3
"""TLS callbacks must precede PE-entry and worker-start debugger stops."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ENTRY_SCRIPT = r'''function getScriptInfo(){return {name:"TLS entry breakpoint test",version:"1.0.0"};}
function getDescription(){return "Verifies actual PE entry stops after both owned TLS callbacks.";}
function getDefaultOptions(){return "";}
function init(){DEBUGGER.create(created);}
function created(){DEBUGGER.setEntryPointBreakpoint(atEntry);}
function atEntry(){if(DEBUGGER.ip()!=DEBUGGER.imageBase()+0x1000)throw "entry event metadata must identify the actual PE entry";var count=DEBUGGER.readU32(DEBUGGER.imageBase()+0x3000);DEBUGGER.log("ENTRY_CALLBACK_COUNT="+count);if(count!=2)throw "entry breakpoint preceded TLS callbacks";DEBUGGER.stop();}
'''
WORKER_SCRIPT = r'''function getScriptInfo(){return {name:"TLS worker breakpoint test",version:"1.0.0"};}
function getDescription(){return "Verifies worker starts after actual thread attach callbacks.";}
function getDefaultOptions(){return "";}
function init(){DEBUGGER.create(created);}
function created(){DEBUGGER.setHardwareBreakpoint(DEBUGGER.imageBase()+0x1800,atWorker,1);}
function atWorker(){var log=DEBUGGER.imageBase()+0x3000,count=DEBUGGER.readU32(log);DEBUGGER.log("WORKER_CALLBACK_COUNT="+count);if(count!=4)throw "worker start preceded thread TLS callbacks";if(DEBUGGER.readU32(log+0x54)!=2||DEBUGGER.readU32(log+0x74)!=2||DEBUGGER.readU32(log+0x58)==1||DEBUGGER.readU32(log+0x58)!=DEBUGGER.readU32(log+0x78))throw "callbacks used the wrong worker context";DEBUGGER.stop();}
'''

def worker_image(fixture, bits):
 data=bytearray(fixture.image(bits));w=bits//8;raw=lambda r:r-0x1000+0x400
 def put(at,n,v):data[at:at+n]=v.to_bytes(n,'little')
 def at(r,n,v):put(raw(r),n,v)
 dirs=0x98+(96 if bits==32 else 112)
 put(dirs+8,4,0x8000);put(dirs+12,4,40)
 at(0x8000,4,0x8100);at(0x800c,4,0x8080);at(0x8010,4,0x8200)
 for r,b in [(0x8080,b'kernel32.dll\0'),(0x8300,b'\0\0CreateThread\0'),(0x8320,b'\0\0Sleep\0')]:data[raw(r):raw(r)+len(b)]=b
 for i,r in enumerate([0x8300,0x8320]):at(0x8100+i*w,w,r);at(0x8200+i*w,w,r)
 c=fixture.Code(0x1000)
 if bits==32:
  c.emit('e8 00 00 00 00 5b 81 eb');c.u32(0x1005)
  c.emit('8d b3 00 38 00 00 89 5e 10 8b 83 04 82 00 00 89 46 50 8d 46 60 50 6a 00 56 8d 83 00 18 00 00 50 6a 00 6a 00 ff 93 00 82 00 00 eb fe')
 else:
  c.emit('48 8d 1d');c.u32(-0x1007)
  c.emit('48 8d b3 00 38 00 00 48 89 5e 10 48 8b 83 08 82 00 00 48 89 46 50 31 c9 31 d2 4c 8d 83 00 18 00 00 49 89 f1 48 83 ec 38 48 c7 44 24 20 00 00 00 00 48 8d 46 60 48 89 44 24 28 ff 93 00 82 00 00 eb fe')
 assert len(c.b)<0x100
 data[raw(0x1000):raw(0x1000)+0x100]=bytes(0x100);data[raw(0x1000):raw(0x1000)+len(c.b)]=c.finish()
 return bytes(data)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--generator', '--fixture-generator', dest='fixture_generator', type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    spec = importlib.util.spec_from_file_location('owned_tls_fixture', args.fixture_generator.resolve())
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    work_root = args.work.resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(prefix='tls-callback-breakpoints-', dir=work_root) as work:
        root = Path(work)
        for bits in (32, 64):
            for kind, script_text, payload, marker in (
                ('entry', ENTRY_SCRIPT, fixture.image(bits), 'ENTRY_CALLBACK_COUNT=2'),
                ('worker', WORKER_SCRIPT, worker_image(fixture, bits), 'WORKER_CALLBACK_COUNT=4'),
            ):
                folder = root/(kind+str(bits))
                folder.mkdir()
                target = folder/'owned.exe'
                target.write_bytes(payload)
                script = folder/'verify.ds'
                script.write_text(script_text)
                for adapter in ('emul', 'debug-emul'):
                    command = [str(cli), '--'+adapter, '--capture', '--script', str(script), str(target)]
                    result = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=30)
                    row = dict(bits=bits, adapter=adapter, kind=kind, returncode=result.returncode,
                               stdout=result.stdout, stderr=result.stderr)
                    rows.append(row)
                    if result.returncode or marker not in result.stdout.splitlines():
                        print(json.dumps(row, indent=2), file=sys.stderr)
                        raise SystemExit('TLS callback execute-stop regression')
    print(json.dumps(dict(total=len(rows), passed=len(rows), cases=rows), indent=2))

if __name__ == '__main__':
    main()
