#!/usr/bin/env python3
"""Execute shared .ds API hooks against source-defined PE32/64 in both adapters."""
import argparse,hashlib,json,struct,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True

def align(n,a):return (n+a-1)//a*a
def pe(bits,sections,entry=0x1000,dll=False,exports=None,imports=None,relocs=None):
 base=(0x500000 if bits==32 else 0x150000000)if dll else(0x400000 if bits==32 else 0x140000000)
 header=bytearray(0x400);header[:2]=b'MZ';struct.pack_into('<I',header,0x3c,0x80);nt=0x80;opt=0x98;optional=0xe0 if bits==32 else 0xf0
 header[nt:nt+4]=b'PE\0\0';struct.pack_into('<HHIIIHH',header,nt+4,0x14c if bits==32 else 0x8664,len(sections),0,0,0,optional,(0x102 if bits==32 else 0x22)|(0x2000 if dll else 0))
 struct.pack_into('<H',header,opt,0x10b if bits==32 else 0x20b);struct.pack_into('<II',header,opt+16,entry,0x1000)
 if bits==32:struct.pack_into('<II',header,opt+24,0x3000,base)
 else:struct.pack_into('<Q',header,opt+24,base)
 struct.pack_into('<II',header,opt+32,0x1000,0x200);struct.pack_into('<HHHHHH',header,opt+40,4,0,0,0,4,0)
 struct.pack_into('<II',header,opt+56,align(max(r+len(b)for _,r,b,_ in sections),0x1000),0x400);struct.pack_into('<HH',header,opt+68,3,0x140)
 if bits==32:struct.pack_into('<IIIIII',header,opt+72,0x100000,0x1000,0x100000,0x1000,0,16);directory=opt+96
 else:struct.pack_into('<QQQQII',header,opt+72,0x100000,0x1000,0x100000,0x1000,0,16);directory=opt+112
 for index,value in [(0,exports),(1,imports),(5,relocs)]:
  if value:struct.pack_into('<II',header,directory+index*8,*value)
 out=bytearray(header)
 for i,(name,rva,body,flags)in enumerate(sections):
  size=align(len(body),0x200);struct.pack_into('<8sIIIIIIHHI',out,opt+optional+i*40,name.encode(),len(body),rva,size,len(out),0,0,0,0,flags);out.extend(body);out.extend(bytes(size-len(body)))
 return bytes(out)

def imports(bits):
 groups=[('kernel32.dll',['GetCurrentProcessId','GetTickCount','lstrlenA','CreateFileA','LoadLibraryA','GetProcAddress','FreeLibrary','VirtualAlloc','ExitProcess']),('msvcrt.dll',['strcmp']),('user32.dll',['FindWindowA','DialogBoxParamW','EndDialog'])]
 w=bits//8;data=bytearray(0x800);cursor=(len(groups)+1)*20;slots={}
 for group,(dll,names)in enumerate(groups):
  d=cursor;raw=dll.encode()+b'\0';data[d:d+len(raw)]=raw;cursor+=len(raw);cursor=align(cursor,w);ilt=cursor;cursor+=(len(names)+1)*w;iat=cursor;cursor+=(len(names)+1)*w
  struct.pack_into('<5I',data,group*20,0x4000+ilt,0,0,0x4000+d,0x4000+iat)
  for i,name in enumerate(names):
   cursor=align(cursor,2);raw=b'\0\0'+name.encode()+b'\0';at=cursor;data[at:at+len(raw)]=raw;cursor+=len(raw)
   for table in [ilt,iat]:data[table+i*w:table+(i+1)*w]=(0x4000+at).to_bytes(w,'little')
   slots[name]=0x4000+iat+i*w
 assert cursor<=len(data)
 return bytes(data),slots

def fixture(bits,helpers):
 from owned_pe_child_fixture import Code
 from owned_pe_dialog_fixture import append_dialogs
 base=0x400000 if bits==32 else 0x140000000;idata,iat=imports(bits);c=Code(bits,base,iat)
 strings=bytearray(0x200);values={'same':'same','hello':'hello','file':'owned-never-created.bin','kernel':'kernel32.dll','strlen':'lstrlenA','dll':'owned-api.dll','owned':'Owned','class':'#32770','title':'Owned dialog'};addresses={};at=0
 for name,value in values.items():raw=value.encode()+b'\0';addresses[name]=0x2000+at;strings[at:at+len(raw)]=raw;at+=len(raw)
 c.emit('55 89 e5 53 56 57 83 ec 40'if bits==32 else'55 48 89 e5 53 56 57 48 83 ec 48')
 def call(name,args,slot=None,cdecl=False):
  c.call(name,args)
  if cdecl and bits==32:c.emit('83 c4 08')
  if slot is not None:c.store32(slot)
 def store_pointer(rva):
  if bits==64:c.emit('48 89 05');c.u32(rva-(0x1000+len(c.data)+4))
  else:c.store32(rva)
 for slot in [0x3000,0x3004]:call('strcmp',[('va',addresses['same']),('va',addresses['same'])],slot,True)
 for slot in [0x3008,0x300c]:call('GetCurrentProcessId',[],slot)
 for slot in [0x3010,0x3014]:call('lstrlenA',[('va',addresses['hello'])],slot)
 call('CreateFileA',[('va',addresses['file']),('imm',0x11223344),('imm',0x55667788),('imm',0),('imm',3),('imm',0x80),('imm',0xfedcba9876543210 if bits==64 else 0xaabbccdd)]);store_pointer(0x3018)
 for slot in [0x3020,0x3024]:call('GetTickCount',[],slot)
 call('LoadLibraryA',[('va',addresses['kernel'])]);c.move('rbx','rax')
 call('GetProcAddress',[('reg','rbx'),('va',addresses['strlen'])]);store_pointer(0x3060)
 if bits==32:c.emit('68');c.va(addresses['hello']);c.emit('ff d0')
 else:c.constant('rcx',addresses['hello'],True);c.emit('ff d0')
 c.store32(0x3028)
 # Copy the complete actual modeled slot into owned executable memory. Both
 # calls retain their own real caller frame while tailing into the API owner.
 c.load('rsi',0x3060)
 call('VirtualAlloc',[('imm',0),('imm',0x1000),('imm',0x3000),('imm',0x40)])
 store_pointer(0x30a0);c.move('rdi','rax');c.constant('rcx',0x10);c.emit('fc f3 a4')
 for index,slot in enumerate([0x3090,0x3094]):
  c.load('rax',0x30a0)
  if bits==32:c.emit('68');c.va(addresses['hello'])
  else:c.constant('rcx',addresses['hello'],True)
  if index==0:helpers['before_copy']=0x1000+len(c.data)
  c.emit('ff d0')
  if index==0:helpers['after_copy']=0x1000+len(c.data)
  c.store32(slot)
 call('LoadLibraryA',[('va',addresses['dll'])]);c.move('rbx','rax');store_pointer(0x3030)
 call('GetProcAddress',[('reg','rbx'),('va',addresses['owned'])]);store_pointer(0x3038);helpers['after_lookup']=0x1000+len(c.data)
 c.emit('ff d0');c.store32(0x3040)
 call('FreeLibrary',[('reg','rbx')],0x3044);helpers['after_free']=0x1000+len(c.data)
 call('DialogBoxParamW',[('imm',base),('imm',100),('imm',0),('va',0x1800),('imm',0)],0x3074)
 call('ExitProcess',[('imm',0)]);c.emit('f4');assert len(c.data)<0x800
 c.data.extend(bytes(0x800-len(c.data)))
 c.emit('55 89 e5 53 8b 5d 08 81 7d 0c 10 01 00 00'if bits==32 else'55 48 89 e5 53 48 83 ec 38 48 89 cb 81 fa 10 01 00 00')
 c.branch('0f 85','callback_return');c.store32(0x3070,'rbx')
 call('FindWindowA',[('va',addresses['class']),('imm',0)],0x3080)
 call('FindWindowA',[('imm',0),('va',addresses['title'])],0x3084)
 call('FindWindowA',[('va',addresses['class']),('va',addresses['title'])],0x3088)
 call('EndDialog',[('reg','rbx'),('imm',0x77)]);c.labels['callback_return']=len(c.data)
 c.emit('b8 01 00 00 00 5b c9 c2 10 00'if bits==32 else'b8 01 00 00 00 48 83 c4 38 5b 5d c3')
 code=c.finish();relocations=bytearray()
 for page in sorted({r&~0xfff for r,_ in c.relocations}):
  entries=[(kind<<12)|(r&0xfff)for r,kind in c.relocations if r&~0xfff==page]
  if len(entries)&1:entries.append(0)
  relocations.extend(struct.pack('<II',page,8+2*len(entries))+struct.pack('<'+'H'*len(entries),*entries))
 image=pe(bits,[('.text',0x1000,code,0x60000020),('.rdata',0x2000,bytes(strings),0x40000040),('.data',0x3000,bytes(0x100),0xc0000040),('.idata',0x4000,idata,0xc0000040),('.reloc',0x5000,bytes(relocations),0x42000040)],imports=(0x4000,80),relocs=(0x5000,len(relocations)))
 return bytes(append_dialogs(image,bits))

def owned_dll(bits):
 data=bytearray(0x100);struct.pack_into('<IIIIIIIIII',data,0,0,0,0,0x2080,7,1,1,0x2040,0x2050,0x2060)
 struct.pack_into('<I',data,0x40,0x1000);struct.pack_into('<I',data,0x50,0x2090);struct.pack_into('<H',data,0x60,0)
 data[0x80:0x80+14]=b'owned-api.dll\0';data[0x90:0x96]=b'Owned\0'
 return pe(bits,[('.text',0x1000,bytes.fromhex('b8 09 00 00 00 c3'),0x60000020),('.edata',0x2000,bytes(data),0x40000040)],entry=0,dll=True,exports=(0x2000,len(data)))

SCRIPT=r'''
function need(ok,message){if(!ok)throw "API integration: "+message;}
function bad(f){var failed=false;try{f();}catch(e){failed=true;}need(failed,"invalid argument accepted");}
function text(p){var t="";for(var i=0;i<0x100;i++){var c=DEBUGGER.readU8(p+i);if(!c)return t;t+=String.fromCharCode(c);}throw "unbounded fixture text";}
var observed=0,pidHits=0,cdeclHits=0,lengthHits=0,fileHits=0,windowHits=0,ownedHits=0,copiedHits=0;
function init(){DEBUGGER.create(function(){
 var base=DEBUGGER.imageBase(),width=DEBUGGER.pointerSize();
 need(DEBUGGER.resolveApi("KeRnEl32!lstrlenA")===DEBUGGER.resolveApi("kernel32.DLL!lstrlenA"),"module normalization");
 need(DEBUGGER.resolveApi("kernel32!LSTRLENA")===null,"export case");
 need(DEBUGGER.resolveApi("missing-library.dll!Absent")===null,"unloaded module");
 need(DEBUGGER.resolveApi("owned-api.dll!Owned")===null,"owned DLL absent before real load");
 need(DEBUGGER.resolveApi("kernel32!AbsentExport")===null,"missing export");
 bad(function(){DEBUGGER.resolveApi("kernel32");});bad(function(){DEBUGGER.resolveApi("!X");});bad(function(){DEBUGGER.resolveApi("kernel32!");});bad(function(){DEBUGGER.resolveApi("kernel32!X!Y");});
 bad(function(){DEBUGGER.setApiBreakpoint("missing!Absent",function(){});});bad(function(){DEBUGGER.hookApi("missing!Absent",0,function(){});});
 bad(function(){DEBUGGER.hookApi("kernel32!lstrlenA",0x41,function(){});});bad(function(){DEBUGGER.hookApi("kernel32!lstrlenA",1,function(){},"fastcall");});
 need(!DEBUGGER.removeApiHook(0x76543210),"absent hook removal");
 var cmp=DEBUGGER.hookApi("msvcrt!strcmp",2,function(c){cdeclHits++;need(c.name==="msvcrt!strcmp"&&c.args.length===2&&text(c.args[0])==="same"&&text(c.args[1])==="same","cdecl frame");need(DEBUGGER.removeApiHook(cmp),"self-remove cdecl");return -7;},"cdecl");
 var strlen=DEBUGGER.hookApi("kernel32!lstrlenA",1,function(c){lengthHits++;need(c.address===DEBUGGER.ip()&&text(c.args[0])==="hello"&&c.returnAddress>base+0x1000&&c.returnAddress<base+0x1800,"entry frame");need(DEBUGGER.removeApiHook(strlen),"self-remove stdcall");return 0x1234;});
 DEBUGGER.setApiBreakpoint("kernel32!GetCurrentProcessId",function(){pidHits++;},1);
 DEBUGGER.hookApi("kernel32!GetTickCount",0,function(c){need(c.args.length===0,"zero args");observed++;});
 bad(function(){DEBUGGER.hookApi("KERNEL32.DLL!GetTickCount",0,function(){});});bad(function(){DEBUGGER.setApiBreakpoint("kernel32!GetTickCount",function(){});});
 DEBUGGER.hookApi("kernel32!CreateFileA",7,function(c){fileHits++;need(c.args.length===7&&text(c.args[0])==="owned-never-created.bin"&&c.args[1]===0x11223344&&c.args[2]===0x55667788&&c.args[3]===0&&c.args[4]===3&&c.args[5]===0x80,"seven argument frame");need(c.args[6]===(width===8?"0xfedcba9876543210":0xaabbccdd),"wide unsigned arg");return -1;});
 DEBUGGER.hookApi("user32!FindWindowA",2,function(c){windowHits++;if(c.args[0]&&text(c.args[0])==="#32770"&&!c.args[1])return 0;});
 DEBUGGER.setBreakpoint(base+BEFORE_COPY,function(){var id=DEBUGGER.hookApi("kernel32!lstrlenA",1,function(c){copiedHits++;need(c.address===DEBUGGER.resolveApi("kernel32!lstrlenA")&&c.address===DEBUGGER.ip()&&c.args.length===1&&text(c.args[0])==="hello"&&c.returnAddress===base+AFTER_COPY,"copied tail original caller frame");need(DEBUGGER.removeApiHook(id),"copied owner hook self-removal");return 0x5678;});},1);
 DEBUGGER.setBreakpoint(base+AFTER_LOOKUP,function(){var p=DEBUGGER.resolveApi("OWNED-API!Owned");need(p!==null&&p===DEBUGGER.readU32(base+0x3038)+(width===8?DEBUGGER.readU32(base+0x303c)*0x100000000:0),"real dynamic DLL export");DEBUGGER.setApiBreakpoint("owned-api!Owned",function(){ownedHits++;},1);},1);
 DEBUGGER.setBreakpoint(base+AFTER_FREE,function(){need(DEBUGGER.resolveApi("owned-api!Owned")===null,"unloaded DLL absent");},1);
 DEBUGGER.setApiBreakpoint("kernel32!ExitProcess",function(){
  need(cdeclHits===1&&lengthHits===1&&pidHits===1&&observed===2&&fileHits===1&&windowHits===3&&ownedHits===1&&copiedHits===1,"callback counts");
  need(DEBUGGER.readU32(base+0x3000)===0xfffffff9&&DEBUGGER.readU32(base+0x3004)===0,"cdecl signed return and real second call");
  need(DEBUGGER.readU32(base+0x3008)>0&&DEBUGGER.readU32(base+0x3008)===DEBUGGER.readU32(base+0x300c),"one-shot preserved real API");
  need(DEBUGGER.readU32(base+0x3010)===0x1234&&DEBUGGER.readU32(base+0x3014)===5&&DEBUGGER.readU32(base+0x3028)===5,"self-removal and dynamic IAT call");
  need(DEBUGGER.readU32(base+0x3090)===0x5678&&DEBUGGER.readU32(base+0x3094)===5,"copied tail hook return and genuine service after self-removal");
  need(DEBUGGER.readU32(base+0x3018)===0xffffffff&&(width===4||DEBUGGER.readU32(base+0x301c)===0xffffffff),"negative full-width return");
  need(DEBUGGER.readU32(base+0x3040)===9&&DEBUGGER.readU32(base+0x3044)===1,"real DLL call and unload");
  var hwnd=DEBUGGER.readU32(base+0x3070);need(hwnd>0&&DEBUGGER.readU32(base+0x3074)===0x77,"actual owned dialog completed");
  need(DEBUGGER.readU32(base+0x3080)===0&&DEBUGGER.readU32(base+0x3084)===hwnd&&DEBUGGER.readU32(base+0x3088)===hwnd,"selective hide and genuine original FindWindow queries");
  DEBUGGER.log("API_HOOK_INTEGRATION_OK");DEBUGGER.stop();
 },1);
});}
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--cli',type=Path,required=True);p.add_argument('--work',type=Path,required=True);p.add_argument('--fixture-dir',type=Path,required=True);p.add_argument('--report',type=Path);p.add_argument('--segment-test',type=Path);p.add_argument('--sample',type=Path,default=Path(__file__).resolve().parent.parent/'debugscripts/PE/example_FindWindow_hooks.ds');a=p.parse_args();sys.path.insert(0,str(a.fixture_dir.resolve()));a.work.mkdir(parents=True,exist_ok=True);rows=[];segments=[];negative=[];mutation=[];samples=[]
 with tempfile.TemporaryDirectory(prefix='api-hooks-',dir=a.work)as work:
  for bits in [32,64]:
   folder=Path(work)/str(bits);folder.mkdir();helpers={};target=folder/'owned.exe';target.write_bytes(fixture(bits,helpers));(folder/'owned-api.dll').write_bytes(owned_dll(bits));script=folder/'verify.ds';script.write_text(SCRIPT.replace('AFTER_LOOKUP',hex(helpers['after_lookup'])).replace('AFTER_FREE',hex(helpers['after_free'])).replace('BEFORE_COPY',hex(helpers['before_copy'])).replace('AFTER_COPY',hex(helpers['after_copy'])))
   if a.segment_test:
    r=subprocess.run([str(a.segment_test.resolve()),str(target),str(folder),str(bits)],text=True,capture_output=True,timeout=15);assert r.returncode==0,(r.stdout,r.stderr);segments.append(json.loads(r.stdout))
   for adapter in ['emul','debug-emul']:
    command=[str(a.cli.resolve()),'--'+adapter,'--capture','--script',str(script),str(target)];r=subprocess.run(command,cwd=folder,text=True,capture_output=True,timeout=30);row={'bits':bits,'adapter':adapter,'returncode':r.returncode,'stdout':r.stdout,'stderr':r.stderr,'input_sha256':hashlib.sha256(target.read_bytes()).hexdigest()};rows.append(row)
    if r.returncode or 'API_HOOK_INTEGRATION_OK'not in r.stdout:raise RuntimeError(json.dumps(row,indent=2))
    assert not(folder/'owned-never-created.bin').exists()
    for label,body,marker in [('exception','throw "owned hook exception";','owned hook exception'),('null','return null;','API hook must return'),('boolean','return true;','API hook must return'),('fraction','return 1.5;','API hook must return'),('unsafe','return 0x20000000000000;','API hook must return')]:
     control=folder/('bad-'+label+'.ds');control.write_text('function init(){DEBUGGER.create(function(){DEBUGGER.hookApi("msvcrt!strcmp",2,function(c){'+body+'},"cdecl");});}')
     bad_run=subprocess.run([str(a.cli.resolve()),'--'+adapter,'--script',str(control),str(target)],cwd=folder,text=True,capture_output=True,timeout=15)
     record={'bits':bits,'adapter':adapter,'case':label,'returncode':bad_run.returncode,'stdout':bad_run.stdout,'stderr':bad_run.stderr};negative.append(record)
     assert bad_run.returncode!=0 and marker in bad_run.stderr,record
    control=folder/'argument-copy.ds';control.write_text('function init(){DEBUGGER.create(function(){DEBUGGER.hookApi("msvcrt!strcmp",2,function(c){c.args[0]=0;c.args[1]=0;},"cdecl");DEBUGGER.setApiBreakpoint("kernel32!GetCurrentProcessId",function(){if(DEBUGGER.readU32(DEBUGGER.imageBase()+0x3000)!==0)throw "copied args changed original frame";DEBUGGER.log("ARGUMENT_COPY_OK");DEBUGGER.stop();},1);});}')
    good_run=subprocess.run([str(a.cli.resolve()),'--'+adapter,'--script',str(control),str(target)],cwd=folder,text=True,capture_output=True,timeout=15);record={'bits':bits,'adapter':adapter,'returncode':good_run.returncode,'stdout':good_run.stdout,'stderr':good_run.stderr};mutation.append(record);assert good_run.returncode==0 and 'ARGUMENT_COPY_OK'in good_run.stdout,record
    for label,options,hidden,logs in [('default',None,False,0),('observe','ENABLED=true;ACTION=observe;WINDOW_CLASS="#32770";',False,3),('hide','ENABLED=true;ACTION=hide;WINDOW_CLASS="#32770";',True,3),('other-class','ENABLED=true;ACTION=hide;WINDOW_CLASS=OTHER;',False,3),('once','ENABLED=true;ACTION=hide;WINDOW_CLASS="#32770";ONCE=true;',True,1)]:
     sample=folder/('sample-'+label+'.ds');wrapper='''
var realSampleInit=init;
init=function(){var originalCreate=DEBUGGER.create;DEBUGGER.create=function(callback){return originalCreate(function(){callback();DEBUGGER.setApiBreakpoint("kernel32!ExitProcess",function(){var base=DEBUGGER.imageBase(),hwnd=DEBUGGER.readU32(base+0x3070);if(!hwnd||DEBUGGER.readU32(base+0x3080)!==EXPECTED_FIRST||DEBUGGER.readU32(base+0x3084)!==hwnd||DEBUGGER.readU32(base+0x3088)!==hwnd)throw "real sample visibility/title/class mismatch";DEBUGGER.log("SAMPLE_VERIFIED");DEBUGGER.stop();},1);});};realSampleInit();};
'''.replace('EXPECTED_FIRST','0'if hidden else'hwnd')
     sample.write_text(a.sample.read_text()+wrapper);command=[str(a.cli.resolve()),'--'+adapter,'--script',str(sample)]
     if options:command+=['--options',options]
     command+=[str(target)];sample_run=subprocess.run(command,cwd=folder,text=True,capture_output=True,timeout=15);record={'bits':bits,'adapter':adapter,'case':label,'options':options,'returncode':sample_run.returncode,'stdout':sample_run.stdout,'stderr':sample_run.stderr};samples.append(record)
     assert sample_run.returncode==0 and 'SAMPLE_VERIFIED'in sample_run.stdout,record
     assert len([line for line in sample_run.stdout.splitlines()if ' class='in line])==logs,record
 result={'total':len(rows)+len(negative)+len(mutation)+len(segments)+len(samples),'passed':len(rows)+len(negative)+len(mutation)+len(segments)+len(samples),'scope':'Owned guest PE32/64, real emulation through both adapters; no native Windows DebugAPI execution claimed.','cli_sha256':hashlib.sha256(a.cli.read_bytes()).hexdigest(),'cases':rows,'negative_callbacks':negative,'argument_copy_controls':mutation,'sample_controls':samples,'sample_sha256':hashlib.sha256(a.sample.read_bytes()).hexdigest(),'public_segment_bases':segments}
 if a.report:a.report.write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps(result,indent=2))
if __name__=='__main__':main()
