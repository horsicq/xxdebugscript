/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Offline file transformation uses owned buffers, without launching a target. */
#include <xxdebugscript/xxdebugscript.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned calls, destroyed; } target;
static unsigned checks, failures;
#define CHECK(c) do { ++checks; if (!(c)) { fprintf(stderr,"FAIL line %u: %s\n",__LINE__,#c); ++failures; } } while (0)
static void destroy(void *c) { ++((target *)c)->destroyed; }
static xxdebugscript_status launch(void *c,const xxdebugscript_launch_options *o)
{ (void)o; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status event(void *c,xxdebugscript_event *e)
{ (void)e; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status resume(void *c,int step)
{ (void)step; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status terminate(void *c,int code)
{ (void)code; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status read_memory(void *c,uint64_t a,void *b,size_t n,size_t *done)
{ (void)a; (void)b; (void)n; *done=0; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status write_memory(void *c,uint64_t a,const void *b,size_t n,size_t *done)
{ (void)a; (void)b; (void)n; *done=0; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status get_regs(void *c,xxdebugscript_registers *r)
{ (void)r; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status set_regs(void *c,const xxdebugscript_registers *r)
{ (void)r; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status mode(void *c,xxdebugscript_mode *m)
{ (void)m; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status set_bp(void *c,xxdebugscript_bp_type t,uint64_t a,uint32_t n,uint32_t *id)
{ (void)t; (void)a; (void)n; (void)id; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status remove_bp(void *c,uint32_t id)
{ (void)id; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static const xxdebugscript_target_ops ops={
    .abi_version=XXDEBUGSCRIPT_TARGET_ABI,.destroy=destroy,.launch=launch,.wait_event=event,
    .resume=resume,.terminate=terminate,.read_memory=read_memory,.write_memory=write_memory,
    .get_registers=get_regs,.set_registers=set_regs,.get_mode=mode,.set_breakpoint=set_bp,.remove_breakpoint=remove_bp
};

static void put16(unsigned char *p,unsigned v){p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);}
static void put32(unsigned char *p,unsigned v){put16(p,v);put16(p+2,v>>16);}
/* An owned minimal PE/CLI module with a genuine metadata table/heap layout.
 * No downloaded sample, compiler, CLR or target execution is needed. */
static void image(unsigned char *p,int us)
{
 unsigned at=0x2a0;
 memset(p,0,0x600);put16(p,0x5a4d);put32(p+0x3c,0x80);put32(p+0x80,0x4550);
 put16(p+0x84,0x14c);put16(p+0x86,1);put16(p+0x94,0xe0);put16(p+0x96,0x102);
 put16(p+0x98,0x10b);put32(p+0x98+8,0x400);put32(p+0x98+28,0x400000);
 put32(p+0x98+32,0x1000);put32(p+0x98+36,0x200);put32(p+0x98+56,0x3000);
 put32(p+0x98+60,0x200);put16(p+0x98+68,3);put32(p+0x98+92,16);
 put32(p+0x98+96+14*8,0x2000);put32(p+0x98+96+14*8+4,72);
 memcpy(p+0x178,".text",5);put32(p+0x178+8,0x400);put32(p+0x178+12,0x2000);
 put32(p+0x178+16,0x400);put32(p+0x178+20,0x200);put32(p+0x178+36,0x60000040);
 put32(p+0x200,72);put16(p+0x204,2);put16(p+0x206,5);put32(p+0x208,0x2080);
 put32(p+0x20c,0x180);put32(p+0x210,1);put32(p+0x214,0x06000001);
 put32(p+0x280,0x424a5342);put16(p+0x284,1);put16(p+0x286,1);put32(p+0x28c,12);
 memcpy(p+0x290,"v4.0.30319",10);put16(p+0x29e,us?5:4);
 put32(p+at,0x80);put32(p+at+4,0x80);memcpy(p+at+8,"#~",3);at+=12;
 put32(p+at,0x100);put32(p+at+4,0x20);memcpy(p+at+8,"#Strings",9);at+=20;
 put32(p+at,0x120);put32(p+at+4,0x10);memcpy(p+at+8,"#Blob",6);at+=16;
 put32(p+at,0x130);put32(p+at+4,0x10);memcpy(p+at+8,"#GUID",6);at+=16;
 if(us){put32(p+at,0x140);put32(p+at+4,0x10);memcpy(p+at+8,"#US",4);}
 p[0x304]=2;p[0x307]=1;put32(p+0x308,0x45);put32(p+0x318,1);put32(p+0x31c,1);put32(p+0x320,1);
 /* Module, TypeDef, MethodDef rows (10,14,14 bytes). */
 put16(p+0x326,1);put16(p+0x328,1);
 put16(p+0x332,1);put16(p+0x338,1);put16(p+0x33a,1);
 put32(p+0x33c,0x2300);put16(p+0x342,0x10);put16(p+0x344,10);put16(p+0x346,1);put16(p+0x348,1);
 memcpy(p+0x381,"<Module>",9);memcpy(p+0x38a,"M",2);p[0x3a1]=3;p[0x3a2]=0;p[0x3a3]=0;p[0x3a4]=1;
 p[0x500]=0x0e;p[0x501]=0x17;p[0x502]=0x26;p[0x503]=0x2a;
}
static xxdebug_script *open_image(target *state,const char *path,const unsigned char *bytes)
{
 xxdebugscript_target descriptor={&ops,state};FILE *f=fopen(path,"wb");xxdebug_script *s;
 CHECK(f!=NULL);if(!f)return NULL;
 CHECK(fwrite(bytes,1,0x600,f)==0x600);CHECK(fclose(f)==0);
 s=xxdebug_script_new_target(&descriptor,path);CHECK(s!=NULL);return s;
}
static void signed_image(unsigned char *p)
{
 image(p,1);memmove(p+0x328,p+0x324,38);put32(p+0x30c,1);put32(p+0x324,1);
 memset(p+0x34e,0,22);put32(p+0x34e,0x8004);put16(p+0x352,1);put32(p+0x35a,1);
 put16(p+0x35e,5);put16(p+0x360,1);p[0x3a5]=3;memcpy(p+0x3a6,"abc",3);
 put32(p+0x210,9);put32(p+0x220,0x2320);put32(p+0x224,0x20);memset(p+0x520,0xa5,0x20);
}
static void pointer_image(unsigned char *p,int duplicate)
{
 image(p,1);memset(p+0x300,0,0x80);p[0x304]=2;p[0x307]=1;put32(p+0x308,0x65);
 put32(p+0x318,1);put32(p+0x31c,1);put32(p+0x320,2);put32(p+0x324,2);
 put16(p+0x32a,1);put16(p+0x32c,1);
 put16(p+0x336,1);put16(p+0x33c,1);put16(p+0x33e,1);
 put16(p+0x340,1);put16(p+0x342,duplicate?1:2);
 put32(p+0x344,0x2300);put16(p+0x34a,0x10);put16(p+0x34c,10);put16(p+0x34e,1);put16(p+0x350,1);
 put16(p+0x358,0x410);put16(p+0x35a,10);put16(p+0x35c,1);put16(p+0x35e,1);
}
static void run(xxdebug_script *s,const char *code,int expected)
{
 const char *error=NULL;int ok=xxdebug_script_run(s,code,strlen(code),"dotnet-native-api",&error);
 if(ok!=expected)fprintf(stderr,"unexpected script result %d: %s\n",ok,error?error:"no error");
 CHECK(ok==expected);CHECK(expected?error==NULL:error!=NULL);
}
static const char check[]=
 "function need(x){if(!x)throw 'native API mismatch';}"
 "function bad(f){var rejected=false;try{f();}catch(e){rejected=true;}if(!rejected)throw 'native API accepted invalid argument';}"
 "function init(){"
 " bad(function(){DotNet.rowSize(6);});"
 " bad(function(){DotNet.validateMetadata();});"
 " bad(function(){DotNet.methodSpan(0x06000001);});"
 " var x=DotNet.open(true,true),m=x.methods[1];"
 " need(DotNet.validateMetadata());bad(function(){DotNet.validateMetadata(1);});"
 " need(x.rows[0]==1&&x.rows[2]==1&&x.rows[6]==1&&DotNet.rowSize(0)==10&&DotNet.rowSize(2)==14&&DotNet.rowSize(6)==14);"
 " need(DotNet.idx(6)==2&&DotNet.coded(2,[2,1,27])==2&&DotNet.row(6,1)==0x33c);"
 " x.rows[6]=0;x.sizes[6]=0;x.starts[6]=0;need(DotNet.rowSize(6)==14&&DotNet.row(6,1)==0x33c&&DotNet.validateMetadata());"
 " need(DotNet.stringIs(1,'<Module>')&&DotNet.signature(1,[0,0,1])&&!DotNet.signature(1,[0,1,1]));"
 " var refs=DotNet.stringReferences(1,9);need(refs.length==2&&refs[0].table==0&&refs[1].table==2);"
 " refs=DotNet.stringReferences(10,1);need(refs.length==1&&refs[0].table==6&&refs[0].rid==1&&refs[0].index==10);"
 " need(refs[0].offset==0x38a);refs=DotNet.stringReferences(2,1);need(refs.length==2&&refs[0].index==1&&refs[1].index==1);"
 " bad(function(){DotNet.stringReferences(0,1);});bad(function(){DotNet.stringReferences(1,0);});bad(function(){DotNet.stringReferences(31,2);});"
 " need(DotNet.blob(1).size==3&&DotNet.rva(0x2300,4)==0x500&&DotNet.read(0x500,1)==0x0e);"
 " need(m.code==0x501&&m.length==3&&m.locals==0&&m.il.length==3&&m.targets.length==0);"
 " var extent=DotNet.methodSpan(0x06000001);need(extent.rva==0x2300&&extent.headerOffset==0x500&&extent.codeOffset==0x501&&extent.codeSize==3&&extent.totalSize==4&&extent.maxStack==8&&extent.localSignatureToken==0&&!extent.initLocals&&!extent.hasExceptionHandlers);"
 " extent.totalSize=0;need(DotNet.methodSpan(0x06000001).totalSize==4);"
 " bad(function(){DotNet.methodSpan(0x04000001);});bad(function(){DotNet.methodSpan(0x06000000);});bad(function(){DotNet.methodSpan(0x06000002);});bad(function(){DotNet.methodSpan({rid:1});});bad(function(){DotNet.methodSpan('0x06000001');});bad(function(){DotNet.methodSpan(0x06000001,0);});"
 " need(DotNet.methodToken(0x06000001)==1&&DotNet.getMethod(0x06000001).rid==1);"
 " need(DotNet.codeRead(m,0,1)==0x17&&DotNet.match(m,[0x17,0x26,0x2a]));"
 " need(DotNet.integer(m,m.il[0])==1);DotNet.safeSpan(m,0,3);"
 " var units=DotNet.utf16([0xf0,0x9f,0x8c,0x8d],0,4);need(units.length==2&&units[0]==0xd83c&&units[1]==0xdf0d);"
 " var pool=[0],token=DotNet.appendString(pool,units);need(token==0x70000001&&pool.length==7);"
 " bad(function(){DotNet.row(-1,1);});bad(function(){DotNet.row(6,0);});bad(function(){DotNet.row(6,2);});"
 " bad(function(){DotNet.rowSize(45);});bad(function(){DotNet.coded(17,[2]);});bad(function(){DotNet.coded(2,{length:1,0:2});});"
 " bad(function(){DotNet.blob(-1);});bad(function(){DotNet.blob(0x100000000);});bad(function(){DotNet.read(0x600,1);});"
 " bad(function(){DotNet.read('0',1);});bad(function(){DotNet.rva(0xffffffff,4);});bad(function(){DotNet.codeRead(m,3,1);});"
 " bad(function(){DotNet.fieldToken(0x04000001);});bad(function(){DotNet.getMethod(0x06000002);});"
 " bad(function(){DotNet.utf16([0xc0,0xaf],0,2);});bad(function(){DotNet.utf16([0xed,0xa0,0x80],0,3);});"
 " bad(function(){DotNet.utf16({length:1,0:65},0,1);});bad(function(){DotNet.appendString({length:1,0:0},[65]);});"
 " bad(function(){DotNet.appendString([0],[0x10000]);});bad(function(){DotNet.rebuildUserStrings({length:1,0:0});});"
 " bad(function(){DotNet.open('true');});bad(function(){DotNet.open(true,1);});"
 " var a=DotNet.rebuildUserStrings(pool),b=DotNet.rebuildUserStrings([0]);need(a!=null&&b!=null);"
 " need(a.write(0x501,0x16,1)&&Binary.readU8(0x501)==0x17&&b.read(0x501,1)==0x17);"
 " need(a.save('dotnet-native-rebuilt.exe'));"
 " need(DotNet.publicKeyToken().length==0);"
 " bad(function(){DotNet.open(false,false,true);});bad(function(){DotNet.open(true,false,1);});"
 " bad(function(){DotNet.openBuffer({});});bad(function(){DotNet.openBuffer(Binary.copy(),1);});"
 " var source=Binary.copy();need(source.write(0x501,0x18,1));var view=DotNet.openBuffer(source,true,true);"
 " need(view.methods[1].il[0].op==0x18&&DotNet.read(0x501,1)==0x18&&Binary.readU8(0x501)==0x17);"
 " need(source.write(0x501,0x19,1));need(DotNet.read(0x501,1)==0x18);"
 " view=DotNet.openBufferMetadata(source);need(typeof view.methods[1].il=='undefined');"
 " need(DotNet.getMethod(0x06000001).il[0].op==0x19&&source.resize(0));need(DotNet.read(0x501,1)==0x19);"
 " bad(function(){DotNet.openBuffer(source);});bad(function(){DotNet.rowSize(6);});"
 "}";
/* Fixed reference streams generated independently by Python zlib/lzma. */
static const char compressor_check[]=
 "function need(x){if(!x)throw 'compressor API mismatch';}"
 "function bad(f){var rejected=false;try{f();}catch(e){rejected=true;}need(rejected);}"
 "function from(a){var b=Binary.slice(0,0);need(b!=null&&b.resize(a.length));for(var i=0;i<a.length;i++)need(b.write(i,a[i],1));return b;}"
 "function init(){"
 " var x=DotNet.openMetadata();need(typeof x.methods[1].il=='undefined');need(DotNet.resources().length==0);need(Binary.copy().resources().length==0);"
 " need(Binary.findBytes(0,4,[77,90])==0);need(Binary.findBytes(0,4,[90,77])==-1);need(Binary.slice(0,2).findBytes(0,2,[77,90])==0);"
 " bad(function(){Binary.slice(-1,1);});bad(function(){Binary.slice(0,'1');});bad(function(){Binary.findBytes(0,1,[]);});bad(function(){Binary.findBytes(0,1,['77']);});bad(function(){Binary.findBytes(0,Binary.size()+1,[77]);});"
 " var expected=[104, 101, 108, 108, 111, 32, 99, 111, 109, 112, 114, 101, 115, 115, 111, 114, 10],vectors=[[203, 72, 205, 201, 201, 87, 72, 206, 207, 45, 40, 74, 45, 46, 206, 47, 226, 2, 0], [31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 72, 206, 207, 45, 40, 74, 45, 46, 206, 47, 226, 2, 0, 122, 115, 148, 61, 17, 0, 0, 0], [120, 156, 203, 72, 205, 201, 201, 87, 72, 206, 207, 45, 40, 74, 45, 46, 206, 47, 226, 2, 0, 60, 86, 6, 140], [76, 90, 73, 80, 1, 12, 0, 52, 25, 73, 238, 141, 233, 18, 20, 9, 151, 174, 20, 142, 28, 147, 89, 65, 172, 225, 67, 127, 255, 241, 61, 0, 0, 122, 115, 148, 61, 17, 0, 0, 0, 0, 0, 0, 0, 53, 0, 0, 0, 0, 0, 0, 0]],methods=['decompressDeflate','decompressGzip','decompressZlib','decompressLzip'];"
 " for(var i=0;i<vectors.length;i++){var b=from(vectors[i]),decoded=b[methods[i]](expected.length);need(decoded!=null&&decoded.size()==expected.length);for(var j=0;j<expected.length;j++)need(decoded.read(j,1)==expected[j]);need(b[methods[i]](expected.length-1)==null);need(b.slice(0,b.size()-1)[methods[i]](expected.length)==null);if(i==0)need(b.write(0,255,1));else need(b.write(b.size()-(i==1?8:i==2?4:20),0,1));need(b[methods[i]](expected.length)==null);}"
 " var empty=from([3,0]).decompressDeflate(1);need(empty!=null&&empty.size()==0);need(from([3,0]).decompressDeflate(0)==null);"
 " var resources=from([206, 202, 239, 190, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 0, 0, 0, 6, 97, 0, 112, 0, 112, 0, 0, 0, 0, 0, 32, 3, 0, 0, 0, 97, 98, 99]),entries=resources.resourceEntries();need(entries.length==1&&entries[0].name=='app'&&entries[0].type==32&&entries[0].size==3);var payload=resources.slice(entries[0].offset,entries[0].size);need(payload.read(0,1)==97&&payload.read(2,1)==99);"
 " bad(function(){resources.slice(0,resources.size()-1).resourceEntries();});bad(function(){payload.resourceEntries();});bad(function(){payload.resources();});bad(function(){payload.assemblyInfo();});"
 " need(!payload.saveTo('dotnet-native-api-extract','../outside.bin'));need(!payload.saveTo('dotnet-native-api-extract','/absolute.bin'));need(!payload.saveTo('dotnet-native-api-extract','C:alternate'));need(!payload.saveTo('dotnet-native-api-extract','CON.txt'));need(!payload.saveTo('dotnet-native-api-extract','x//y'));need(!payload.saveTo('dotnet-native-api-extract','x./y'));need(payload.saveTo('dotnet-native-api-extract','nested/owned.bin'));need(!payload.saveTo('dotnet-native-api-extract','nested/owned.bin'));"
 " bad(function(){payload.decryptAesCbc([],[]);});bad(function(){payload.toAssembly(payload,0);});"
 " need(payload.crc32()==0x352441c2&&Binary.slice(0,0).crc32()==0);bad(function(){payload.crc32(0);});"
 "}"
;
int main(void)
{
 unsigned char bytes[0x600];target state={0};xxdebug_script *s;unsigned i;
 const char *input="dotnet-native-input.exe",*output="dotnet-native-rebuilt.exe";
 for(i=0;i<2;++i){
  image(bytes,(int)i);s=open_image(&state,input,bytes);if(!s)return 1;
  run(s,check,1);
  /* Run the extraction/file-output checks once; the second open proves reset. */
  if(i==0){run(s,compressor_check,1);CHECK(remove("dotnet-native-api-extract/nested/owned.bin")==0);}
  /* Every run starts with a fresh metadata binding, including after a throw. */
  run(s,"function init(){DotNet.open(true,true);throw 'owned reset probe';}",0);
  run(s,check,1);xxdebug_script_free(s);
  {xxdebugscript_target descriptor={&ops,&state};s=xxdebug_script_new_target(&descriptor,output);CHECK(s!=NULL);if(!s)return 1;}
  run(s,"function init(){var x=DotNet.open(true,true),u=DotNet.userString(0x70000001);if(!DotNet.userStringIs(0x70000001,'\\ud83c\\udf0d')||DotNet.userStringIs(0x70000001,'other'))throw 'string equality';if(u.length!=2||u[0]!=0xd83c||u[1]!=0xdf0d||x.rows[6]!=1)throw 'rebuilt metadata';}",1);
  xxdebug_script_free(s);CHECK(remove(input)==0);CHECK(remove(output)==0);
 }
 /* Read-only inspection can expose damaged metadata. The explicit native
  * validation must still reject invalid coded indices, signatures and GUIDs. */
 for(i=0;i<3;++i){
  image(bytes,1);
  if(i==0)put16(bytes+0x336,5); /* Extends -> nonexistent TypeRef RID 1. */
  else if(i==1){bytes[0x3a1]=4;bytes[0x3a4]=0x12;bytes[0x3a5]=5;}
  else put16(bytes+0x328,2); /* MVID -> nonexistent second GUID. */
  s=open_image(&state,input,bytes);if(!s)return 1;
  run(s,"function init(){DotNet.openMetadata();DotNet.validateMetadata();}",0);
  xxdebug_script_free(s);CHECK(remove(input)==0);
 }
 image(bytes,1);put32(bytes+0x20c,0xffffffff);s=open_image(&state,input,bytes);if(!s)return 1;
 run(s,"function init(){DotNet.open(true,true);}",0);xxdebug_script_free(s);CHECK(remove(input)==0);
 signed_image(bytes);s=open_image(&state,input,bytes);if(!s)return 1;
 run(s,"function init(){DotNet.open(true,true);}",0);
 run(s,"function init(){var x=DotNet.open();if(x.rows[6]!=1)throw 'generic signed metadata';var rejected=false;try{DotNet.rebuildUserStrings([0]);}catch(e){rejected=true;}if(!rejected)throw 'generic rebuild allowed';}",1);
 run(s,"function init(){var x=DotNet.open(true,false,true),key=DotNet.publicKeyToken(),expect=[0x9d,0xd8,0xd0,0x9c,0x6c,0xc2,0x50,0x78];if(key.length!=8)throw 'public key token length';for(var i=0;i<8;i++)if(key[i]!=expect[i])throw 'public key SHA1';var o=DotNet.rebuildUserStrings([0]);if((o.read(x.cli+16,4)&8)||o.read(x.cli+32,4)||o.read(x.cli+36,4)||o.read(0x520,1))throw 'signature retained';if(Binary.readU8(0x520)!=0xa5||DotNet.read(0x210,4)!=9)throw 'original mutated';var copy=Binary.copy();copy.write(DotNet.row(32,1)+12,0,4);DotNet.openBufferMetadata(copy);var folded=DotNet.publicKeyToken();if(folded.length!=8)throw 'key ignored when Assembly flags clear';for(i=0;i<8;i++)if(folded[i]!=expect[i])throw 'flag-independent key hash';x=DotNet.openBuffer(o,true);if(DotNet.publicKeyToken().length||DotNet.read(DotNet.row(32,1)+12,4)||DotNet.read(DotNet.row(32,1)+16,x.blobWidth))throw 'signed identity retained';}",1);
 xxdebug_script_free(s);CHECK(remove(input)==0);
 image(bytes,1);put16(bytes+0x33a,0);s=open_image(&state,input,bytes);if(!s)return 1;
 run(s,"function init(){var rejected=false;try{DotNet.open(true);}catch(e){rejected=true;}if(!rejected)throw 'invalid type list accepted';rejected=false;try{DotNet.rowSize(6);}catch(e){rejected=true;}if(!rejected)throw 'failed parse leaked state';}",1);
 xxdebug_script_free(s);CHECK(remove(input)==0);
 pointer_image(bytes,0);s=open_image(&state,input,bytes);if(!s)return 1;
 run(s,"function init(){var x=DotNet.open(true);if(x.rows[5]!=2||x.methods[1].owner!=1||x.methods[2].owner!=1)throw 'valid MethodPtr ownership';}",1);
 xxdebug_script_free(s);CHECK(remove(input)==0);
 pointer_image(bytes,1);s=open_image(&state,input,bytes);if(!s)return 1;
 run(s,"function init(){DotNet.open(true);}",0);
 xxdebug_script_free(s);CHECK(remove(input)==0);
 CHECK(state.calls==0);CHECK(state.destroyed==12);
 printf("Native DotNet API: %u checks, %u failures\n",checks,failures);return failures?1:0;
}
