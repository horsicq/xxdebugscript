/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Same-size CIL rewrites preserve real exception-region and branch boundaries. */
#include <xxdebugscript/xxdebugscript.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_reader.h>
#include <xxfclib/io/xx_io.h>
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

static void run_case(const unsigned char *bytes, const char *code, int expected)
{
 target state={0};xxdebug_script *script=open_image(&state,"dotnet-eh-span-input.exe",bytes);
 const char *error=NULL;int ok;
 if(!script)return;
 ok=xxdebug_script_run(script,code,strlen(code),"dotnet-eh-span",&error);
 if(ok!=expected)fprintf(stderr,"unexpected EH span result %d: %s\n",ok,error?error:"no error");
 CHECK(ok==expected);CHECK(expected?error==NULL:error!=NULL);
 xxdebug_script_free(script);CHECK(state.calls==0&&state.destroyed==1);
 CHECK(remove("dotnet-eh-span-input.exe")==0);
}
static void eh_image(unsigned char *p,int fat,int chain)
{
 unsigned at=0x518;
 image(p,1);memset(p+0x500,0,0x100);
 put16(p+0x500,0x300b);put16(p+0x502,8);put32(p+0x504,12);p[0x517]=0x2a;
 p[at]=(unsigned char)(1|(fat?0x40:0)|(chain?0x80:0));p[at+1]=(unsigned char)(fat?28:16);
 if(fat){put32(p+at+4,2);put32(p+at+8,0);put32(p+at+12,6);put32(p+at+16,6);put32(p+at+20,3);}
 else{put16(p+at+4,2);put16(p+at+6,0);p[at+8]=6;put16(p+at+9,6);p[at+11]=3;}
 if(chain){at+=fat?28:16;p[at]=0x41;p[at+1]=28;put32(p+at+4,4);put32(p+at+8,0);put32(p+at+12,6);put32(p+at+16,9);put32(p+at+20,3);}
}
static void unaligned_image(unsigned char *p,int fat,int chain,unsigned shift)
{
 unsigned char header[24],sections[56];unsigned n=(fat?28:16)+(chain?28:0);
 eh_image(p,fat,chain);memcpy(header,p+0x500,sizeof(header));memcpy(sections,p+0x518,n);
 memset(p+0x500,0,0x100);memcpy(p+0x500+shift,header,sizeof(header));memcpy(p+0x51c,sections,n);
 put32(p+0x33c,0x2300+shift);
}
static void span_case(const unsigned char *p,unsigned shift,unsigned size)
{
 char script[1024];
 snprintf(script,sizeof(script),"function init(){var x=DotNet.openMetadata(),m=x.methods[1];"
  "m.rva=0;m.rid=2;x.rows[6]=0;var s=DotNet.methodSpan(0x06000001);"
  "if(s.rva!=%u||s.headerOffset!=%u||s.codeOffset!=%u||s.codeSize!=12||s.totalSize!=%u||"
  "s.localSignatureToken!=0||s.maxStack!=8||!s.hasExceptionHandlers)throw 'wrong native span';}",
  0x2300+shift,0x500+shift,0x50c+shift,size);
 run_case(p,script,1);
}
static void reader_controls(void)
{
 unsigned char bytes[0x600];unsigned shift;int fat,chain;
 for(shift=1;shift<=3;shift++)for(fat=0;fat<2;fat++)for(chain=0;chain<2;chain++){
  xx_io_device *device;xx_dotnet_inspection inspect={0};xx_pd_struct pd=xx_pd_init();xx_dotnet_method_body body;
  unaligned_image(bytes,fat,chain,shift);device=xx_io_mem_open_ro(bytes,sizeof(bytes));CHECK(device!=NULL);if(!device)continue;
  CHECK(xx_dotnet_inspect_analyze_from_device(&inspect,device,0,&pd)&&inspect.cli.bValid);
  memset(&body,0xa5,sizeof(body));CHECK(!xx_dotnet_inspect_method_body(&inspect,0x2300+shift,&body));
  CHECK(body.code_offset==0&&body.total_size==0);
  CHECK(xx_dotnet_inspect_method_body_ex(&inspect,0x2300+shift,XX_DOTNET_METHOD_BODY_ALLOW_UNALIGNED_FAT,&body));
  CHECK(body.header_offset==0x500+shift&&body.code_offset==0x50c+shift&&body.code_size==12&&body.has_exception_handlers);
  CHECK(body.total_size==0x1c-shift+(unsigned)(fat?28:16)+(unsigned)(chain?28:0));
  CHECK(!xx_dotnet_inspect_method_body_ex(&inspect,0x2300+shift,0x80,&body)&&body.total_size==0);
  xx_dotnet_inspect_free(&inspect);xx_io_close(device);
 }
}
#define SCRIPT(span) "function init(){var image=DotNet.open(false),m=image.methods[1];" span "}"
int main(void)
{
 unsigned char bytes[0x600];int fat,chain;
 reader_controls();
 for(fat=0;fat<2;fat++)for(chain=0;chain<2;chain++){
  eh_image(bytes,fat,chain);
  span_case(bytes,0,24+(unsigned)(fat?28:16)+(unsigned)(chain?28:0));
  run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4,true);DotNet.safeSpan(m,0,6,true);"),1);
  run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,8,true);"),0);
  run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4);"),0);
  run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4,false);"),0);
  run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4,1);"),0);
  run_case(bytes,SCRIPT("m.extra=false;m.rva=0;DotNet.safeSpan(m,1,8,true);"),0);
  run_case(bytes,SCRIPT("m.code++;m.length--;DotNet.safeSpan(m,1,4,true);"),0);
  run_case(bytes,SCRIPT("m.rid=2;DotNet.safeSpan(m,1,4,true);"),0);
 }
 eh_image(bytes,0,0);bytes[0x518]=2;
 run_case(bytes,"function init(){DotNet.openMetadata();DotNet.methodSpan(0x06000001);}",0);
 run_case(bytes,SCRIPT("m.extra=false;DotNet.safeSpan(m,1,4,true);"),0);
 eh_image(bytes,0,0);bytes[0x518+8]=0;
 run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4,true);"),0);
 eh_image(bytes,0,0);bytes[0x50e]=0x20;put32(bytes+0x50f,42);
 run_case(bytes,SCRIPT("DotNet.safeSpan(m,0,2,true);"),0); /* EH edge at6 enters ldc.i4 operand. */
 eh_image(bytes,1,0);put32(bytes+0x518+4,1);put32(bytes+0x518+24,6);
 run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4,true);"),0); /* Filter cannot start at its handler. */
 eh_image(bytes,0,0);bytes[0x50c]=0x2b;bytes[0x50d]=2;
 run_case(bytes,SCRIPT("DotNet.safeSpan(m,2,6,true);"),0); /* Genuine encoded branch enters interior. */
 image(bytes,1);
 run_case(bytes,SCRIPT("m.extra=true;DotNet.safeSpan(m,0,3,true);"),1); /* Actual tiny header prevails. */
 for(fat=0;fat<2;fat++)for(chain=0;chain<2;chain++){
  unaligned_image(bytes,fat,chain,3);
  run_case(bytes,SCRIPT("DotNet.safeSpan(m,1,4,true);"),1);
  run_case(bytes,SCRIPT("m.extra=false;DotNet.safeSpan(m,1,8,true);"),0);
 }
 for(fat=0;fat<2;fat++)for(chain=0;chain<2;chain++){
  unsigned shift;for(shift=1;shift<=3;shift++){
   unaligned_image(bytes,fat,chain,shift);
   span_case(bytes,shift,0x1c-shift+(unsigned)(fat?28:16)+(unsigned)(chain?28:0));
  }
 }
 image(bytes,1);put32(bytes+0x33c,0);
 run_case(bytes,"function init(){DotNet.openMetadata();DotNet.methodSpan(0x06000001);}",0);
 image(bytes,1);put16(bytes+0x340,3); /* Runtime implementation is not CIL. */
 run_case(bytes,"function init(){DotNet.openMetadata();DotNet.methodSpan(0x06000001);}",0);
 image(bytes,1);put16(bytes+0x342,0x2010); /* P/Invoke is not a CIL body. */
 run_case(bytes,"function init(){DotNet.openMetadata();DotNet.methodSpan(0x06000001);}",0);
 image(bytes,1);put32(bytes+0x33c,0x23f9);put16(bytes+0x5f9,0x3003);
 run_case(bytes,"function init(){DotNet.openMetadata();DotNet.methodSpan(0x06000001);}",0);
 printf("{\"checks\":%u,\"failures\":%u}\n",checks,failures);return failures?1:0;
}
