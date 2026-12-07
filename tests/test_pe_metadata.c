/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* PE header queries use owned files and never launch a target. */
#include <xxdebugscript/xxdebugscript.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned destroyed, calls; } target;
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
static void put64(unsigned char *p,uint64_t v){put32(p,(unsigned)v);put32(p+4,(unsigned)(v>>32));}
static size_t make_image(unsigned char *p,unsigned bits,int truncate)
{
    unsigned optional=bits==32?0xe0:0xf0,sections=0x98+optional;
    memset(p,0,0x400);put16(p,0x5a4d);put32(p+0x3c,0x80);put32(p+0x80,0x4550);
    put16(p+0x84,bits==32?0x14c:0x8664);put16(p+0x86,truncate?3:2);put16(p+0x94,optional);
    put16(p+0x98,bits==32?0x10b:0x20b);put32(p+0x98+16,0x12345678);
    if(bits==32)put32(p+0x98+28,0x400000);else put64(p+0x98+24,UINT64_C(0x140000000));
    memcpy(p+sections,".text",6);put32(p+sections+12,0x1000);put32(p+sections+20,0x200);
    memcpy(p+sections+40,"12345678",8);put32(p+sections+40+12,0x2000);put32(p+sections+40+20,0x300);
    return truncate?(size_t)sections+80:0x400;
}
static void run_case(unsigned bits,int truncate,int invalid)
{
    static const char path[]="pe-metadata-input.bin";
    unsigned char bytes[0x400];size_t size;target state={0};xxdebugscript_target descriptor={&ops,&state};xxdebug_script *s;
    FILE *f;char source[2048];const char *error=NULL;int ok;uint64_t base=bits==32?UINT64_C(0x400000):UINT64_C(0x140000000);
    if(invalid){memset(bytes,0xa5,sizeof(bytes));size=sizeof(bytes);}else size=make_image(bytes,bits,truncate);
    f=fopen(path,"wb");CHECK(f!=NULL);if(!f)return;
    CHECK(fwrite(bytes,1,size,f)==size);CHECK(fclose(f)==0);
    s=xxdebug_script_new_target(&descriptor,path);CHECK(s!=NULL);if(!s){remove(path);return;}
    if(invalid)strcpy(source,
        "function init(){if(PE.isPE()||PE.getMachine()||PE.getEntryPointAddress()||PE.getImageBase()||"
        "PE.getNumberOfSections()||PE.getSectionName(0)!=''||PE.isSectionNamePresent('.text'))throw 'non-PE defaults';}");
    else snprintf(source,sizeof(source),
        "function init(){"
        "if(!PE.isPE()||PE.getMachine()!=0x%x||PE.getEntryPointAddress()!=0x12345678||PE.getImageBase()!=0x%llx)throw 'PE scalar';"
        "if(PE.getNumberOfSections()!=2||PE.getSectionName(0)!='.text'||PE.getSectionName(1)!='12345678')throw 'section table';"
        "if(PE.getSectionName(-1)!=''||PE.getSectionName(2)!=''||PE.getSectionName()!='')throw 'section bounds';"
        "if(!PE.isSectionNamePresent('.text')||!PE.isSectionNamePresent('12345678'))throw 'missing section';"
        "if(PE.isSectionNamePresent('.TEXT')||PE.isSectionNamePresent('1234567')||PE.isSectionNamePresent())throw 'section matching';}",
        bits==32?0x14c:0x8664,(unsigned long long)base);
    ok=xxdebug_script_run(s,source,strlen(source),"pe-metadata",&error);
    if(!ok)fprintf(stderr,"PE metadata script: %s\n",error?error:"unknown");
    CHECK(ok&&error==NULL);CHECK(state.calls==0);xxdebug_script_free(s);CHECK(state.destroyed==1);CHECK(remove(path)==0);
}
int main(void)
{
    run_case(32,0,0);run_case(64,0,0);run_case(32,1,0);run_case(64,1,0);run_case(32,0,1);
    printf("PE metadata: %u checks, %u failures\n",checks,failures);return failures?1:0;
}
