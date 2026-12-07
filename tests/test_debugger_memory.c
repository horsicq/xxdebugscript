/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* DEBUGGER scalar memory access through an endian-configurable abstract target. */
#include <xxdebugscript/xxdebugscript.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned char memory[32];xxdebugscript_mode mode;size_t short_write;
    int reject_write;unsigned calls,destroyed,write_calls;
} target;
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
{
    target *t=(target *)c;*done=0;
    if(a<0x1000||n>sizeof(t->memory)||a-0x1000>sizeof(t->memory)-n)return XXDEBUGSCRIPT_E_ACCESS;
    memcpy(b,t->memory+(size_t)(a-0x1000),n);*done=n;return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status write_memory(void *c,uint64_t a,const void *b,size_t n,size_t *done)
{
    target *t=(target *)c;size_t amount=n;*done=0;++t->write_calls;
    if(t->reject_write||a<0x1000||n>sizeof(t->memory)||a-0x1000>sizeof(t->memory)-n)return XXDEBUGSCRIPT_E_ACCESS;
    if(t->short_write&&amount>t->short_write)amount=t->short_write;
    if(amount)memcpy(t->memory+(size_t)(a-0x1000),b,amount);*done=amount;return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status get_regs(void *c,xxdebugscript_registers *r)
{ (void)r; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status set_regs(void *c,const xxdebugscript_registers *r)
{ (void)r; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status mode(void *c,xxdebugscript_mode *m)
{ *m=((target *)c)->mode; return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status set_bp(void *c,xxdebugscript_bp_type t,uint64_t a,uint32_t n,uint32_t *id)
{ (void)t; (void)a; (void)n; (void)id; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status remove_bp(void *c,uint32_t id)
{ (void)id; ++((target *)c)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static const xxdebugscript_target_ops ops={
    .abi_version=XXDEBUGSCRIPT_TARGET_ABI,.destroy=destroy,.launch=launch,.wait_event=event,
    .resume=resume,.terminate=terminate,.read_memory=read_memory,.write_memory=write_memory,
    .get_registers=get_regs,.set_registers=set_regs,.get_mode=mode,.set_breakpoint=set_bp,.remove_breakpoint=remove_bp
};
static xxdebug_script *open_script(target *t,const char *path)
{
    FILE *f=fopen(path,"wb");xxdebugscript_target descriptor={&ops,t};
    CHECK(f!=NULL);if(!f)return NULL;
    CHECK(fwrite("memory",1,6,f)==6);CHECK(fclose(f)==0);
    return xxdebug_script_new_target(&descriptor,path);
}
static void run(xxdebug_script *s,const char *body,int expected)
{
    const char *error=NULL;int ok=xxdebug_script_run(s,body,strlen(body),"debugger-memory",&error);
    if(ok!=expected)fprintf(stderr,"memory script result %d: %s\n",ok,error?error:"none");
    CHECK(ok==expected);CHECK(expected?error==NULL:error!=NULL);
}
static void roundtrip(xxdebugscript_mode architecture)
{
    static const char path[]="debugger-memory-input.bin";
    static const char source[]=
        "function need(x){if(!x)throw 'memory roundtrip';}"
        "function init(){"
        "need(DEBUGGER.writeU8(0x1000,0xa1));need(DEBUGGER.writeU16(0x1001,0xb2c3));"
        "need(DEBUGGER.writeU32(0x1003,0xd4e5f607));need(DEBUGGER.writeU64(0x1007,0x11223344556677));"
        "need(DEBUGGER.readU8(0x1000)==0xa1&&DEBUGGER.readU16(0x1001)==0xb2c3);"
        "need(DEBUGGER.readU32(0x1003)==0xd4e5f607&&DEBUGGER.readU64(0x1007)==0x11223344556677);"
        "need(!DEBUGGER.writeU64(0x1019,1));}";
    static const unsigned char le[15]={0xa1,0xc3,0xb2,0x07,0xf6,0xe5,0xd4,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00};
    static const unsigned char be[15]={0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x07,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77};
    target t;xxdebug_script *s;unsigned i;
    memset(&t,0,sizeof(t));memset(t.memory,0x5a,sizeof(t.memory));t.mode=architecture;
    s=open_script(&t,path);CHECK(s!=NULL);if(!s)return;run(s,source,1);
    CHECK(!memcmp(t.memory,architecture==XXDEBUGSCRIPT_MODE_X86_64?le:be,15));
    for(i=15;i<sizeof(t.memory);++i)CHECK(t.memory[i]==0x5a);
    CHECK(t.calls==0&&t.write_calls==5);xxdebug_script_free(s);CHECK(t.destroyed==1);CHECK(remove(path)==0);
}
static void failures_are_not_success(int partial)
{
    static const char path[]="debugger-memory-input.bin";
    static const char source[]=
        "function init(){if(DEBUGGER.writeU16(0x1000,0x1234))throw 'failed write reported success';}";
    target t;xxdebug_script *s;
    memset(&t,0,sizeof(t));memset(t.memory,0x5a,sizeof(t.memory));t.mode=XXDEBUGSCRIPT_MODE_X86_64;
    if(partial)t.short_write=1;else t.reject_write=1;
    s=open_script(&t,path);CHECK(s!=NULL);if(!s)return;run(s,source,1);
    CHECK(t.write_calls==1&&t.calls==0);CHECK(t.memory[0]==(partial?0x34:0x5a)&&t.memory[1]==0x5a);
    xxdebug_script_free(s);CHECK(t.destroyed==1);CHECK(remove(path)==0);
}
int main(void)
{
    roundtrip(XXDEBUGSCRIPT_MODE_X86_64);roundtrip(XXDEBUGSCRIPT_MODE_MIPS32_BE);
    failures_are_not_success(0);failures_are_not_success(1);
    printf("DEBUGGER memory: %u checks, %u failures\n",checks,failures);return failures?1:0;
}
