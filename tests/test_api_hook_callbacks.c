/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Callback/ABI failure controls over the public abstract target. The real
 * Windows PE integration fixtures cover execution through both adapters. */
#include <xxdebugscript/xxdebugscript.h>
#include <stdio.h>
#include <string.h>

typedef struct machine {
    xxdebugscript_registers regs;
    unsigned width, stage, active, original, resumed, terminated, cdecl;
    int unreadable;
    unsigned char stack[0x100];
} machine;
static unsigned checks, failures;
#define CHECK(x) do { ++checks; if (!(x)) { ++failures; fprintf(stderr,"FAIL %u: %s\n",__LINE__,#x); } } while (0)
static void put(machine *m, unsigned offset, uint64_t value)
{ unsigned i; for (i=0;i<m->width;++i) m->stack[offset+i]=(unsigned char)(value>>(i*8u)); }
static xxdebugscript_status launch(void *context,const xxdebugscript_launch_options *options)
{ machine *m=context; (void)options; m->stage=0; return XXDEBUGSCRIPT_OK; }
static void frame(machine *m)
{
    unsigned i;
    m->regs.pc=m->regs.ip=0x401000; m->regs.sp=m->regs.gpr[4]=0x2000;
    put(m,0,0x402000);
    if(m->width==4) for(i=0;i<6;++i) put(m,4+i*4,0x111u*(i+1u));
    else {
        m->regs.gpr[1]=0x111; m->regs.gpr[2]=0x222;
        m->regs.gpr[8]=0x333; m->regs.gpr[9]=0x444;
        put(m,0x28,0x555); put(m,0x30,UINT64_C(0xffffffffffffffff));
    }
}
static void original(machine *m)
{
    ++m->original; m->regs.gpr[0]=0x77; m->regs.pc=m->regs.ip=0x402000;
    m->regs.sp=m->regs.gpr[4]=0x2000+m->width+(m->width==4&&!m->cdecl?24:0);
}
static xxdebugscript_status wait_event(void *context,xxdebugscript_event *event)
{
    machine *m=context; memset(event,0,sizeof(*event));
    if(m->stage==0) { event->kind=XXDEBUGSCRIPT_EVENT_CREATED; event->mode=m->regs.mode; }
    else if(m->stage==1&&m->active) { event->kind=XXDEBUGSCRIPT_EVENT_BREAKPOINT; event->breakpoint_id=1; event->address=0x401000; }
    else { if(m->stage==1) original(m); event->kind=XXDEBUGSCRIPT_EVENT_EXITED; m->stage=3; }
    return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status resume(void *context,int step)
{
    machine *m=context; (void)step; ++m->resumed;
    if(m->stage==0) { frame(m); m->stage=1; }
    else { if(m->regs.pc==0x401000) original(m); m->stage=2; }
    return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status terminate(void *context,int code)
{ machine *m=context; (void)code; ++m->terminated; m->stage=2; return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status read_memory(void *context,uint64_t address,void *buffer,size_t size,size_t *read)
{
    machine *m=context; *read=0;
    if(m->unreadable||address<0x2000||address>0x2100||size>0x2100-address) return XXDEBUGSCRIPT_E_ACCESS;
    memcpy(buffer,m->stack+(size_t)(address-0x2000),size); *read=size; return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status write_memory(void *context,uint64_t address,const void *buffer,size_t size,size_t *written)
{ (void)context;(void)address;(void)buffer;(void)size;*written=0;return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status get_regs(void *context,xxdebugscript_registers *regs)
{ *regs=((machine*)context)->regs;return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status set_regs(void *context,const xxdebugscript_registers *regs)
{ ((machine*)context)->regs=*regs;return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status mode(void *context,xxdebugscript_mode *out)
{ *out=((machine*)context)->regs.mode;return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status set_bp(void *context,xxdebugscript_bp_type type,uint64_t address,uint32_t size,uint32_t *id)
{
    machine *m=context;(void)type;(void)size;
    if(address!=0x401000) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if(m->active) return XXDEBUGSCRIPT_E_EXISTS;
    m->active=1;*id=1;return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status remove_bp(void *context,uint32_t id)
{ machine *m=context;if(id!=1||!m->active)return XXDEBUGSCRIPT_E_NOT_FOUND;m->active=0;return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status resolve(void *context,const char *module,const char *name,uint64_t *address)
{ (void)context;*address=0;if(strcmp(module,"test")||strcmp(name,"Probe"))return XXDEBUGSCRIPT_E_NOT_FOUND;*address=0x401000;return XXDEBUGSCRIPT_OK; }
static const xxdebugscript_target_ops ops={
    .abi_version=XXDEBUGSCRIPT_TARGET_ABI,.launch=launch,.wait_event=wait_event,.resume=resume,.terminate=terminate,
    .read_memory=read_memory,.write_memory=write_memory,.get_registers=get_regs,.set_registers=set_regs,.get_mode=mode,
    .set_breakpoint=set_bp,.remove_breakpoint=remove_bp,.resolve_symbol=resolve
};
static uint64_t run(unsigned width,const char *body,int success,unsigned original_calls,int convention,int unreadable)
{
    char source[0x1800]; const char *error=NULL; machine m; xxdebugscript_target target; xxdebug_script *script;
    memset(&m,0,sizeof(m));m.width=width;m.cdecl=(unsigned)convention;m.unreadable=unreadable;
    m.regs.mode=width==4?XXDEBUGSCRIPT_MODE_X86_32:XXDEBUGSCRIPT_MODE_X86_64;
    target.ops=&ops;target.context=&m;script=xxdebug_script_new_target(&target,__FILE__);CHECK(script!=NULL);
    if(!script)return 0;
    snprintf(source,sizeof(source),"function check(x){if(!x)throw 'assert';}function init(){DEBUGGER.create(function(){%s});}",body);
    CHECK(xxdebug_script_run(script,source,strlen(source),"api-callback-controls",&error)==success);
    if(!success) {CHECK(error!=NULL);CHECK(m.terminated==1);CHECK(m.resumed<=1);}
    else {CHECK(m.regs.pc==0x402000);CHECK(m.regs.sp==0x2000+width+(width==4&&!convention?24u:0u));}
    CHECK(m.original==original_calls);xxdebug_script_free(script);CHECK(!m.active);
    return m.regs.gpr[0];
}
int main(void)
{
    unsigned width;
    for(width=4;width<=8;width+=4) {
        run(width,"check(DEBUGGER.resolveApi('test!Probe')===0x401000);check(DEBUGGER.resolveApi('test!Absent')===null);",1,1,0,0);
        run(width,"DEBUGGER.hookApi('test!Probe',6,function(c){check(c.name==='test!Probe');check(c.address===0x401000);check(c.returnAddress===0x402000);check(c.args.length===6);check(c.args[0]===0x111&&c.args[1]===0x222&&c.args[2]===0x333&&c.args[3]===0x444&&c.args[4]===0x555);});",1,1,0,0);
        CHECK(run(width,"var id=DEBUGGER.hookApi('test!Probe',6,function(c){check(!DEBUGGER.removeApiHook(0x100000001));check(!DEBUGGER.removeApiHook(1.5));check(!DEBUGGER.removeApiHook('1'));check(!DEBUGGER.removeApiHook(1,2));check(DEBUGGER.removeApiHook(id));check(!DEBUGGER.removeApiHook(id));return -1;});",1,0,0,0)==(width==4?UINT32_MAX:UINT64_MAX));
        run(width,"var id=DEBUGGER.setApiBreakpoint('test!Probe',function(){check(DEBUGGER.removeApiBreakpoint(id));},1);",1,1,0,0);
        CHECK(run(width,"DEBUGGER.hookApi('test!Probe',6,function(c){return 0;},'cdecl');",1,0,1,0)==0);
        run(width,"DEBUGGER.hookApi('test!Probe',6,function(c){throw 'callback failed';});",0,0,0,0);
        run(width,"DEBUGGER.hookApi('test!Probe',6,function(c){return true;});",0,0,0,0);
        run(width,"DEBUGGER.hookApi('test!Probe',6,function(c){return 0.5;});",0,0,0,0);
        run(width,"DEBUGGER.hookApi('test!Probe',6,function(c){return 0;});",0,0,0,1);
        run(width,"DEBUGGER.hookApi('test!Probe',-1,function(c){});",0,0,0,0);
        run(width,"DEBUGGER.setApiBreakpoint('test!Absent',function(){});",0,0,0,0);
        run(width,"DEBUGGER.resolveApi('test!Probe!extra');",0,0,0,0);
    }
    run(8,"DEBUGGER.hookApi('test!Probe',6,function(c){check(c.args[5]==='0xffffffffffffffff');check(hex(c.args[5])==='0xffffffffffffffff');check(hex('0xFEDCBA9876543210')==='0xfedcba9876543210');return 0;});",1,0,0,0);
    run(8,"DEBUGGER.hookApi('test!Probe',0,function(c){hex(0x10000000000000000);});",0,0,0,0);
    run(8,"DEBUGGER.hookApi('test!Probe',0,function(c){hex('0x10000000000000000');});",0,0,0,0);
    printf("API callback controls: %u checks, %u failures\n",checks,failures);return failures?1:0;
}
