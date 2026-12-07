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
static void run(xxdebug_script *s,const char *source)
{
    const char *error=NULL;
    int ok=xxdebug_script_run(s,source,strlen(source),"binary-buffer",&error);
    if (!ok) fprintf(stderr,"script error: %s\n",error?error:"unknown");
    CHECK(ok && error==NULL);
}
static void verify(const char *path,const unsigned char *expected,size_t size)
{
    FILE *f=fopen(path,"rb"); size_t i;
    CHECK(f!=NULL); if (!f) return;
    for (i=0;i<size;++i) CHECK(fgetc(f)==expected[i]);
    CHECK(fgetc(f)==EOF); CHECK(fclose(f)==0);
}
int main(void)
{
    static const char input[]="binary-buffer-input.bin", output[]="binary-buffer-output.bin", zero[]="binary-buffer-zero.bin";
    unsigned char bytes[0x100],expected[0x140],small[0x20]={0};
    target state={0}; xxdebugscript_target descriptor={&ops,&state}; xxdebug_script *s;
    FILE *f; unsigned i;
    for(i=0;i<sizeof(bytes);++i) bytes[i]=(unsigned char)i;
    f=fopen(input,"wb"); CHECK(f!=NULL); if(!f)return 1;
    CHECK(fwrite(bytes,1,sizeof(bytes),f)==sizeof(bytes)); CHECK(fclose(f)==0);
    s=xxdebug_script_new_target(&descriptor,input); CHECK(s!=NULL); if(!s)return 1;
    run(s,
        "function init(){"
        " var a=Binary.copy(), b=Binary.copy();"
        " if(a==null||b==null||a.size()!=0x100||a.read(0,4)!=0x03020100)throw 'copy';"
        " if(!a.write(0x10,0x78563412,4)||a.read(0x10,4)!=0x78563412)throw 'write32';"
        " if(!b.copyFrom(a,0x10,0xf0,4)||b.read(0xf0,4)!=0x78563412)throw 'buffer copy';"
        " if(!b.copyFrom(b,0xf0,0xf1,4)||b.read(0xf1,4)!=0x78563412)throw 'overlap copy';"
        " if(b.copyFrom(a,0xff,0,2)||b.copyFrom(a,0,0xff,2)||b.copyFrom(a,0.5,0,1))throw 'bad copy bounds';"
        " if(!a.write(0x20,0xabcd,2)||!a.write(0x30,0xef))throw 'write narrow';"
        " if(Binary.readU8(0x10)!=0x10||b.read(0x10)!=0x10)throw 'copy isolation';"
        " if(!a.resize(0x180)||a.size()!=0x180)throw 'growth';"
        " for(var i=0x100;i<0x180;++i)if(a.read(i)!=0)throw 'growth not zero';"
        " if(!a.write(0x160,0x1234,2)||!a.resize(0x140))throw 'shrink';"
        " if(a.size()!=0x140||a.write(0x13f,0x1234,2))throw 'shrink bounds';"
        " if(!a.save('binary-buffer-output.bin'))throw 'save';"
        "}");
    memcpy(expected,bytes,sizeof(bytes)); memset(expected+sizeof(bytes),0,sizeof(expected)-sizeof(bytes));
    expected[0x10]=0x12; expected[0x11]=0x34; expected[0x12]=0x56; expected[0x13]=0x78;
    expected[0x20]=0xcd; expected[0x21]=0xab; expected[0x30]=0xef;
    verify(output,expected,sizeof(expected));
    run(s,
        "function init(){"
        " var a=Binary.copy();"
        " if(!a.write(0,0x1fffffffffffff,8)||a.read(0,8)!=0x1fffffffffffff)throw 'safe wide';"
        " if(a.write(0,0x20000000000000,8)||a.write(0,0x100,1)||a.write(0,0x100000000,4))throw 'value truncation';"
        " var bad=[-1,0.5,0/0,1/0,0x20000000000000,'1',null,undefined];"
        " for(var i=0;i<bad.length;++i){"
        "  if(a.write(bad[i],0)||a.write(0,bad[i])||a.resize(bad[i]))throw 'invalid value accepted';"
        " }"
        " var widths=[0,-1,0.5,9,0/0,1/0,'1',null];"
        " for(var j=0;j<widths.length;++j)if(a.write(0,0,widths[j])||a.read(0,widths[j])!=0)throw 'invalid width';"
        " if(a.write(0x100,0)||a.write(0xff,0,2)||a.resize(0x10000001))throw 'bounds';"
        " if(a.read(0x1fffffffffffff,8)!=0||a.read(-1)!=0)throw 'read bounds';"
        " var original=a._h;"
        " a._h=0x100000000; if(a.write(0,1)||a.resize(1)||a.read(0)!=0)throw 'wrapped handle';"
        " a._h=0.5; if(a.write(0,1))throw 'fractional handle';"
        " a._h='0'; if(a.write(0,1))throw 'coerced handle';"
        " a._h=original; if(!a.resize(0)||a.size()!=0||a.write(0,0))throw 'empty';"
        " if(!a.resize(0x20))throw 'regrow';"
        " for(var k=0;k<0x20;++k)if(a.read(k)!=0)throw 'regrow not zero';"
        " if(!a.save('binary-buffer-zero.bin'))throw 'save zero';"
        "}");
    verify(zero,small,sizeof(small)); verify(input,bytes,sizeof(bytes));
    run(s,
        "function init(){"
        " var a=Binary.copy();"
        " if(a.peChecksum()!=null)throw 'non-PE checksum';"
        " if(!a.resize(0)||!a.resize(0xa1)||!a.write(0,0x5a4d,2)||!a.write(0x3c,0x40,4)||"
        "    !a.write(0x40,0x4550,4)||!a.write(0x54,68,2)||!a.write(0x58,0x10b,2)||"
        "    !a.write(0x98,0xffffffff,4)||!a.write(0xa0,0x7f))throw 'PE buffer';"
        " if(a.peChecksum()!=0xa24c)throw 'PE checksum with odd tail';"
        "}");
    CHECK(state.calls==0); CHECK(xxdebug_script_exit_code(s)==-1);
    xxdebug_script_free(s); CHECK(state.destroyed==1);
    CHECK(remove(input)==0); CHECK(remove(output)==0); CHECK(remove(zero)==0);
    printf("Offline binary buffer: %u checks, %u failures\n",checks,failures);
    return failures?1:0;
}
