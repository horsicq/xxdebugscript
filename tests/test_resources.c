/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Managed identity/resource inspection on owned, in-memory metadata fixtures. */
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
static void text(unsigned char *p,const char *s){size_t n=strlen(s)+1;memcpy(p,s,n);}
static void image(unsigned char *p)
{
    unsigned at=0x2a0;
    memset(p,0,0x800);put16(p,0x5a4d);put32(p+0x3c,0x80);put32(p+0x80,0x4550);
    put16(p+0x84,0x14c);put16(p+0x86,1);put16(p+0x94,0xe0);put16(p+0x96,0x102);
    put16(p+0x98,0x10b);put32(p+0x98+8,0x400);put32(p+0x98+28,0x400000);
    put32(p+0x98+32,0x1000);put32(p+0x98+36,0x200);put32(p+0x98+56,0x3000);
    put32(p+0x98+60,0x200);put16(p+0x98+68,3);put32(p+0x98+92,16);
    put32(p+0x98+96+14*8,0x2000);put32(p+0x98+96+14*8+4,72);
    memcpy(p+0x178,".text",5);put32(p+0x178+8,0x600);put32(p+0x178+12,0x2000);
    put32(p+0x178+16,0x600);put32(p+0x178+20,0x200);put32(p+0x178+36,0x60000040);
    put32(p+0x200,72);put16(p+0x204,2);put16(p+0x206,5);put32(p+0x208,0x2080);
    put32(p+0x20c,0x280);put32(p+0x210,1);put32(p+0x214,0x06000001);
    put32(p+0x218,0x2400);put32(p+0x21c,9);
    put32(p+0x280,0x424a5342);put16(p+0x284,1);put16(p+0x286,1);put32(p+0x28c,12);
    memcpy(p+0x290,"v4.0.30319",10);put16(p+0x29e,4);
    put32(p+at,0x80);put32(p+at+4,0x88);memcpy(p+at+8,"#~",3);at+=12;
    put32(p+at,0x110);put32(p+at+4,0xf0);memcpy(p+at+8,"#Strings",9);at+=20;
    put32(p+at,0x200);put32(p+at+4,0x10);memcpy(p+at+8,"#Blob",6);at+=16;
    put32(p+at,0x210);put32(p+at+4,0x10);memcpy(p+at+8,"#GUID",6);
    p[0x304]=2;p[0x307]=1;put32(p+0x308,0x45);put32(p+0x30c,0x101);
    put32(p+0x318,1);put32(p+0x31c,2);put32(p+0x320,1);put32(p+0x324,1);put32(p+0x328,1);
    /* Tables are Module(1), TypeDef(2), MethodDef(1), Assembly(1), ManifestResource(1). */
    put16(p+0x32e,1);put16(p+0x330,1);
    put16(p+0x33a,1);put16(p+0x340,1);put16(p+0x342,1);
    put32(p+0x344,1);put16(p+0x348,10);put16(p+0x34a,17);
    put16(p+0x34e,1);put16(p+0x350,2);
    put32(p+0x352,0x2300);put16(p+0x358,0x10);put16(p+0x35a,26);put16(p+0x35c,1);put16(p+0x35e,1);
    put32(p+0x360,0x8004);put16(p+0x364,5);put16(p+0x366,4);put16(p+0x368,3);put16(p+0x36a,2);
    put16(p+0x372,28);put16(p+0x374,43);
    put32(p+0x37a,1);put16(p+0x37e,51);
    p[0x390]=0;text(p+0x391,"<Module>");text(p+0x39a,"Widget");text(p+0x3a1,"Acme.Sdk");
    text(p+0x3aa,"M");text(p+0x3ac,"Owned.Assembly");text(p+0x3bb,"neutral");text(p+0x3c3,"payload.bin");
    p[0x480]=0;p[0x481]=3;p[0x482]=0;p[0x483]=0;p[0x484]=1;
    p[0x500]=0x0e;p[0x501]=0x17;p[0x502]=0x26;p[0x503]=0x2a;
    put32(p+0x600,5);memcpy(p+0x604,"rsc\0!",5);
}
static void run(xxdebug_script *s,const char *body)
{
    const char *error=NULL;
    int ok=xxdebug_script_run(s,body,strlen(body),"managed-resources",&error);
    if(!ok)fprintf(stderr,"resource script error: %s\n",error?error:"unknown");
    CHECK(ok&&error==NULL);
}
static void verify_output(void)
{
    static const unsigned char expected[]={ 'r','s','c',0,'!' };
    unsigned char actual[6]={0};FILE *f=fopen("resource-test-output/nested/payload.bin","rb");
    CHECK(f!=NULL);if(!f)return;
    CHECK(fread(actual,1,sizeof(actual),f)==5);CHECK(!memcmp(actual,expected,5));CHECK(fclose(f)==0);
    CHECK(remove("resource-test-output/nested/payload.bin")==0);
}
int main(void)
{
    static const char input[]="managed-resources-input.exe";
    static const char check[]=
        "var assertion=0;function need(x){++assertion;if(!x)throw 'resource assertion '+assertion;}"
        "function bad(f){var raised=false;try{f();}catch(e){raised=true;}need(raised);}"
        "function from(a){var b=Binary.slice(0,0);need(b.resize(a.length));for(var i=0;i<a.length;i++)need(b.write(i,a[i],1));return b;}"
        "function u32(a,v){a.push(v&255,(v>>>8)&255,(v>>>16)&255,(v>>>24)&255);}"
        "function init(){"
        " var image=Binary.copy(),info=image.assemblyInfo();"
        " need(info.name=='Owned.Assembly'&&info.culture=='neutral'&&info.version=='5.4.3.2');"
        " need(info.entryToken==0x06000001&&info.flags==1);"
        " need(image.isNetTypePresent('Acme.Sdk','Widget')&&image.isNetTypePresent('','<Module>'));"
        " need(!image.isNetTypePresent('acme.sdk','Widget')&&!image.isNetTypePresent('Acme.Sdk','widget'));"
        " need(!image.isNetTypePresent('Acme.Sdk','Absent'));"
        " var list=image.resources();need(list.length==1&&list[0].rid==1&&list[0].flags==1);"
        " need(list[0].implementation==0&&list[0].name=='payload.bin'&&list[0].offset==0x604&&list[0].size==5);"
        " var payload=Binary.slice(list[0].offset,list[0].size);"
        " need(payload.read(0,1)==114&&payload.read(3,1)==0&&payload.read(4,1)==33);"
        " need(payload.saveTo('resource-test-output','nested/payload.bin'));"
        " need(!payload.saveTo('resource-test-output','nested/payload.bin'));"
        " need(!payload.saveTo('resource-test-output','../escape.bin'));"
        " bad(function(){payload.saveTo(0,'name');});bad(function(){image.assemblyInfo(0);});"
        " bad(function(){image.resources(0);});bad(function(){image.isNetTypePresent('Acme.Sdk','');});"
        " var damaged=Binary.copy();need(damaged.write(0x600,6,4));bad(function(){damaged.resources();});"
        " var r=[206,202,239,190,1,0,0,0,0,0,0,0];u32(r,2);u32(r,2);u32(r,0);"
        " u32(r,0);u32(r,0);u32(r,0);u32(r,9);u32(r,66);"
        " r.push(4,97,0,233,0);u32(r,0);r.push(8,98,0,101,0,116,0,97,0);u32(r,8);"
        " r.push(32);u32(r,3);r.push(97,98,99);r.push(33);u32(r,2);r.push(120,121);"
        " need(r.length==81);var container=from(r),entries=container.resourceEntries();"
        " need(entries.length==2&&entries[0].name=='a\\u00e9'&&entries[0].type==32&&entries[0].offset==71&&entries[0].size==3);"
        " need(entries[1].name=='beta'&&entries[1].type==33&&entries[1].offset==79&&entries[1].size==2);"
        " need(container.slice(entries[0].offset,3).read(2,1)==99&&container.slice(entries[1].offset,2).read(1,1)==121);"
        " bad(function(){container.slice(0,container.size()-1).resourceEntries();});"
        " bad(function(){container.resourceEntries(0);});bad(function(){payload.resourceEntries();});"
        "}";
    unsigned char bytes[0x800];target state={0};xxdebugscript_target descriptor={&ops,&state};xxdebug_script *s;FILE *f;
    image(bytes);f=fopen(input,"wb");CHECK(f!=NULL);if(!f)return 1;
    CHECK(fwrite(bytes,1,sizeof(bytes),f)==sizeof(bytes));CHECK(fclose(f)==0);
    s=xxdebug_script_new_target(&descriptor,input);CHECK(s!=NULL);if(!s){remove(input);return 1;}
    run(s,check);verify_output();
    CHECK(state.calls==0);xxdebug_script_free(s);CHECK(state.destroyed==1);CHECK(remove(input)==0);
    printf("managed resources: %u checks, %u failures\n",checks,failures);
    return failures?1:0;
}
