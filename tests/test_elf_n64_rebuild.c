/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Invert real n64 REL/RELA and implicit GOT rebasing through the public
 * script writer, then reload at another >4 GiB bias and execute PIC code. */
#include <xxdebugscript/xxdebugscript.h>
#include <xxemul/xxemul.h>
#include <xxemul/xxemul_elf.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t memory[0x9000];
    unsigned big, rela, globals, phase, terminated, destroyed;
    size_t chunk;
    uint64_t bias;
} target;
static unsigned checks, failures;
#define CHECK(c) do { ++checks; if (!(c)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#c); ++failures; } } while(0)
static uint64_t get(const target *m,const uint8_t *p,unsigned n)
{ uint64_t v=0; unsigned i; for(i=0;i<n;++i)v|=(uint64_t)p[i]<<((m->big?n-1-i:i)*8); return v; }
static void put(const target *m,uint8_t *p,unsigned n,uint64_t v)
{ unsigned i; for(i=0;i<n;++i)p[i]=(uint8_t)(v>>((m->big?n-1-i:i)*8)); }
static uint8_t *tag(target *m,uint64_t key)
{ unsigned i; for(i=0;i<20;++i){uint8_t *p=m->memory+0x8100+i*16;if(get(m,p,8)==key)return p;if(!get(m,p,8))break;}return NULL; }
static uint8_t *relocation(target *m,unsigned index)
{ return m->memory+0x84c0+index*(m->rela?24:16); }
static void program(target *m,unsigned index,unsigned type,uint64_t off,uint64_t va,uint64_t files,uint64_t mem,unsigned flags)
{
    uint8_t *p=m->memory+0x2040+index*56;
    put(m,p,4,type);put(m,p+4,4,flags);put(m,p+8,8,off);put(m,p+16,8,va);
    put(m,p+24,8,va);put(m,p+32,8,files);put(m,p+40,8,mem);put(m,p+48,8,0x1000);
}
static void initialize(target *m,unsigned big,unsigned rela,unsigned globals)
{
    uint8_t *h,*p;unsigned i,j;
    uint64_t keys[]={4,5,6,10,11,12,25,27,0,0,0,3,0x7000000a,0x70000011,0x70000013,
                     0x70000001,0x70000005,0x70000006,0x70000012,0};
    uint64_t values[]={0x8400,0x84a0,0x8440,13,24,0x5000,0x8000,8,0x84c0,0,0,0x8300,5,3,3,1,2,0,18,0};
    static const uint32_t hash[]={1,3,1,0,2,0};
    static const uint32_t value_code[]={0x34021234,0x00021438,0x34425678,0x00021438,
                                      0x34429abc,0x00021438,0x03e00008,0x3442def0};
    memset(m,0,sizeof(*m));m->big=big;m->rela=rela;m->globals=globals;m->bias=UINT64_C(0x180000000);
    h=m->memory+0x2000;memcpy(h,"\177ELF",4);h[4]=2;h[5]=big?2:1;h[6]=1;
    put(m,h+16,2,3);put(m,h+18,2,8);put(m,h+20,4,1);put(m,h+32,8,64);
    put(m,h+40,8,0xf000);put(m,h+48,4,0x80000007);put(m,h+52,2,64);put(m,h+54,2,56);
    put(m,h+56,2,4);put(m,h+58,2,64);put(m,h+60,2,4);
    program(m,0,1,0,0x2000,0x800,0x800,4);program(m,1,1,0x1000,0x5000,0x100,0x100,5);
    program(m,2,1,0x2000,0x8000,0x800,0x1000,6);program(m,3,2,0x2100,0x8100,320,320,6);
    for(i=0;i<2;++i){
        uint32_t at=0x5000+i*32,delta=0x101f0-at;
        uint32_t code[]={0x3c1c0000|((delta+0x8000)>>16),0x679c0000|(delta&0xffff),
                         0x0399e02d,0xdf888120,0x8d020000,0x24420000|(i+1),0x03e00008,0xad020000};
        for(j=0;j<8;++j)put(m,m->memory+at+j*4,4,code[j]);
    }
    for(i=0;i<8;++i)put(m,m->memory+0x5040+i*4,4,value_code[i]);
    put(m,m->memory+0x8000,8,m->bias+0x5020);put(m,m->memory+0x8010,8,m->bias+0x8020);
    put(m,m->memory+0x8020,4,0x11223344);
    put(m,m->memory+0x8300,8,UINT64_C(0x13579bdf2468ace0));put(m,m->memory+0x8308,8,UINT64_C(0x8000000000000000));
    put(m,m->memory+0x8310,8,m->bias+0x8020);put(m,m->memory+0x8318,8,m->bias+0x5040);
    put(m,m->memory+0x8320,8,m->bias);
    if(globals){values[14]=1;put(m,m->memory+0x8328,8,m->bias+0x5040);put(m,m->memory+0x8330,8,m->bias+0x8020);}
    keys[8]=rela?7:17;keys[9]=rela?8:18;keys[10]=rela?9:19;values[9]=3*(rela?24:16);values[10]=rela?24:16;
    for(i=0;i<20;++i){put(m,m->memory+0x8100+i*16,8,keys[i]);put(m,m->memory+0x8108+i*16,8,values[i]);}
    for(i=0;i<6;++i)put(m,m->memory+0x8400+i*4,4,hash[i]);
    memcpy(m->memory+0x84a0,"\0Value\0state",13);
    for(i=1;i<=2;++i){p=m->memory+0x8440+i*24;put(m,p,4,i==1?1:7);p[4]=i==1?0x12:0x11;
        put(m,p+6,2,i);put(m,p+8,8,i==1?0x5040:0x8020);put(m,p+16,8,i==1?32:4);}
    for(i=1;i<3;++i){p=relocation(m,i);put(m,p,8,i==1?0x8000:0x8010);
        /* n64 r_info is NOT a target-endian uint64_t, especially on LE. */
        p[14]=18;p[15]=3;if(rela)put(m,p+16,8,i==1?0x5020:0x8020);}
}

static xxdebugscript_mode mode_of(const target *m){return m->big?XXDEBUGSCRIPT_MODE_MIPS64_BE:XXDEBUGSCRIPT_MODE_MIPS64;}
static void destroy(void *c){++((target*)c)->destroyed;}
static xxdebugscript_status launch(void *c,const xxdebugscript_launch_options *o)
{target*m=c;if(!o||!o->path||m->phase)return XXDEBUGSCRIPT_E_STATE;m->phase=1;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status event(void *c,xxdebugscript_event *e)
{target*m=c;memset(e,0,sizeof(*e));if(m->phase==1){e->kind=XXDEBUGSCRIPT_EVENT_CREATED;e->image_base=m->bias+0x2000;e->entry=m->bias+0x5000;e->mode=mode_of(m);}else if(m->phase==2){e->kind=XXDEBUGSCRIPT_EVENT_BREAKPOINT;e->address=m->bias+0x5000;e->breakpoint_id=1;}else if(m->phase==3)e->kind=XXDEBUGSCRIPT_EVENT_EXITED;else return XXDEBUGSCRIPT_E_STATE;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status resume(void*c,int step){(void)step;((target*)c)->phase=2;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status terminate(void*c,int code){target*m=c;(void)code;m->phase=3;++m->terminated;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status read_memory(void*c,uint64_t a,void*b,size_t n,size_t*d)
{target*m=c;*d=0;if(a<m->bias||a-m->bias>=sizeof(m->memory))return XXDEBUGSCRIPT_E_ACCESS;if(n>sizeof(m->memory)-(size_t)(a-m->bias))n=sizeof(m->memory)-(size_t)(a-m->bias);if(m->chunk&&n>m->chunk)n=m->chunk;memcpy(b,m->memory+(size_t)(a-m->bias),n);*d=n;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status mode(void*c,xxdebugscript_mode*m){*m=mode_of(c);return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status registers(void*c,xxdebugscript_registers*r)
{target*m=c;memset(r,0,sizeof(*r));r->mode=mode_of(m);r->ip=r->pc=m->bias+0x5000;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status breakpoint(void*c,xxdebugscript_bp_type t,uint64_t a,uint32_t n,uint32_t*id)
{target*m=c;if(t!=XXDEBUGSCRIPT_BP_SOFTWARE||a!=m->bias+0x5000||n!=1)return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;*id=1;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status remove_bp(void*c,uint32_t id){(void)c;return id==1?XXDEBUGSCRIPT_OK:XXDEBUGSCRIPT_E_NOT_FOUND;}
static xxdebugscript_status write_memory(void*c,uint64_t a,const void*b,size_t n,size_t*d)
{(void)c;(void)a;(void)b;(void)n;*d=0;return XXDEBUGSCRIPT_E_UNSUPPORTED;}
static xxdebugscript_status set_registers(void*c,const xxdebugscript_registers*r)
{(void)c;(void)r;return XXDEBUGSCRIPT_E_UNSUPPORTED;}
static const xxdebugscript_target_ops ops={.abi_version=XXDEBUGSCRIPT_TARGET_ABI,.destroy=destroy,.launch=launch,.wait_event=event,.resume=resume,.terminate=terminate,.read_memory=read_memory,.write_memory=write_memory,.get_registers=registers,.set_registers=set_registers,.get_mode=mode,.set_breakpoint=breakpoint,.remove_breakpoint=remove_bp};

static uint64_t memory_word(target*m,xxemul*e,uint64_t at,unsigned width)
{uint8_t b[8]={0};CHECK(xxemul_read_memory(e,at,b,width)==XXEMUL_STATUS_OK);return get(m,b,width);}
static void call(xxemul*e,const xxemul_elf_shared_info*info,uint64_t address,int constructor)
{
    xxemul_mips64_state s;xxemul_step_info step;unsigned i;
    uint64_t sp=(info->stack_address+info->stack_size)&~UINT64_C(15),done=info->auxiliary_address;
    CHECK(xxemul_get_mips64_state(e,&s)==XXEMUL_STATUS_OK);s.pc=address;s.gpr[25]=address;s.gpr[28]=0;s.gpr[29]=sp;s.gpr[31]=done;
    CHECK(xxemul_set_mips64_state(e,&s)==XXEMUL_STATUS_OK);
    for(i=0;i<64;++i){xxemul_status status=xxemul_step(e,&step);if(status)fprintf(stderr,"n64 call status %d at %"PRIx64"\n",status,step.address);CHECK(status==XXEMUL_STATUS_OK);if(status)break;CHECK(xxemul_get_mips64_state(e,&s)==XXEMUL_STATUS_OK);if(s.pc==done)break;}
    CHECK(i<64&&s.pc==done&&s.gpr[29]==sp&&s.gpr[31]==done);
    if(constructor)CHECK(s.gpr[28]==info->load_bias+0x101f0);
    else CHECK(s.gpr[2]==UINT64_C(0x123456789abcdef0));
}
static void verify(target*m,const char*path)
{
    FILE*f=fopen(path,"rb");uint8_t*b;long n;unsigned i;uint64_t address,value;
    xxemul_elf_shared_config config={0};xxemul_elf_result result;xxemul_elf_shared*module;xxemul*e;const xxemul_elf_shared_info*info;
    CHECK(f!=NULL);if(!f)return;CHECK(fseek(f,0,SEEK_END)==0);n=ftell(f);rewind(f);CHECK(n==0x2800);
    if(n<=0){fclose(f);return;}b=malloc((size_t)n);CHECK(b!=NULL);if(!b){fclose(f);return;}CHECK(fread(b,1,(size_t)n,f)==(size_t)n);fclose(f);
    CHECK(get(m,b+16,2)==3&&get(m,b+24,8)==0&&get(m,b+40,8)==0);
    CHECK(!memcmp(b+64,m->memory+0x2040,4*56));CHECK(!memcmp(b+0x2100,m->memory+0x8100,320));
    CHECK(!memcmp(b+0x2400,m->memory+0x8400,0x100));
    CHECK(get(m,b+0x2000,8)==0x5020&&get(m,b+0x2010,8)==get(m,m->memory+0x8010,8)-m->bias);
    CHECK(get(m,b+0x2300,8)==UINT64_C(0x13579bdf2468ace0));
    CHECK(get(m,b+0x2308,8)==((get(m,m->memory+0x8308,8)>>63)?UINT64_C(0x8000000000000000):0x8100));
    CHECK(get(m,b+0x2310,8)==0x8020&&get(m,b+0x2318,8)==0x5040&&get(m,b+0x2320,8)==0);
    if(m->globals)CHECK(get(m,b+0x2328,8)==0x5040&&get(m,b+0x2330,8)==0x8020);
    config.load_bias=UINT64_C(0x190000000);module=xxemul_elf_shared_create(b,(size_t)n,&config,&result);
    if(!module)fprintf(stderr,"fresh n64 loader: %s\n",result.diagnostic);
    CHECK(module!=NULL);free(b);if(!module)return;
    info=xxemul_elf_shared_get_info(module);e=xxemul_elf_shared_emulator(module);
    CHECK(info->load_bias==config.load_bias&&info->image_address==config.load_bias+0x2000);
    CHECK(xxemul_get_mode(e)==(m->big?XXEMUL_MODE_MIPS64_BE:XXEMUL_MODE_MIPS64));
    CHECK(xxemul_elf_shared_find_export(module,"state",&address)==XXEMUL_STATUS_OK&&address==config.load_bias+0x8020);
    CHECK(memory_word(m,e,address,4)==0x11223344);
    CHECK(memory_word(m,e,config.load_bias+0x8010,8)==config.load_bias+get(m,m->memory+0x8010,8)-m->bias);
    CHECK(memory_word(m,e,config.load_bias+0x8300,8)==UINT64_C(0x13579bdf2468ace0));
    CHECK(memory_word(m,e,config.load_bias+0x8308,8)==((get(m,m->memory+0x8308,8)>>63)?UINT64_C(0x8000000000000000):config.load_bias+0x8100));
    CHECK(memory_word(m,e,config.load_bias+0x8310,8)==address);
    CHECK(memory_word(m,e,config.load_bias+0x8318,8)==config.load_bias+0x5040);
    CHECK(memory_word(m,e,config.load_bias+0x8320,8)==config.load_bias);
    if(m->globals){CHECK(memory_word(m,e,config.load_bias+0x8328,8)==config.load_bias+0x5040);CHECK(memory_word(m,e,config.load_bias+0x8330,8)==address);}
    CHECK(xxemul_elf_shared_initializer_count(module)==2);
    for(i=0;i<2;++i){CHECK(xxemul_elf_shared_initializer_at(module,i,&value)==XXEMUL_STATUS_OK&&value==config.load_bias+0x5000+i*32);call(e,info,value,1);CHECK(memory_word(m,e,address,4)==0x11223344+(i?3:1));}
    CHECK(xxemul_elf_shared_find_export(module,"Value",&address)==XXEMUL_STATUS_OK&&address==config.load_bias+0x5040);call(e,info,address,0);
    xxemul_elf_shared_destroy(module);
}
static void run(target*m,const char*name,int expected,const char*reason)
{
    xxdebugscript_target t={&ops,m};xxdebug_script*s;const char*error=NULL;char path[128],script[768];int ok;FILE*f;
    snprintf(path,sizeof(path),"n64-%u-%u-%s.so",m->big,m->rela,name);remove(path);
    snprintf(script,sizeof(script),"function init(){DEBUGGER.create(c);}function c(){DEBUGGER.setEntryPointBreakpoint(d);}function d(){var o=DEBUGGER.dumpAndRebuildAsELF(%"PRIu64",0);if(!o.isELF())throw 'format';if(!o.save('%s'))throw 'save';DEBUGGER.stop();}",m->bias+0x2000,path);
    s=xxdebug_script_new_target(&t,"owned-n64-relocated-memory");CHECK(s!=NULL);if(!s)return;
    ok=xxdebug_script_run(s,script,strlen(script),name,&error);
    if(ok!=expected)fprintf(stderr,"n64 %u %s: ok%d error%s\n",m->big,name,ok,error?error:"");
    CHECK(ok==expected);
    if(ok)verify(m,path);else{if(!error||!reason||!strstr(error,reason))fprintf(stderr,"n64 %s expected %s got %s\n",name,reason?reason:"",error?error:"");CHECK(error&&reason&&strstr(error,reason));f=fopen(path,"rb");CHECK(f==NULL);if(f)fclose(f);}
    CHECK(m->terminated==1);xxdebug_script_free(s);CHECK(m->destroyed==1);remove(path);
}
static void cases(unsigned big)
{
    target m;unsigned rela;
    for(rela=0;rela<2;++rela){
        initialize(&m,big,rela,0);run(&m,"local",1,NULL);
        initialize(&m,big,rela,1);m.chunk=7;run(&m,"global-short-transfers",1,NULL);
        initialize(&m,big,rela,1);put(&m,m.memory+0x8308,8,m.bias+0x8100);run(&m,"non-gnu-got",1,NULL);
        initialize(&m,big,rela,1);put(&m,m.memory+0x8010,8,m.bias+UINT64_C(0x100008020));
        if(rela)put(&m,relocation(&m,2)+16,8,UINT64_C(0x100008020));
        run(&m,"wide-addend",1,NULL);
        initialize(&m,big,rela,1);put(&m,m.memory+0x8010,8,m.bias-16);
        if(rela)put(&m,relocation(&m,2)+16,8,UINT64_MAX-15);
        run(&m,"negative-addend",1,NULL);
        initialize(&m,big,rela,1);put(&m,relocation(&m,1)+8,4,1);run(&m,"symbol-relocation",0,"symbol-zero");
        initialize(&m,big,rela,1);relocation(&m,1)[12]=1;run(&m,"ssym",0,"operation chain");
        initialize(&m,big,rela,1);relocation(&m,1)[14]=2;run(&m,"type2",0,"operation chain");
        initialize(&m,big,rela,1);relocation(&m,1)[13]=18;run(&m,"type3",0,"operation chain");
        initialize(&m,big,rela,1);relocation(&m,0)[14]=18;run(&m,"none-chain",0,"operation chain");
        initialize(&m,big,rela,1);put(&m,m.memory+0x8308,8,UINT64_C(0x8000000000000001));run(&m,"resolver-marker",0,"ambiguous MIPS");
        initialize(&m,big,rela,1);put(&m,tag(&m,3)+8,8,0x8304);run(&m,"unaligned-got",0,"GOT symbol/count");
        initialize(&m,big,rela,1);put(&m,tag(&m,3)+8,8,0x84c0);run(&m,"metadata-got",0,"GOT overlaps");
        initialize(&m,big,rela,1);put(&m,relocation(&m,2),8,0x8310);run(&m,"explicit-got-fixup",0,"implicit GOT");
        initialize(&m,big,rela,1);put(&m,m.memory+0x8328,8,m.bias+0x5044);run(&m,"changed-global",0,"GOT cell changed");
        initialize(&m,big,rela,1);m.memory[0x845d]=0x80;run(&m,"compressed-symbol",0,"compressed MIPS");
        initialize(&m,big,rela,1);put(&m,relocation(&m,2),8,0x8100);if(rela)put(&m,relocation(&m,2)+16,8,get(&m,m.memory+0x8100,8)-m.bias);run(&m,"metadata-fixup",0,"targets ELF or dynamic");
        initialize(&m,big,rela,1);put(&m,tag(&m,rela?8:18)+8,8,rela?24:16);run(&m,"missing-array-fixup",0,"initializer pointer");
        if(rela){initialize(&m,big,rela,1);put(&m,m.memory+0x8010,8,m.bias+0x8028);run(&m,"changed-rela",0,"changed after relocation");}
    }
    {static const uint32_t flags[]={0x80000027,0x80001007,0xa0000007,0x82000007};unsigned i;
        for(i=0;i<4;++i){initialize(&m,big,0,1);put(&m,m.memory+0x2030,4,flags[i]);run(&m,"abi-flags",0,"MIPS ELF ABI");}}
}
int main(void){cases(0);cases(1);printf("n64 ELF rebuild: %u checks, %u failures\n",checks,failures);return failures?1:0;}
