/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* PE reconstruction through a stopped, engine-independent memory target.
 * Test files are generated only in the caller's external working directory. */
#include <xxdebugscript/xxdebugscript.h>
#ifdef PE_REBUILD_NATIVE_REPLAY
#include <xxdebugscript/xxdebugscript_xxdebug.h>
#include <xxdebugscript/xxdebugscript_xxemul.h>
#endif
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct memory_target {
    uint8_t image[0x5000];
    size_t image_size;
    unsigned width, phase, destroyed, terminated, unbound, cyclic, wrapper_reads, invalid_reloc;
    unsigned dll_case, entry_zero, no_relocs;
    unsigned inventory_runs, inventory_each, inventory_gap, inventory_empty;
    unsigned skip_first_import, short_mov_read, bare_terminal, approximate_terminal;
    unsigned resolver_missing, resolver_mode, scratch_symbol;
    char symbol_scratch[256];
    uint32_t iat;
    uint64_t storage, active_base, preferred;
} memory_target;
static unsigned checks, failures;
#define CHECK(c) do { ++checks; if (!(c)) { \
    fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#c); ++failures; } } while(0)
static uint64_t get(const uint8_t *p,unsigned width)
{ uint64_t v=0; unsigned i; for(i=0;i<width;i++)v|=(uint64_t)p[i]<<(i*8); return v; }
static void put(uint8_t *p,unsigned width,uint64_t v)
{ unsigned i; for(i=0;i<width;i++)p[i]=(uint8_t)(v>>(i*8)); }
static void initialize(memory_target *m,unsigned width)
{
    uint8_t *nt,*o,*sh; unsigned i;
    memset(m,0,sizeof(*m)); m->width=width;
    m->storage=m->active_base=m->preferred=UINT64_C(0x400000);m->iat=0x1100;m->image_size=0x3000;
    m->image[0]='M';m->image[1]='Z'; put(m->image+0x3c,4,0x80);
    nt=m->image+0x80;memcpy(nt,"PE\0\0",4);put(nt+4,2,width==8?0x8664:0x14c);
    put(nt+6,2,1);put(nt+20,2,width==8?0xf0:0xe0);put(nt+22,2,0x102);
    o=nt+24;put(o,2,width==8?0x20b:0x10b);put(o+16,4,0x1000);
    put(o+(width==8?24:28),width,m->preferred);
    put(o+32,4,0x1000);put(o+36,4,0x200);put(o+56,4,m->image_size);put(o+60,4,0x200);
    put(o+68,2,3);put(o+(width==8?108:92),4,16);
    put(o+(width==8?120:104),4,0x1200);put(o+(width==8?124:108),4,40);
    sh=o+(width==8?0xf0:0xe0);memcpy(sh,".payload",8);
    put(sh+8,4,0x2000);put(sh+12,4,0x1000);put(sh+16,4,0x2000);put(sh+20,4,0x200);
    put(sh+36,4,0xe0000060);
    m->image[0x1000]=0xc3;
    /* The current runtime descriptor deliberately names this bound IAT.
     * It must not cause the whole IAT to be excluded as packer-only data. */
    put(m->image+0x120c,4,0x1280);put(m->image+0x1210,4,m->iat);
    memcpy(m->image+0x1280,"kernel32.dll",13);
    for(i=0;i<5;i++)put(m->image+m->iat+i*width,width,UINT64_C(0x77001000)+i*0x100);
}
/* Alternating DLLs, adjacent FirstThunk runs, and nonzero unrelated gaps.
 * Every slot is independently checked after reconstruction and after a real
 * fresh loader has rebound it; no IAT slot is declared unused. */
static void initialize_inventory(memory_target *m,unsigned width,unsigned runs,unsigned each,unsigned gap)
{
 unsigned r,f;uint8_t *o,*sh;
 initialize(m,width);m->inventory_runs=runs;m->inventory_each=each;m->inventory_gap=gap;m->inventory_empty=runs==0;
 o=m->image+0x98;sh=o+(width==8?0xf0:0xe0);m->image_size=sizeof(m->image);
 put(o+56,4,m->image_size);put(sh+8,4,m->image_size-0x1000);put(sh+16,4,m->image_size-0x1000);
 memset(m->image+0x1100,0,6*width);put(o+(width==8?120:104),4,0);put(o+(width==8?124:108),4,0);
 m->iat=width==8?0x1804:0x1800;
 if(width==8){m->storage=m->active_base=m->preferred=UINT64_C(0x140000000);put(o+24,8,m->preferred);}
 for(r=0;r<runs;r++){
  size_t at=m->iat+(size_t)r*(each*width+gap);CHECK(at+(size_t)each*width+gap<=m->image_size);
  if(at+(size_t)each*width+gap>m->image_size)break;
  for(f=0;f<each;f++)put(m->image+at+f*width,width,UINT64_C(0x77001000)+(r%2)*0x100);
  memset(m->image+at+each*width,0x7e,gap);
 }
}
static void initialize_dll(memory_target *m,unsigned width,int raw_tail)
{
    uint8_t *o,*sh;unsigned i;uint32_t dir;
    initialize(m,width);m->dll_case=1;o=m->image+0x98;dir=0x98+(width==8?112:96);
    put(m->image+0x96,2,0x2102);put(o+70,2,0x160);
    put(m->image+dir,4,0x1800);put(m->image+dir+4,4,0x100);
    put(m->image+0x180c,4,0x1930);memcpy(m->image+0x1930,"owned.dll",10);
    put(m->image+0x1810,4,7);put(m->image+0x1814,4,4);put(m->image+0x1818,4,3);
    put(m->image+0x181c,4,0x1840);put(m->image+0x1820,4,0x1860);put(m->image+0x1824,4,0x1880);
    put(m->image+0x1840,4,0x1010);put(m->image+0x1844,4,0x1a00);put(m->image+0x1848,4,0x18c0);
    put(m->image+0x1860,4,0x1910);put(m->image+0x1864,4,0x1920);put(m->image+0x1868,4,0x1900);
    put(m->image+0x1880,2,1);put(m->image+0x1882,2,2);put(m->image+0x1884,2,0);
    memcpy(m->image+0x1900,"GetState",9);memcpy(m->image+0x1910,"Data",5);memcpy(m->image+0x1920,"Forwarded",10);memcpy(m->image+0x18c0,"dep.Value",10);
    put(m->image+0x1a00,4,0x11223344);
    m->image[0x1000]=0xb8;put(m->image+0x1001,4,1);m->image[0x1005]=width==8?0xc3:0xc2;m->image[0x1006]=12;
    m->image[0x1010]=0xb8;put(m->image+0x1011,4,7);m->image[0x1015]=0xc3;
    for(i=0;i<2;i++){m->image[0x1020+i*16]=0x31;m->image[0x1021+i*16]=0xc0;m->image[0x1022+i*16]=width==8?0xc3:0xc2;m->image[0x1023+i*16]=12;}
    put(m->image+dir+72,4,0x1b00);put(m->image+dir+76,4,width==8?40:24);
    for(i=0;i<4;i++)put(m->image+0x1b00+i*width,width,m->storage+(i==0?0x1c00:i==1?0x1c08:i==2?0x1c20:0x1c40));
    put(m->image+0x1b00+4*width,4,24);put(m->image+0x1b04+4*width,4,7u<<20);
    put(m->image+0x1c00,4,0x11223344);put(m->image+0x1c04,4,0x55667788);put(m->image+0x1c20,4,0xaaaaaaaa);
    put(m->image+0x1c40,width,m->storage+0x1020);put(m->image+0x1c40+width,width,m->storage+0x1030);
    put(m->image+dir+40,4,0x1d00);put(m->image+dir+44,4,20);put(m->image+0x1d00,4,0x1000);put(m->image+0x1d04,4,20);
    for(i=0;i<6;i++)put(m->image+0x1d08+i*2,2,((width==8?10u:3u)<<12)|(i<4?0xb00+i*width:0xc40+(i-4)*width));
    if(raw_tail){m->image_size=0x4000;put(o+56,4,m->image_size);put(m->image+0x86,2,2);sh=o+(width==8?0xf0:0xe0);put(sh+8,4,raw_tail==2?0:0x100);sh+=40;memcpy(sh,".tail",5);put(sh+8,4,0x1000);put(sh+12,4,0x3000);put(sh+16,4,0x1000);put(sh+20,4,0x2200);put(sh+36,4,0xc0000040);}
}
static void destroy(void *c){++((memory_target*)c)->destroyed;}
static xxdebugscript_status launch(void *c,const xxdebugscript_launch_options *o)
{ memory_target*m=c;if(!o||!o->path||m->phase)return XXDEBUGSCRIPT_E_STATE;m->phase=1;return XXDEBUGSCRIPT_OK; }
static xxdebugscript_status wait_event(void *c,xxdebugscript_event *e)
{
 memory_target*m=c;memset(e,0,sizeof(*e));
 if(m->phase==1){e->kind=XXDEBUGSCRIPT_EVENT_CREATED;e->image_base=m->active_base;e->image_size=m->image_size;e->entry=m->active_base+0x1000;e->mode=m->width==8?XXDEBUGSCRIPT_MODE_X86_64:XXDEBUGSCRIPT_MODE_X86_32;}
 else if(m->phase==2){e->kind=XXDEBUGSCRIPT_EVENT_BREAKPOINT;e->address=m->active_base+0x1000;e->breakpoint_id=1;}
 else if(m->phase==3)e->kind=XXDEBUGSCRIPT_EVENT_EXITED;else return XXDEBUGSCRIPT_E_STATE;
 return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status resume(void*c,int step)
{memory_target*m=c;(void)step;if(m->phase!=1)return XXDEBUGSCRIPT_E_STATE;m->phase=2;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status terminate(void*c,int code)
{memory_target*m=c;(void)code;m->phase=3;++m->terminated;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status read_memory(void*c,uint64_t a,void*b,size_t n,size_t*done)
{memory_target*m=c;*done=0;if(a>=m->storage+0x1400&&a<m->storage+0x1450)++m->wrapper_reads;if(a<m->storage||a-m->storage>m->image_size||n>m->image_size-(size_t)(a-m->storage))return XXDEBUGSCRIPT_E_ACCESS;
 if(m->short_mov_read&&a==m->storage+0x1402&&n==5){memcpy(b,m->image+0x1402,4);*done=4;return XXDEBUGSCRIPT_OK;}
 memcpy(b,m->image+(size_t)(a-m->storage),n);*done=n;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status write_memory(void*c,uint64_t a,const void*b,size_t n,size_t*done)
{(void)c;(void)a;(void)b;(void)n;*done=0;return XXDEBUGSCRIPT_E_UNSUPPORTED;}
static xxdebugscript_status mode(void*c,xxdebugscript_mode*m)
{*m=((memory_target*)c)->width==8?XXDEBUGSCRIPT_MODE_X86_64:XXDEBUGSCRIPT_MODE_X86_32;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status registers(void*c,xxdebugscript_registers*r)
{memory_target*m=c;memset(r,0,sizeof(*r));mode(c,&r->mode);r->ip=r->pc=m->active_base+0x1000;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status set_registers(void*c,const xxdebugscript_registers*r)
{(void)c;(void)r;return XXDEBUGSCRIPT_E_UNSUPPORTED;}
static xxdebugscript_status set_breakpoint(void*c,xxdebugscript_bp_type t,uint64_t a,uint32_t n,uint32_t*id)
{memory_target*m=c;if(t!=XXDEBUGSCRIPT_BP_SOFTWARE||a!=m->active_base+0x1000||n!=1)return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;*id=1;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status remove_breakpoint(void*c,uint32_t id)
{(void)c;return id==1?XXDEBUGSCRIPT_OK:XXDEBUGSCRIPT_E_NOT_FOUND;}
static const char* symbol(void*c,uint64_t a)
{
 static const char*const names[]={"kernel32.dll!GetTickCount","user32.dll!MessageBoxA","msvcrt.dll!_iob","oleaut32.dll!#7","kernel32.dll!GetTickCount"};
 memory_target*m=c;uint64_t i;const char *n;if(m->unbound||a<UINT64_C(0x77001000))return NULL;
 if(m->approximate_terminal&&a==UINT64_C(0x77001004))n=names[0];
 else{i=a-UINT64_C(0x77001000);n=i%0x100==0&&i/0x100<5?names[i/0x100]:NULL;}
 if(m->bare_terminal&&a==UINT64_C(0x77001000))n="GetTickCount";
 if(n&&m->scratch_symbol){snprintf(m->symbol_scratch,sizeof(m->symbol_scratch),"%s",n);return m->symbol_scratch;}
 return n;
}
static xxdebugscript_status resolve_symbol(void*c,const char*module,const char*name,uint64_t*address)
{
 memory_target*m=c;*address=0;
 /* This target operation deliberately invalidates a borrowed symbol string. */
 if(m->scratch_symbol)memset(m->symbol_scratch,'?',sizeof(m->symbol_scratch)-1);
 if(m->resolver_mode==1)return XXDEBUGSCRIPT_E_NOT_FOUND;
 if(!strcmp(module,"kernel32.dll")&&!strcmp(name,"GetTickCount")){
  *address=UINT64_C(0x77001000)+(m->resolver_mode==2?4u:0u);return XXDEBUGSCRIPT_OK;}
 return XXDEBUGSCRIPT_E_NOT_FOUND;
}
static const xxdebugscript_target_ops operations={
 .abi_version=XXDEBUGSCRIPT_TARGET_ABI,.destroy=destroy,.launch=launch,.wait_event=wait_event,
 .resume=resume,.terminate=terminate,.read_memory=read_memory,.write_memory=write_memory,
 .get_registers=registers,.set_registers=set_registers,.get_mode=mode,
 .set_breakpoint=set_breakpoint,.remove_breakpoint=remove_breakpoint,.symbol_name=symbol,.resolve_symbol=resolve_symbol
};
static size_t rva_offset(const uint8_t*b,size_t size,uint32_t rva)
{
 uint32_t nt,soh;uint16_t n,opt,i;size_t table;
 if(size<0x100)return SIZE_MAX;
 nt=(uint32_t)get(b+0x3c,4);if(nt>size-24)return SIZE_MAX;
 n=(uint16_t)get(b+nt+6,2);opt=(uint16_t)get(b+nt+20,2);table=nt+24u+opt;
 if(table>size||n>(size-table)/40)return SIZE_MAX;
 soh=(uint32_t)get(b+nt+24+60,4);
 if(rva<soh&&rva<size)return rva;
 for(i=0;i<n;i++){const uint8_t*s=b+table+i*40;uint32_t va=(uint32_t)get(s+12,4),raw=(uint32_t)get(s+20,4),len=(uint32_t)get(s+16,4);
  if(rva>=va&&rva-va<len&&raw<=size&&rva-va<size-raw)return raw+rva-va;}
 return SIZE_MAX;
}
static const char* text_at(const uint8_t*b,size_t n,uint32_t rva)
{size_t p=rva_offset(b,n,rva);if(p==SIZE_MAX||!memchr(b+p,0,n-p))return NULL;return (const char*)b+p;}
static void verify_dll(memory_target*m,const uint8_t*b,size_t n,size_t dir)
{
    unsigned i;size_t e,t,r;const char *name;
    CHECK((get(b+(size_t)get(b+0x3c,4)+22,2)&0x2000)!=0);
    CHECK(get(b+dir,4)==0x1800&&get(b+dir+4,4)==0x100);e=rva_offset(b,n,0x1800);CHECK(e!=SIZE_MAX);if(e==SIZE_MAX)return;
    CHECK(get(b+e+16,4)==7&&get(b+e+20,4)==4&&get(b+e+24,4)==3);
    e=rva_offset(b,n,0x1840);CHECK(e!=SIZE_MAX);if(e!=SIZE_MAX)CHECK(get(b+e,4)==0x1010&&get(b+e+4,4)==0x1a00&&get(b+e+8,4)==0x18c0&&get(b+e+12,4)==0);
    name=text_at(b,n,0x18c0);CHECK(name&&!strcmp(name,"dep.Value"));
    name=text_at(b,n,0x1900);CHECK(name&&!strcmp(name,"GetState"));name=text_at(b,n,0x1910);CHECK(name&&!strcmp(name,"Data"));name=text_at(b,n,0x1920);CHECK(name&&!strcmp(name,"Forwarded"));
    e=rva_offset(b,n,0x1860);r=rva_offset(b,n,0x1880);CHECK(e!=SIZE_MAX&&r!=SIZE_MAX);if(e!=SIZE_MAX&&r!=SIZE_MAX){CHECK(get(b+e,4)==0x1910&&get(b+e+4,4)==0x1920&&get(b+e+8,4)==0x1900);CHECK(get(b+r,2)==1&&get(b+r+2,2)==2&&get(b+r+4,2)==0);}
    e=rva_offset(b,n,0x1a00);CHECK(e!=SIZE_MAX);if(e!=SIZE_MAX)CHECK(get(b+e,4)==0x11223344);
    CHECK(get(b+dir+72,4)==0x1b00&&get(b+dir+76,4)==(m->width==8?40u:24u));t=rva_offset(b,n,0x1b00);CHECK(t!=SIZE_MAX);if(t==SIZE_MAX)return;
    for(i=0;i<4;i++)CHECK(get(b+t+i*m->width,m->width)==m->storage+(i==0?0x1c00:i==1?0x1c08:i==2?0x1c20:0x1c40));
    CHECK(get(b+t+4*m->width,4)==24&&get(b+t+4*m->width+4,4)==(7u<<20));
    e=rva_offset(b,n,0x1c40);CHECK(e!=SIZE_MAX);if(e!=SIZE_MAX)CHECK(get(b+e,m->width)==m->storage+0x1020&&get(b+e+m->width,m->width)==m->storage+0x1030&&get(b+e+2*m->width,m->width)==0);
    e=rva_offset(b,n,0x1c00);CHECK(e!=SIZE_MAX);if(e!=SIZE_MAX)CHECK(get(b+e,4)==0x11223344&&get(b+e+4,4)==0x55667788);
    if(m->no_relocs){CHECK(get(b+dir+40,4)==0&&get(b+dir+44,4)==0);CHECK((get(b+(size_t)get(b+0x3c,4)+24+70,2)&0x60u)==0);}
    else{r=rva_offset(b,n,(uint32_t)get(b+dir+40,4));CHECK(r!=SIZE_MAX&&get(b+dir+44,4)==20);if(r!=SIZE_MAX){CHECK(get(b+r,4)==0x1000&&get(b+r+4,4)==20);for(i=0;i<6;i++)CHECK(get(b+r+8+i*2,2)==(((m->width==8?10u:3u)<<12)|(i<4?0xb00+i*m->width:0xc40+(i-4)*m->width)));}}
}
static void verify_inventory(memory_target*m,const uint8_t*b,size_t n,size_t dir)
{
 unsigned r,f;size_t descriptor;uint32_t table=(uint32_t)get(b+dir+8,4);
 if(m->inventory_empty){CHECK(table==0&&get(b+dir+12,4)==0);return;}
 CHECK(get(b+dir+12,4)==(m->inventory_runs+1u)*20u);
 descriptor=rva_offset(b,n,table);CHECK(descriptor!=SIZE_MAX);if(descriptor==SIZE_MAX)return;
 for(r=0;r<m->inventory_runs;r++){
  const char *module=r%2?"user32.dll":"kernel32.dll",*symbol=r%2?"MessageBoxA":"GetTickCount",*text;
  size_t d=descriptor+r*20u,ilt,iat;uint32_t slot=m->iat+r*(m->inventory_each*m->width+m->inventory_gap);
  CHECK(d<=n&&20u<=n-d);if(d>n||20u>n-d)return;
  text=text_at(b,n,(uint32_t)get(b+d+12,4));CHECK(text&&!strcmp(text,module));CHECK(get(b+d+16,4)==slot);
  ilt=rva_offset(b,n,(uint32_t)get(b+d,4));iat=rva_offset(b,n,slot);CHECK(ilt!=SIZE_MAX&&iat!=SIZE_MAX);if(ilt==SIZE_MAX||iat==SIZE_MAX)return;
  CHECK(ilt+(m->inventory_each+1u)*m->width<=n);if(ilt+(m->inventory_each+1u)*m->width>n)return;
  for(f=0;f<m->inventory_each;f++){
   text=text_at(b,n,(uint32_t)get(b+ilt+f*m->width,m->width)+2u);CHECK(text&&!strcmp(text,symbol));
   /* Serialization must preserve the bound input slots and neighboring run.
    * Each separate ILT, rather than its adjacent FirstThunk, is terminated. */
   CHECK(get(b+iat+f*m->width,m->width)==UINT64_C(0x77001000)+(r%2)*0x100);
  }
  CHECK(get(b+ilt+m->inventory_each*m->width,m->width)==0);
  for(f=0;f<m->inventory_gap;f++)CHECK(b[iat+m->inventory_each*m->width+f]==0x7e);
 }
 CHECK(descriptor+(m->inventory_runs+1u)*20u<=n);
 if(descriptor+(m->inventory_runs+1u)*20u<=n)for(f=0;f<20;f++)CHECK(b[descriptor+m->inventory_runs*20u+f]==0);
}
static void fresh_inventory(memory_target*m,const char*path)
{
#ifdef PE_REBUILD_NATIVE_REPLAY
 unsigned adapter;
 for(adapter=0;adapter<2;adapter++){
  xxdebug *debug=NULL;xxdebug_script *script=NULL;const char *error=NULL;char source[2200];int ok;
  if(adapter==0)script=xxdebug_script_new_emul(NULL,path);
  else{CHECK(xxdebug_create(xxdebug_backend_emul(),NULL,&debug)==XXDEBUG_OK);if(debug)script=xxdebug_script_new(debug,path);}
  CHECK(script!=NULL);if(!script){xxdebug_destroy(debug);continue;}
  snprintf(source,sizeof(source),"var hit=false;function init(){DEBUGGER.onExit(function(){if(!hit)throw 'entry never reached';});DEBUGGER.create(function(){DEBUGGER.setEntryPointBreakpoint(function(){hit=true;if(DEBUGGER.ip()!=%.0f)throw 'entry differs';var base=DEBUGGER.imageBase();for(var r=0;r<%u;r++){var q=r%%2?'user32.dll!MessageBoxA':'kernel32.dll!GetTickCount';for(var f=0;f<%u;f++){var a=base+%u+r*%u+f*%u,v=DEBUGGER.%s(a);if(DEBUGGER.symbolName(v,true)!=q||DEBUGGER.resolveApi(q)!=v)throw 'fresh exact IAT ownership';}for(var g=0;g<%u;g++)if(DEBUGGER.readU8(base+%u+r*%u+%u+g)!=126)throw 'neighbor gap changed';}});});}",
   (double)(m->preferred+0x1000),m->inventory_runs,m->inventory_each,m->iat,m->inventory_each*m->width+m->inventory_gap,m->width,m->width==8?"readU64":"readU32",m->inventory_gap,m->iat,m->inventory_each*m->width+m->inventory_gap,m->inventory_each*m->width);
  ok=xxdebug_script_run(script,source,strlen(source),"fresh-scattered-IAT",&error);
  if(!ok)fprintf(stderr,"fresh %u-bit adapter%u: %s\n",m->width*8,adapter,error?error:"none");
  CHECK(ok);CHECK(xxdebug_script_exit_code(script)==0); /* Plain RET reaches the loader's ordinary exit path. */
  xxdebug_script_free(script);xxdebug_destroy(debug);
 }
#else
 (void)m;(void)path;
#endif
}
static void verify_file(memory_target*m,const char*path,uint64_t expected_base)
{
 static const char*const modules[]={"kernel32.dll","user32.dll","msvcrt.dll","oleaut32.dll","kernel32.dll"};
 static const char*const functions[]={"GetTickCount","MessageBoxA","_iob",NULL,"GetTickCount"};
 FILE*f=fopen(path,"rb");long length;uint8_t*b;size_t optional,dir,desc,p;unsigned i;
 CHECK(f!=NULL);if(!f)return;CHECK(fseek(f,0,SEEK_END)==0);length=ftell(f);rewind(f);CHECK(length>0);
 if(length<=0){fclose(f);return;}b=malloc((size_t)length);CHECK(b!=NULL);if(!b){fclose(f);return;}
 CHECK(fread(b,1,(size_t)length,f)==(size_t)length);fclose(f);
 optional=(size_t)get(b+0x3c,4)+24;dir=optional+(m->width==8?112:96);
 CHECK(get(b+optional+(m->width==8?24:28),m->width)==expected_base);CHECK(get(b+optional+16,4)==(m->entry_zero?0:0x1000));
 if(m->dll_case)verify_dll(m,b,(size_t)length,dir);
 if(m->inventory_runs||m->inventory_empty){verify_inventory(m,b,(size_t)length,dir);free(b);return;}
 if(m->invalid_reloc){CHECK(get(b+dir+40,4)==0);CHECK(get(b+dir+44,4)==0);CHECK((get(b+(size_t)get(b+0x3c,4)+22,2)&1)!=0);}
 desc=rva_offset(b,(size_t)length,(uint32_t)get(b+dir+8,4));CHECK(desc!=SIZE_MAX);
 if(desc==SIZE_MAX){free(b);return;}
 if(m->unbound || m->cyclic){
  CHECK(get(b+dir+8,4)==0x1200);CHECK(get(b+dir+12,4)==40);
  p=rva_offset(b,(size_t)length,0x1100);CHECK(p!=SIZE_MAX);
  if(p!=SIZE_MAX){
   if(m->cyclic){CHECK(get(b+p,m->width)==m->storage+0x1400);CHECK(m->wrapper_reads<=64);}
   else{CHECK(get(b+p,m->width)==0x1380);CHECK(get(b+p+m->width,m->width)==(m->width==8?UINT64_C(0x8000000000000007):UINT64_C(0x80000007)));}
  }
 }else{
  unsigned first=m->skip_first_import?1u:0u;
  CHECK(get(b+dir+12,4)==(6u-first)*20u); /* Each DLL transition has its own descriptor. */
  if(first){p=rva_offset(b,(size_t)length,m->iat);CHECK(p!=SIZE_MAX);if(p!=SIZE_MAX)CHECK(get(b+p,m->width)==m->storage+0x1400);}
  for(i=first;i<5;i++){
   const char*name;uint64_t thunk;size_t ilt;
   size_t d=desc+(i-first)*20;
   CHECK(d+20<=(size_t)length);if(d+20>(size_t)length)break;
   name=text_at(b,(size_t)length,(uint32_t)get(b+d+12,4));CHECK(name&&!strcmp(name,modules[i]));
   CHECK(get(b+d+16,4)==m->iat+i*m->width);
   ilt=rva_offset(b,(size_t)length,(uint32_t)get(b+d,4));CHECK(ilt!=SIZE_MAX);if(ilt==SIZE_MAX)continue;
   thunk=get(b+ilt,m->width);CHECK(get(b+ilt+m->width,m->width)==0);
   if(i==3)CHECK(thunk==(m->width==8?UINT64_C(0x8000000000000007):UINT64_C(0x80000007)));
   else{name=text_at(b,(size_t)length,(uint32_t)thunk+2);CHECK(name&&!strcmp(name,functions[i]));}
  }
  if(desc+(6u-first)*20u<=(size_t)length)for(i=0;i<20;i++)CHECK(b[desc+(5u-first)*20u+i]==0);
 }
 free(b);
}
static void run_case(memory_target*m,const char*name,unsigned arguments,const char*options,int expected)
{
 xxdebugscript_target_ops selected_ops=operations;
 xxdebugscript_target target={&selected_ops,m};xxdebug_script*s;const char*error=NULL;
 uint8_t original_image[sizeof(m->image)];
 char source[1024],path[128],call[192];int ok;FILE*f;uint64_t requested_oep=m->entry_zero?0:m->storage+0x1000,output_base=arguments==3?m->preferred:arguments==2?m->storage:m->active_base;
 snprintf(path,sizeof(path),"pe-rebuild-%u-%s.exe",m->width*8,name);remove(path);
 if(arguments==3)snprintf(call,sizeof(call),"%.0f,%.0f,%.0f",(double)requested_oep,(double)m->storage,(double)m->preferred);
 else if(arguments==2)snprintf(call,sizeof(call),"%.0f,%.0f",(double)requested_oep,(double)m->storage);
 else snprintf(call,sizeof(call),"%.0f",(double)requested_oep);
 snprintf(source,sizeof(source),"function init(){DEBUGGER.create(created);}function created(){DEBUGGER.setEntryPointBreakpoint(entry);}function entry(){var d=DEBUGGER.dumpAndRebuildAsPE(%s);if(!d.isPE()||d.isELF())throw 'format';if(!d.save('%s'))throw 'save';DEBUGGER.stop();}",call,path);
 if(m->resolver_missing)selected_ops.resolve_symbol=NULL;
 memcpy(original_image,m->image,sizeof(original_image));
 s=xxdebug_script_new_target(&target,"custom-stopped-pe-target");CHECK(s!=NULL);if(!s)return;
 if(options)CHECK(xxdebug_script_set_options(s,options,&error));
 ok=xxdebug_script_run(s,source,strlen(source),name,&error);
 if(ok!=expected)fprintf(stderr,"%u-bit %s: success=%d error=%s\n",m->width*8,name,ok,error?error:"none");
 CHECK(ok==expected);
 CHECK(memcmp(original_image,m->image,sizeof(original_image))==0);
 if(expected){verify_file(m,path,output_base);if(m->inventory_runs||m->inventory_empty)fresh_inventory(m,path);}else{CHECK(error&&*error);f=fopen(path,"rb");CHECK(f==NULL);if(f)fclose(f);}
 CHECK(m->terminated==1);xxdebug_script_free(s);CHECK(m->destroyed==1);remove(path);
}
static void cases(unsigned width)
{
 memory_target m;
 initialize(&m,width);run_case(&m,"bound-runtime-iat",1,NULL,1);
 if(width==8){initialize(&m,width);memmove(m.image+0x1104,m.image+0x1100,6*width);memset(m.image+0x1100,0,4);m.iat=0x1104;put(m.image+0x1210,4,m.iat);run_case(&m,"four-aligned-iat",1,NULL,1);}
 initialize(&m,width);
 put(m.image+0x1100,width,m.storage+0x1400);
 m.image[0x1400]=0xe9;put(m.image+0x1401,4,0xb); /* E9 -> EB -> E9 -> real API. */
 m.image[0x1410]=0xeb;m.image[0x1411]=0xe;
 m.image[0x1420]=0xe9;put(m.image+0x1421,4,UINT64_C(0x77001000)-(m.storage+0x1425));run_case(&m,"import-wrapper-chain",1,NULL,1);
 initialize(&m,width);m.cyclic=1;memset(m.image+0x1100,0,6*width);put(m.image+0x1100,width,m.storage+0x1400);
 m.image[0x1400]=0xe9;put(m.image+0x1401,4,UINT32_C(0xfffffffb));run_case(&m,"cyclic-import-wrapper",1,NULL,1);
 initialize(&m,width);m.storage=width==8?UINT64_C(0x140000000):UINT64_C(0x10000000);run_case(&m,"explicit-storage",2,NULL,1);
 initialize(&m,width);m.storage=width==8?UINT64_C(0x140000000):UINT64_C(0x10000000);m.preferred=width==8?UINT64_C(0x180000000):UINT64_C(0x600000);run_case(&m,"captured-child-preferred",3,NULL,1);
 initialize(&m,width);m.unbound=1;put(m.image+0x1100,width,0x1380);put(m.image+0x1100+width,width,width==8?UINT64_C(0x8000000000000007):UINT64_C(0x80000007));put(m.image+0x1100+2*width,width,0);memcpy(m.image+0x1382,"GetTickCount",13);run_case(&m,"unbound-imports-preserved",1,NULL,1);
 initialize(&m,width);m.invalid_reloc=1;
 put(m.image+0x80+24+(width==8?112:96)+40,4,0x1500);put(m.image+0x80+24+(width==8?112:96)+44,4,16);
 put(m.image+0x1500,4,0x1000);put(m.image+0x1504,4,8);put(m.image+0x1508,4,0x1000);put(m.image+0x150c,4,UINT32_C(0xfffffff8));
 run_case(&m,"reloc-block-wrap",1,NULL,1);
 initialize(&m,width);m.invalid_reloc=1;
 put(m.image+0x80+24+(width==8?112:96)+40,4,0x1500);put(m.image+0x80+24+(width==8?112:96)+44,4,10);
 put(m.image+0x1500,4,0x1000);put(m.image+0x1504,4,8);m.image[0x1508]=0xaa;m.image[0x1509]=0xbb;
 run_case(&m,"reloc-trailing-fragment",1,NULL,1);
 initialize(&m,width);put(m.image+0x80+24+(width==8?0xf0:0xe0)+12,4,UINT32_C(0xfffff000));put(m.image+0x80+24+(width==8?0xf0:0xe0)+8,4,0x1000);
 run_case(&m,"section-address-wrap",1,NULL,0);
 if(width==4){initialize(&m,width);m.preferred=UINT64_C(0xffffd000);run_case(&m,"output-growth-wrap",3,NULL,0);}
 initialize(&m,width);
 {unsigned i;size_t sh=0x80+24+(width==8?0xf0:0xe0);m.image_size=0x5000;put(m.image+0x80+24+56,4,m.image_size);put(m.image+sh+8,4,0x4000);put(m.image+sh+16,4,0x4000);
  memset(m.image+0x1100,0,6*width);m.iat=0x1800;put(m.image+0x1210,4,m.iat);
  for(i=0;i<1025;i++)put(m.image+m.iat+i*width,width,UINT64_C(0x77001000));}
 run_case(&m,"import-function-cap",1,NULL,0);
 initialize_inventory(&m,width,33,1,0);run_case(&m,"interleaved-33-runs",1,NULL,1);
 initialize_inventory(&m,width,96,3,8);run_case(&m,"scattered-96-runs",1,NULL,1);
 initialize_inventory(&m,width,1024,1,0);run_case(&m,"interleaved-at-function-budget",1,NULL,1);
 initialize_inventory(&m,width,1,1024,0);run_case(&m,"contiguous-at-function-budget",1,NULL,1);
 initialize_inventory(&m,width,0,0,0);run_case(&m,"zero-import-inventory",1,NULL,1);
 initialize_inventory(&m,width,1025,1,0);run_case(&m,"fragmented-over-function-budget",1,NULL,0);
 initialize_dll(&m,width,0);run_case(&m,"dll-exports-tls",1,NULL,1);
 initialize_dll(&m,width,1);run_case(&m,"dll-raw-tail",1,NULL,1);
 initialize_dll(&m,width,2);run_case(&m,"dll-zero-virtual-size",1,NULL,1);
 initialize_dll(&m,width,0);m.image_size=0x2ed1;put(m.image+0x98+56,4,m.image_size);put(m.image+0x98+(width==8?0xf0:0xe0)+8,4,0x1ed1);
 run_case(&m,"dll-raw-padding-outside-image",1,NULL,1);
 initialize_dll(&m,width,0);m.image_size=0x2ed1;put(m.image+0x98+56,4,m.image_size);put(m.image+0x98+(width==8?0xf0:0xe0)+16,4,0x200);
 run_case(&m,"dll-virtual-span-outside-image",1,NULL,0);
 initialize_dll(&m,width,0);m.entry_zero=1;put(m.image+0x98+16,4,0);run_case(&m,"dll-no-entry",1,NULL,1);
 initialize_dll(&m,width,0);m.entry_zero=1;run_case(&m,"dll-missing-entry-argument",1,NULL,0);
 initialize(&m,width);m.entry_zero=1;put(m.image+0x98+16,4,0);run_case(&m,"exe-no-entry",1,NULL,0);
 initialize_dll(&m,width,0);m.no_relocs=1;run_case(&m,"dll-fixed-base",1,"ADD_RELOCS=false",1);
 initialize(&m,width);run_case(&m,"relocs-type",1,"ADD_RELOCS=\"true\"",0);
 initialize(&m,width);run_case(&m,"overlay-type",1,"ADD_OVERLAY=1",0);
}
static void mov_wrapper(memory_target*m,uint32_t destination)
{
 put(m->image+m->iat,m->width,m->storage+0x1400);
 m->image[0x1400]=0xb8;put(m->image+0x1401,4,destination);m->image[0x1405]=0xff;m->image[0x1406]=0xe0;
}
static void wrapper_cases(void)
{
 memory_target m;unsigned hops,i;
 initialize(&m,4);mov_wrapper(&m,0x77001000);run_case(&m,"mov-eax-exact-export",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.scratch_symbol=1;run_case(&m,"mov-eax-borrowed-symbol-lifetime",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,(uint32_t)m.storage+0x1420);
 memmove(m.image+0x1410,m.image+0x1400,7);m.image[0x1400]=0xe9;put(m.image+0x1401,4,0xb);
 m.image[0x1420]=0xe9;put(m.image+0x1421,4,UINT64_C(0x77001000)-(m.storage+0x1425));run_case(&m,"jump-mov-jump-exact-export",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,(uint32_t)m.storage+0x1420);m.image[0x1420]=0xe9;put(m.image+0x1421,4,UINT32_C(0xffffffdb));m.skip_first_import=1;run_case(&m,"mov-cycle-not-an-import",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.image[0x1406]=0xe1;m.skip_first_import=1;run_case(&m,"mov-wrong-jump-register",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.short_mov_read=1;m.skip_first_import=1;run_case(&m,"mov-partial-instruction-read",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77999999);m.skip_first_import=1;run_case(&m,"mov-unknown-terminal",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.bare_terminal=1;m.skip_first_import=1;run_case(&m,"mov-bare-terminal",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001004);m.approximate_terminal=1;m.skip_first_import=1;run_case(&m,"mov-interior-symbol-not-exact",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.resolver_missing=1;m.skip_first_import=1;run_case(&m,"mov-no-export-resolver",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.resolver_mode=1;m.skip_first_import=1;run_case(&m,"mov-unowned-qualified-terminal",1,NULL,1);
 initialize(&m,4);mov_wrapper(&m,0x77001000);m.resolver_mode=2;m.skip_first_import=1;run_case(&m,"mov-export-roundtrip-mismatch",1,NULL,1);
 for(hops=8;hops<=9;hops++){
  initialize(&m,4);mov_wrapper(&m,(uint32_t)m.storage+0x1410);
  for(i=1;i<hops;i++){uint32_t at=0x1400+i*16,target=i+1==hops?0x77001000:(uint32_t)m.storage+at+16;m.image[at]=0xe9;put(m.image+at+1,4,target-(uint32_t)(m.storage+at+5));}
  m.skip_first_import=hops==9;run_case(&m,hops==8?"mov-eight-hop-budget":"mov-nine-hop-rejected",1,NULL,1);
 }
 initialize(&m,8);mov_wrapper(&m,0x77001000);m.skip_first_import=1;run_case(&m,"mov-eax-not-a-PE64-profile",1,NULL,1);
}
int main(void)
{cases(4);cases(8);wrapper_cases();printf("PE rebuild: %u checks, %u failures\n",checks,failures);return failures?1:0;}
