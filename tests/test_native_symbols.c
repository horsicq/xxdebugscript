/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Owned helper prefix reused from the independently authored policy fixture. */
/* Owned API/adapter policy controls. No native DLL is executed by the host. */
#define main inherited_registry_main
#include "../../xxemul/tests/test_windows_registry_temp.c"
#undef main
#include <xxdebugscript/xxdebugscript_xxemul.h>
#include <xxdebugscript/xxdebugscript_xxdebug.h>
#include <xxdebug/xxdebug.h>
static unsigned checks;
#define CHECK(c,m) do{REQUIRE(c,m);++checks;}while(0)
static uint64_t execute(guest*g,uint64_t target,const uint64_t*args,size_t count)
{
 xxemul_x86_state s;xxemul_step_info info;unsigned step;size_t i;
 CHECK(xxemul_get_x86_state(g->e,&s)==0,"read actual guest call");put(g,g->stack,g->width,g->ret);
 for(i=0u;i<count;++i){if(g->width==8u&&i<4u){const unsigned r[]={XXEMUL_X86_RCX,XXEMUL_X86_RDX,XXEMUL_X86_R8,XXEMUL_X86_R9};s.gpr[r[i]]=args[i];}else put(g,g->stack+(g->width==8u?40u+(i-4u)*8u:4u+i*4u),g->width,args[i]);}
 s.ip=target;s.gpr[XXEMUL_X86_RSP]=g->stack;CHECK(xxemul_set_x86_state(g->e,&s)==0,"set owned caller frame");
 for(step=0u;step<200000u;++step){xxemul_status status=xxemul_step(g->e,&info);if(status!=0){fprintf(stderr,"policy guest status%u ip=%" PRIx64 " target=%" PRIx64 "\n",status,info.address,target);fail("actual policy guest execution");}CHECK(xxemul_get_x86_state(g->e,&s)==0,"read executing call");if(s.ip==g->ret)break;}
 CHECK(step<200000u,"guest callback returns");CHECK(s.gpr[XXEMUL_X86_RSP]==g->stack+(g->width==8u?8u:4u+count*4u),"real imported ABI balances SP");++g->checks;return s.gpr[XXEMUL_X86_RAX];
}
static uint64_t op(guest*g,const char*name,uint64_t*a,size_t n){return execute(g,api(g,name),a,n);}
static uint64_t load(guest*g,const char*name){uint64_t a[1]={text(g,0x100,name,0)};return execute(g,g->loader,a,1);}
static uint64_t proc(guest*g,uint64_t module,const char*name){uint64_t a[2]={module,text(g,0x200,name,0)};return execute(g,g->getproc,a,2);}
static uint64_t handle(guest*g,const char*name){uint64_t a[1]={text(g,0x300,name,0)};return op(g,"GetModuleHandleA",a,1);}
static void release(guest*g,uint64_t module){uint64_t a[1]={module};CHECK(op(g,"FreeLibrary",a,1)==1u,"release owned native module");}
static void initialize(guest*g,const char*path,const char*cwd,unsigned bits,int clear)
{
 xxemul_status status;xxemul_x86_state s;uint64_t a[1];char owned_name[48]="MSVCR_OWNED";
 const char*selected[]={owned_name,"OLEAUT32","oleaut32.dll","msvcr_missing.dll","msvcr_bad.dll","msvcr_wrong.dll","msvcr_fail.dll","msvcr_a.dll","msvcr_b.dll"};const char*invalid[]={"../outside.dll"};
 memset(g,0,sizeof(*g));g->width=bits/8u;g->cwd=cwd;g->e=xxemul_create_image_file(bits==32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,path,&status);CHECK(g->e!=NULL,"create owned process image");
 CHECK(xxemul_set_windows_native_dlls(g->e,selected,9u)==0,"set copied native selection");strcpy(owned_name,"kernel32.dll");
 CHECK(xxemul_set_windows_native_dlls(g->e,invalid,1u)==XXEMUL_STATUS_INVALID_ARGUMENT,"invalid replacement fails atomically");
 if(clear)CHECK(xxemul_set_windows_native_dlls(g->e,NULL,0)==0,"clear policy before process start");
 CHECK(xxemul_start_process(g->e,bits==32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,path,cwd,0,NULL)==0,"start configured process");
 CHECK(xxemul_set_windows_native_dlls(g->e,NULL,0)==XXEMUL_STATUS_INVALID_ARGUMENT,"late mutation rejected");
 CHECK(xxemul_get_x86_state(g->e,&s)==0,"initial process registers");g->stack=s.gpr[XXEMUL_X86_RSP]-0x1000;g->ret=xxemul_get_region_address(g->e)+0x1000;g->scratch=xxemul_get_region_address(g->e)+0x100000;discover_runtime(g);
 a[0]=text(g,0x100,"advapi32.dll",0);g->advapi=execute(g,g->loader,a,1u);CHECK(g->advapi!=0,"modeled unselected service retained");
}
static unsigned symbol_hooks, symbol_queries;
static void symbol_hook(void*ctx,uint64_t at,size_t n,int writing){(void)ctx;(void)at;(void)n;(void)writing;++symbol_hooks;}
static void symbol(guest*g,uint64_t at,const char*expected)
{
 const char*n=xxemul_symbol_qualified_name(g->e,at);++symbol_queries;char copied[160];
 if(!expected){if(n)fprintf(stderr,"NATIVE_SYMBOL unexpected query=%u addr=%" PRIx64 " value=%s\n",symbol_queries,at,n);CHECK(!n,"unmapped/nonexport/malformed reverse lookup is absent");return;}
 if(!n)fprintf(stderr,"NATIVE_SYMBOL absent addr=%" PRIx64 " expected=%s\n",at,expected);CHECK(n&&strlen(n)<sizeof(copied),"qualified native symbol exists and fits");strcpy(copied,n);if(strcmp(copied,expected))fprintf(stderr,"NATIVE_SYMBOL mismatch addr=%" PRIx64 " actual=%s expected=%s\n",at,copied,expected);CHECK(!strcmp(copied,expected),"qualified native selector is exact");
 n=xxemul_symbol_name(g->e,at);CHECK(n&&!strcmp(n,strchr(expected,'!')+1),"bare native selector agrees");
}
static void unchanged(guest*g,uint64_t at,const char*name)
{
 size_t n=xxemul_get_region_size(g->e);uint8_t*before=malloc(n),*after=malloc(n);xxemul_x86_state a,b;uint64_t sentinel[1]={0x315eu};(void)op(g,"SetLastError",sentinel,1);
 CHECK(before&&after,"allocate independent full backing snapshots");CHECK(xxemul_read_memory(g->e,xxemul_get_region_address(g->e),before,n)==0,"snapshot full guest backing");CHECK(xxemul_get_x86_state(g->e,&a)==0,"snapshot full CPU");{const unsigned nv[]={XXEMUL_X86_RBX,XXEMUL_X86_RBP,XXEMUL_X86_RSI,XXEMUL_X86_RDI,XXEMUL_X86_R12,XXEMUL_X86_R13,XXEMUL_X86_R14,XXEMUL_X86_R15};unsigned i,j;for(i=0;i<8u;++i)a.gpr[nv[i]]=(g->width==8u?UINT64_C(0x1234567800000000):UINT64_C(0x35000000))+i;for(i=0;i<16u;++i)for(j=0;j<16u;++j)a.xmm[i][j]=(uint8_t)(13u*i+j+1u);CHECK(xxemul_set_x86_state(g->e,&a)==0,"seed nonzero nonvolatile and XMM state");}symbol_hooks=0;CHECK(xxemul_set_memory_hook(g->e,symbol_hook,NULL)==0,"install read observer");symbol(g,at,name);CHECK(symbol_hooks==0,"metadata lookup invokes no guest memory hooks");CHECK(xxemul_set_memory_hook(g->e,NULL,NULL)==0,"remove observer");CHECK(xxemul_get_x86_state(g->e,&b)==0&&!memcmp(&a,&b,sizeof(a)),"symbolization preserves full CPU");CHECK(xxemul_read_memory(g->e,xxemul_get_region_address(g->e),after,n)==0&&!memcmp(before,after,n),"symbolization preserves all guest bytes including TEB error");CHECK(op(g,"GetLastError",NULL,0)==0x315eu,"reverse query preserves host and TEB LastError");free(before);free(after);
}
static void mutation(guest*g,uint64_t at,unsigned size,uint64_t value,uint64_t target,const char*expected)
{uint64_t old=get(g,at,size);put(g,at,size,value);symbol(g,target,expected);put(g,at,size,old);}
static void native_symbols(guest*g)
{
 uint64_t m=load(g,"native.dll"),v,ord,lit,a[2],oldbase,proxy;char copy[160];unsigned i;
 CHECK(m!=0,"actual native test DLL loads");v=proc(g,m,"Value");CHECK(v==m+0x1140u,"actual Value export address");
 unchanged(g,v,"native.dll!AliasValue");unchanged(g,m+0x3000u,"native.dll!state");symbol(g,v+1u,NULL);symbol(g,m+0x2170u,NULL);symbol(g,m+0x5fffu,NULL);
 a[0]=m;a[1]=24;ord=execute(g,g->getproc,a,2);lit=proc(g,m,"#24");CHECK(ord==m+0x1160u&&lit==m+0x1180u&&ord!=lit,"real numeric and literal hash-name distinct");symbol(g,ord,"native.dll!#24");symbol(g,lit,"native.dll!#25");CHECK(execute(g,ord,NULL,0)==11u&&execute(g,lit,NULL,0)==13u,"actual ordinal and literal functions execute");
 CHECK(proc(g,m,"AliasValue")==v&&proc(g,m,"Alpha")==v,"real named aliases share target");
 /* All modifications below are explicit owned metadata controls, never a protector repair. */
 mutation(g,m+0x3cu,4,UINT32_MAX,v,NULL);mutation(g,m+0x84u,2,g->width==8u?0x14cu:0x8664u,v,NULL);mutation(g,m+0x94u,2,0xffffu,v,NULL);mutation(g,m+0x86u,2,0u,v,NULL);mutation(g,m+0x86u,2,97u,v,NULL);mutation(g,m+0x98u+60u,4,0x100u,v,NULL);mutation(g,m+0x98u+56u,4,0x20001u,v,NULL);
 mutation(g,m+0x98u+56u,4,0x1100u,v,NULL);mutation(g,m+0x98u+(g->width==8u?112u:96u),4,0x2200u,v,NULL);
 mutation(g,m+0x2014u,4,65537u,v,NULL);mutation(g,m+0x201cu,4,0u,v,NULL);mutation(g,m+0x2020u,4,0u,v,NULL);mutation(g,m+0x2024u,4,0u,v,NULL);mutation(g,m+0x2018u,4,65537u,v,NULL);mutation(g,m+0x201cu,4,0x1ffffu,v,NULL);mutation(g,m+0x2020u,4,0x1ffffu,v,NULL);mutation(g,m+0x2024u,4,0x1ffffu,v,NULL);mutation(g,m+0x2090u,2,10u,v,NULL);
 {uint64_t name=get(g,m+0x2070u+5u*4u,4);mutation(g,m+name,1,'Z',v,"native.dll!Alpha");}
 mutation(g,m+0x2040u+3u*4u,4,0x3018u,m+0x3000u,NULL);mutation(g,m+0x2040u+3u*4u,4,0x3018u,m+0x3018u,"native.dll!state");
 /* Remove both named aliases and Value from the selected address: use its genuine biased ordinal. */
 {uint64_t slots[]={m+0x2090u+2u*2u,m+0x2090u+5u*2u,m+0x2090u+7u*2u};uint64_t old[3];for(i=0;i<3u;++i){old[i]=get(g,slots[i],2);put(g,slots[i],2,0);}symbol(g,v,"native.dll!#19");for(i=0;i<3u;++i)put(g,slots[i],2,old[i]);}
 /* A duplicate public alias pointing at another function is ambiguous. */
 {uint64_t old=get(g,m+0x2070u+7u*4u,4),alias=get(g,m+0x2070u+5u*4u,4),index=get(g,m+0x2090u+7u*2u,2);put(g,m+0x2070u+7u*4u,4,alias);put(g,m+0x2090u+7u*2u,2,0);symbol(g,v,NULL);put(g,m+0x2070u+7u*4u,4,old);put(g,m+0x2090u+7u*2u,2,index);}
 {uint64_t old=get(g,m+0x2070u,4);for(i=0u;i<96u;++i)put(g,m+0x1ffa0u+i,1,'x');put(g,m+0x2070u,4,0x1ffa0u);unchanged(g,v,NULL);put(g,m+0x2070u,4,old);}
 /* Long valid unrelated names do not poison short exports. */
 {uint64_t old=get(g,m+0x2070u+4u*4u,4);for(i=0u;i<4095u;++i)put(g,m+0x1e000u+i,1,'x');put(g,m+0x1efffu,1,0);put(g,m+0x2070u+4u*4u,4,0x1e000u);symbol(g,v,"native.dll!AliasValue");put(g,m+0x2070u+4u*4u,4,old);}
 {uint64_t saved[3],slots[]={m+0x2070u+2u*4u,m+0x2070u+5u*4u,m+0x2070u+7u*4u};for(i=0u;i<3u;++i){saved[i]=get(g,slots[i],4);put(g,slots[i],4,0x1e000u);}symbol(g,v,"native.dll!#19");put(g,m+0x1efffu,1,'x');put(g,m+0x1f000u,1,0);unchanged(g,v,NULL);put(g,m+0x1efffu,1,0);for(i=0u;i<3u;++i)put(g,slots[i],4,saved[i]);}
 /* All unrepresentable aliases fall back to a genuine ordinal, never a truncated name. */
 {uint64_t chars[3],at[3];unsigned k,c;for(k=0;k<3u;++k){at[k]=m+get(g,m+0x2070u+(k==0?2u:k==1?5u:7u)*4u,4);chars[k]=get(g,at[k],1);}for(c=0;c<4u;++c){for(k=0;k<3u;++k)put(g,at[k],1,c==0?0x1fu:c==1?0x80u:c==2?'!':'#');symbol(g,v,"native.dll!#19");}for(k=0;k<3u;++k)put(g,at[k],1,chars[k]);}
 /* More than4096 names and a global shared-string work limit are independently exercised. */
 {uint64_t oldn=get(g,m+0x2018u,4),oldp=get(g,m+0x2020u,4),oldo=get(g,m+0x2024u,4),alias=get(g,m+0x2070u+5u*4u,4);for(i=0;i<4097u;++i){put(g,m+0x7000u+i*4u,4,alias);put(g,m+0xc000u+i*2u,2,2);}put(g,m+0x2018u,4,4097u);put(g,m+0x2020u,4,0x7000u);put(g,m+0x2024u,4,0xc000u);symbol(g,v,"native.dll!AliasValue");for(i=0;i<4097u;++i)put(g,m+0x7000u+i*4u,4,0x1e000u);unchanged(g,v,NULL);put(g,m+0x2018u,4,oldn);put(g,m+0x2020u,4,oldp);put(g,m+0x2024u,4,oldo);}
 symbol(g,v,"native.dll!AliasValue");strcpy(copy,xxemul_symbol_qualified_name(g->e,v));oldbase=m;release(g,m);symbol(g,v,NULL);m=load(g,"native_alt.dll");CHECK(m==oldbase,"owned module slot/backing reuse exercised");symbol(g,m+0x1140u,"native_alt.dll!Other");CHECK(!strcmp(copy,"native.dll!AliasValue"),"caller-owned copy survives owner lifetime");release(g,m);symbol(g,v,NULL);
 m=load(g,"bad!native.dll");CHECK(m,"owned unrepresentable module name can load");symbol(g,m+0x1140u,NULL);release(g,m);
 proxy=load(g,"proxy.dll");CHECK(proxy,"actual forwarder source loads");CHECK(!handle(g,"msvcr_owned.dll"),"forward destination initially absent");unchanged(g,proxy+0x2140u,NULL);CHECK(!handle(g,"msvcr_owned.dll"),"reverse query does not load forward destination");v=proc(g,proxy,"Forwarded");CHECK(v&&execute(g,v,NULL,0)==7u,"actual forwarder destination executes");symbol(g,v,"msvcr_owned.dll!Value");release(g,proxy);symbol(g,v,NULL);
 proxy=load(g,"modelproxy.dll");CHECK(proxy,"modeled forwarder source loads");v=proc(g,proxy,"Forwarded");CHECK(v,"actual forwarder resolves modeled terminal");symbol(g,v,"kernel32.dll!GetCurrentProcessId");release(g,proxy);
}
static void adapter_symbols(const char*cwd,unsigned bits)
{
 unsigned engine;char path[2048];snprintf(path,sizeof(path),"%s/native_child.exe",cwd);
 for(engine=0u;engine<2u;++engine){xxdebugscript_target t={0};xxdebug*d=NULL;xxemul*e=NULL;xxemul_status es;xxdebugscript_launch_options o={0};unsigned entry=0,exited=0,event;uint64_t target=0,again=0,data=0;const char*n;
  if(!engine){e=xxemul_create_image_file(bits==32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,path,&es);CHECK(e&&xxdebugscript_target_from_xxemul(&t,e)==0,"direct borrowed adapter created");}
  else{CHECK(xxdebug_create(xxdebug_backend_emul(),NULL,&d)==0&&xxdebugscript_target_from_xxdebug(&t,d)==0,"debugger adapter created");}
  o.path=path;o.working_directory=cwd;o.format=bits==32?XXDEBUGSCRIPT_FORMAT_PE32:XXDEBUGSCRIPT_FORMAT_PE64;o.flags=XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY;CHECK(t.ops->launch(t.context,&o)==0,"actual owned adapter launch");
  for(event=0u;event<128u;++event){xxdebugscript_event ev;CHECK(t.ops->wait_event(t.context,&ev)==0,"wait owned adapter event");CHECK(ev.kind!=XXDEBUGSCRIPT_EVENT_EXCEPTION,"owned native consumer has no fault");
   if(ev.kind==XXDEBUGSCRIPT_EVENT_BREAKPOINT){uint64_t iat=0;size_t done=0;char saved[160];CHECK(!entry,"only actual entry breakpoint");entry=1;CHECK(t.ops->resolve_symbol(t.context,"native.dll","Value",&target)==0&&target,"actual native name resolves");n=t.ops->symbol_name(t.context,target);CHECK(n&&!strcmp(n,"native.dll!AliasValue"),"both adapters share exact real reverse symbol");strcpy(saved,n);CHECK(t.ops->resolve_symbol(t.context,"native.dll","AliasValue",&again)==0&&again==target,"qualified exact alias round trip");CHECK(t.ops->read_memory(t.context,(bits==32?UINT64_C(0x10000000):UINT64_C(0x180000000))+0x5040,&iat,bits/8u,&done)==0&&done==bits/8u&&iat==target,"fresh actual IAT owns exact native target");CHECK(t.ops->resolve_symbol(t.context,"native.dll","state",&data)==0&&data,"actual exported data resolves");n=t.ops->symbol_name(t.context,data);CHECK(n&&!strcmp(n,"native.dll!state")&&!strcmp(saved,"native.dll!AliasValue"),"borrowed names copied before next operation");}
   if(ev.kind==XXDEBUGSCRIPT_EVENT_EXITED){CHECK(entry&&ev.exit_code==8,"actual function plus exported-data consumer exits8 naturally");exited=1;break;}
   CHECK(ev.kind!=XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED&&t.ops->resume(t.context,0)==0,"resume actual noninteractive consumer");
  }
  CHECK(exited,"both adapters finish owned consumer");xxdebugscript_target_dispose(&t);xxdebug_destroy(d);xxemul_destroy(e);
 }
}
int main(int argc,char**argv)
{guest g;unsigned bits;if(argc!=4)return 2;bits=(unsigned)atoi(argv[3]);initialize(&g,argv[1],argv[2],bits,0);native_symbols(&g);xxemul_destroy(g.e);adapter_symbols(argv[2],bits);printf("Native reverse symbols bits=%u checks=%u PASS\n",bits,checks);return 0;}
