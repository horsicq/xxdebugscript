/* Copyright (c) 2026 hors<horsicq@gmail.com> */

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
static void native_calls(guest*g)
{
 uint64_t module,target,ordinal,literal,a[2];size_t i;
 const char*negative[]={"msvcr_missing.dll","msvcr_bad.dll","msvcr_wrong.dll","msvcr_fail.dll","msvcr_a.dll"};const unsigned errors[]={126,193,193,1114,120};
 for(i=0u;i<5u;++i){CHECK(load(g,negative[i])==0u,"selected failure never falls back to modeled");CHECK(op(g,"GetLastError",NULL,0)==errors[i],"selected failure has exact error");CHECK(handle(g,negative[i])==0u,"failed selected module not retained");}
 CHECK(handle(g,"msvcr_b.dll")==0u,"recursive failure rolls back both native dependencies");
 module=load(g,"msvcr_owned.dll");CHECK(module!=0u,"valid native load works after rollbacks");CHECK(execute(g,proc(g,module,"GetState"),NULL,0)==1u,"real DllMain incremented state");target=proc(g,module,"Value");CHECK(target==module+0x1140u&&execute(g,target,NULL,0)==7u,"actual native export reads initialized DLL state");
 CHECK(proc(g,module,"value")==0u,"real export names remain case-sensitive");CHECK(proc(g,module,"Unknown")==0u,"unknown native export never synthesized");release(g,module);
 module=load(g,"oleaut32.dll");CHECK(module!=0u,"known modeled ordinal namespace can be explicitly native");a[0]=module;a[1]=8u;ordinal=execute(g,g->getproc,a,2);literal=proc(g,module,"#8");CHECK(ordinal==module+0x1100u&&execute(g,ordinal,NULL,0)==1u,"numeric ordinal uses actual EAT rather than modeled fixed metadata");CHECK(literal==module+0x1140u&&execute(g,literal,NULL,0)==7u,"literal hash-number name is distinct from numeric ordinal");release(g,module);
 module=load(g,"proxy.dll");CHECK(module!=0u,"unselected real forwarder source loads");target=proc(g,module,"Forwarded");CHECK(target!=0u&&execute(g,target,NULL,0)==7u,"forwarder reaches selected initialized native provider");release(g,module);CHECK(handle(g,"msvcr_owned.dll")==0u,"forwarder native dependency reference released");
 module=load(g,"proxyord.dll");CHECK(module!=0u,"ordinal forwarder source loads");target=proc(g,module,"Forwarded");CHECK(target&&execute(g,target,NULL,0)==1u,"forwarder numeric ordinal reaches actual selected EAT");release(g,module);CHECK(handle(g,"oleaut32.dll")==0u,"ordinal forwarder dependency reference released");
}
static void child(guest*g,unsigned expected)
{
 uint64_t a[10]={0},startup=g->scratch+0x1800,info=g->scratch+0x1900,process,thread;
 unsigned i;for(i=0u;i<(g->width==8u?104u:68u);++i)put(g,startup+i,1,0);put(g,startup,4,g->width==8u?104u:68u);
 a[0]=text(g,0x500,"child.exe",0);a[8]=startup;a[9]=info;CHECK(op(g,"CreateProcessA",a,10)==1u,"real guest child created with policy snapshot");process=get(g,info,g->width);thread=get(g,info+g->width,g->width);a[0]=process;a[1]=UINT32_MAX;CHECK(op(g,"WaitForSingleObject",a,2)==0u,"real configured child reaches exit");a[1]=g->scratch+0x1a00;CHECK(op(g,"GetExitCodeProcess",a,2)==1u&&get(g,a[1],4)==expected,"child native-required/default selection inherited before imports");a[0]=thread;CHECK(op(g,"CloseHandle",a,1)==1u,"close child thread");a[0]=process;CHECK(op(g,"CloseHandle",a,1)==1u,"close child process");CHECK(handle(g,"msvcr_owned.dll")==0u,"child loaded provider remains process-local");
}
static void run_adapter(xxdebugscript_target*t,const char*path,const char*cwd,unsigned bits,unsigned expected,int native,const char*provider,xxdebug*debugger,xxemul*borrowed)
{
 xxdebugscript_launch_options options={0};unsigned events,entry=0,exited=0;options.path=path;options.working_directory=cwd;options.format=bits==32?XXDEBUGSCRIPT_FORMAT_PE32:XXDEBUGSCRIPT_FORMAT_PE64;options.flags=XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY;
 CHECK(t->ops->launch(t->context,&options)==XXDEBUGSCRIPT_OK,"configured adapter launches");
 if(debugger)CHECK(xxdebug_set_windows_native_dlls(debugger,NULL,0)==XXDEBUG_E_STATE,"debugger rejects live mutation");
 if(borrowed)CHECK(xxemul_set_windows_native_dlls(borrowed,NULL,0)==XXEMUL_STATUS_INVALID_ARGUMENT,"borrowed live context rejects mutation");
 for(events=0u;events<128u;++events){xxdebugscript_event ev;CHECK(t->ops->wait_event(t->context,&ev)==XXDEBUGSCRIPT_OK,"wait actual adapter event");
  if(ev.kind==XXDEBUGSCRIPT_EVENT_EXCEPTION){fprintf(stderr,"adapter fault at%" PRIx64 "\n",ev.address);fail("owned policy target faulted");}
  if(ev.kind==XXDEBUGSCRIPT_EVENT_BREAKPOINT){uint64_t state_address=0,value=0,target=0;char qualified[160];const char*name;size_t done=0;
   CHECK(!entry&&ev.address==(bits==32?UINT64_C(0x10001000):UINT64_C(0x180001000)),"actual executable entry after DLL callbacks");entry=1;
   if(native){CHECK(t->ops->resolve_symbol(t->context,provider,"state",&state_address)==XXDEBUGSCRIPT_OK&&state_address,"actual owned exported data resolves");CHECK(t->ops->read_memory(t->context,state_address,&value,4,&done)==XXDEBUGSCRIPT_OK&&done==4&&value==1u,"real DllMain completed before entry");
    CHECK(t->ops->resolve_symbol(t->context,provider,"GetState",&target)==XXDEBUGSCRIPT_OK&&target,"qualified native function resolves");CHECK(target==state_address-0x3000u+0x1100u,"qualified function and data belong to exact owned DLL EAT layout");value=0;done=0;CHECK(t->ops->read_memory(t->context,state_address-0x3000u,&value,2,&done)==XXDEBUGSCRIPT_OK&&done==2&&value==0x5a4du,"actual provider has mapped PE header");
    name=t->ops->symbol_name(t->context,target);if(name){CHECK(strlen(name)<sizeof(qualified),"optional inverse symbol fits");strcpy(qualified,name);CHECK(strstr(qualified,"!GetState")!=NULL,"available inverse selector agrees");}else printf("LIMIT optional inverse symbol absent for real DLL; qualified lookup/EAT ownership verified\n");}
  }
  if(ev.kind==XXDEBUGSCRIPT_EVENT_EXITED){CHECK((unsigned)ev.exit_code==expected&&entry,"natural owned target exit and actual entry");exited=1;break;}
  CHECK(ev.kind!=XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED,"owned noninteractive target does not wait");CHECK(t->ops->resume(t->context,0)==XXDEBUGSCRIPT_OK,"resume actual target");
 }
 CHECK(exited,"adapter completes within event bound");
}
static void adapters(const char*cwd,unsigned bits)
{
 char path[2048],name[48]="MSVCR_OWNED";const char*selected[]={name,"oleaut32.dll"};const char*bad[]={"kernel32.dll"};unsigned n;xxdebugscript_target target={0};xxemul*e;xxemul_status status;xxemul_x86_state state;
 snprintf(path,sizeof(path),"%s/child.exe",cwd);e=xxemul_create_image_file(bits==32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,path,&status);CHECK(e!=NULL,"create borrowed native image");CHECK(xxemul_set_windows_native_dlls(e,selected,2)==0,"configure borrowed image before adapter");CHECK(xxdebugscript_target_from_xxemul(&target,e)==XXDEBUGSCRIPT_OK,"adapter borrows configured image");run_adapter(&target,path,cwd,bits,7,1,"msvcr_owned.dll",NULL,e);xxdebugscript_target_dispose(&target);CHECK(xxemul_get_x86_state(e,&state)==0,"borrowed emulator survives adapter disposal");xxemul_destroy(e);
 for(n=0u;n<3u;++n){xxdebug*d=NULL;strcpy(name,"MSVCR_OWNED");CHECK(xxdebug_create(xxdebug_backend_emul(),NULL,&d)==XXDEBUG_OK,"create debugger policy context");CHECK(xxdebug_set_windows_native_dlls(d,selected,2)==XXDEBUG_OK,"debugger deep-copies pre-start names");CHECK(xxdebug_set_windows_native_dlls(d,bad,1)==XXDEBUG_E_UNSUPPORTED,"debugger invalid replacement preserves selection");if(n==0u)CHECK(xxdebug_set_windows_native_dlls(d,NULL,0)==XXDEBUG_OK,"debugger clears policy pre-start");strcpy(name,"kernel32.dll");CHECK(xxdebugscript_target_from_xxdebug(&target,d)==XXDEBUGSCRIPT_OK,"wrap configured debugger");snprintf(path,sizeof(path),"%s/%s",cwd,n==2u?"ordinal.exe":"child.exe");run_adapter(&target,path,cwd,bits,n==0u?0u:n==2u?1u:7u,n!=0u,n==2u?"oleaut32.dll":"msvcr_owned.dll",d,NULL);xxdebugscript_target_dispose(&target);xxdebug_destroy(d);}
}
static void pure_validation(const char*path,unsigned bits)
{
 const char*good[]={"MSVCR_OWNED","msvcr_owned.dll"};const char*bad[]={"../escape.dll"};const char*blocked[]={"Kernel32"};const char*many[17];char maximum[48],overlong[49];const char*length_name[1];xxemul*e;xxemul_status status;unsigned i;xxemul_step_info info;
 for(i=0u;i<17u;++i)many[i]="x.dll";
 CHECK(xxemul_validate_windows_native_dlls(NULL,0)==0,"empty policy validates");CHECK(xxemul_validate_windows_native_dlls(NULL,1)==XXEMUL_STATUS_INVALID_ARGUMENT,"missing list rejected");CHECK(xxemul_validate_windows_native_dlls(many,17)==XXEMUL_STATUS_INVALID_ARGUMENT,"name count bounded");CHECK(xxemul_validate_windows_native_dlls(bad,1)==XXEMUL_STATUS_INVALID_ARGUMENT,"paths rejected");CHECK(xxemul_validate_windows_native_dlls(blocked,1)==XXEMUL_STATUS_UNSUPPORTED_IMAGE,"bootstrap module protected");CHECK(xxemul_validate_windows_native_dlls(good,2)==0,"case/extension aliases validate");
 CHECK(xxemul_validate_windows_native_dlls(many,16)==0,"maximum input count remains accepted");memset(maximum,'a',43);memcpy(maximum+43,".dll",5);length_name[0]=maximum;CHECK(xxemul_validate_windows_native_dlls(length_name,1)==0,"47-byte canonical basename fits");memset(overlong,'a',44);memcpy(overlong+44,".dll",5);length_name[0]=overlong;CHECK(xxemul_validate_windows_native_dlls(length_name,1)==XXEMUL_STATUS_INVALID_ARGUMENT,"48-byte canonical basename rejected");
 e=xxemul_create_image_file(bits==32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,path,&status);CHECK(e!=NULL,"create step-before-start control");(void)xxemul_step(e,&info);CHECK(xxemul_set_windows_native_dlls(e,good,2)==XXEMUL_STATUS_INVALID_ARGUMENT,"instruction attempt locks policy before process start");xxemul_destroy(e);
}
int main(int argc,char**argv)
{
 guest g;unsigned bits;if(argc!=4)return 2;bits=(unsigned)atoi(argv[3]);pure_validation(argv[1],bits);initialize(&g,argv[1],argv[2],bits,0);native_calls(&g);child(&g,7);xxemul_destroy(g.e);initialize(&g,argv[1],argv[2],bits,1);child(&g,0);xxemul_destroy(g.e);adapters(argv[2],bits);printf("Native DLL policy bits=%u checks=%u PASS\n",bits,checks);return 0;
}
