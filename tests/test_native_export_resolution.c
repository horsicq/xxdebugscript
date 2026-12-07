/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Borrowed owned call-harness prefix only; inherited fixture is unchanged. */
/* Owned helper prefix reused from the independently authored policy fixture. */
/* Owned API/adapter policy controls. No native DLL is executed by the host. */
#define main inherited_registry_main
#include "../../xxemul/tests/test_windows_registry_temp.c"
#undef main
#include <xxdebugscript/xxdebugscript_xxemul.h>
#include <xxdebugscript/xxdebugscript_xxdebug.h>
#include <xxdebug/xxdebug.h>
static unsigned checks;
static uint64_t execution_addresses[200000];
static size_t execution_count;
#define CHECK(c,m) do{REQUIRE(c,m);++checks;}while(0)
static uint64_t execute(guest*g,uint64_t target,const uint64_t*args,size_t count)
{
 xxemul_x86_state s;xxemul_step_info info;unsigned step;size_t i;
 CHECK(xxemul_get_x86_state(g->e,&s)==0,"read actual guest call");put(g,g->stack,g->width,g->ret);
 for(i=0u;i<count;++i){if(g->width==8u&&i<4u){const unsigned r[]={XXEMUL_X86_RCX,XXEMUL_X86_RDX,XXEMUL_X86_R8,XXEMUL_X86_R9};s.gpr[r[i]]=args[i];}else put(g,g->stack+(g->width==8u?40u+(i-4u)*8u:4u+i*4u),g->width,args[i]);}
 s.ip=target;s.gpr[XXEMUL_X86_RSP]=g->stack;CHECK(xxemul_set_x86_state(g->e,&s)==0,"set owned caller frame");
 for(step=0u;step<200000u;++step){xxemul_status status=xxemul_step(g->e,&info);CHECK(execution_count<sizeof(execution_addresses)/sizeof(execution_addresses[0]),"bounded independent guest execution record");execution_addresses[execution_count++]=info.address;if(status!=0){fprintf(stderr,"policy guest status%u ip=%" PRIx64 " target=%" PRIx64 "\n",status,info.address,target);fail("actual policy guest execution");}CHECK(xxemul_get_x86_state(g->e,&s)==0,"read executing call");if(s.ip==g->ret)break;}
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
 if(clear==2){const char*real[]={"MSVCR80","MSVCP80","MFC80"};CHECK(xxemul_set_windows_native_dlls(g->e,real,3u)==0,"explicit genuine native selection before imports");}
 else CHECK(xxemul_set_windows_native_dlls(g->e,selected,9u)==0,"set copied native selection");strcpy(owned_name,"kernel32.dll");
 CHECK(xxemul_set_windows_native_dlls(g->e,invalid,1u)==XXEMUL_STATUS_INVALID_ARGUMENT,"invalid replacement fails atomically");
 if(clear==1)CHECK(xxemul_set_windows_native_dlls(g->e,NULL,0)==0,"clear policy before process start");
 CHECK(xxemul_start_process(g->e,bits==32?XXEMUL_IMAGE_PE32:XXEMUL_IMAGE_PE64,path,cwd,0,NULL)==0,"start configured process");
 CHECK(xxemul_set_windows_native_dlls(g->e,NULL,0)==XXEMUL_STATUS_INVALID_ARGUMENT,"late mutation rejected");
 CHECK(xxemul_get_x86_state(g->e,&s)==0,"initial process registers");g->stack=s.gpr[XXEMUL_X86_RSP]-0x1000;g->ret=xxemul_get_region_address(g->e)+0x1000;g->scratch=xxemul_get_region_address(g->e)+0x100000;discover_runtime(g);
 {uint64_t memory[4]={0u,0x10000u,0x3000u,4u};g->scratch=op(g,"VirtualAlloc",memory,4u);CHECK(g->scratch,"call text lives in a real guest allocation outside future DLL mappings");}
 a[0]=text(g,0x100,"advapi32.dll",0);g->advapi=execute(g,g->loader,a,1u);CHECK(g->advapi!=0,"modeled unselected service retained");
}

static void expected_error(guest *g, uint64_t actual, uint32_t error, const char *message)
{
 CHECK(actual==0,message);CHECK(op(g,"GetLastError",NULL,0)==error,"failed native lookup reports exact profile error");
}

static void forward_resolution(guest *g)
{
 char long_name[233],boundary[4096];uint64_t m,v,a[2],old,dependency;
 memcpy(long_name,"Long_",5);memset(long_name+5,'x',227);long_name[232]=0;
 memcpy(boundary,"Boundary_",9);memset(boundary+9,'y',4095-9);boundary[4095]=0;
 m=load(g,"longnative.dll");CHECK(m,"owned long-name native DLL loads and DllMain returns");
 v=proc(g,m,long_name);CHECK(v==m+0x1140u,"long native name resolves");CHECK(execute(g,v,NULL,0)==7,"long native export executes real code");
 CHECK(proc(g,m,"GetState")==m+0x1100u&&execute(g,m+0x1100u,NULL,0)==1,"actual provider initialization occurs once");
 CHECK(proc(g,m,"ShortAfter")==v,"unrelated long names do not poison later short export");
 CHECK(proc(g,m,boundary)==v,"4095-byte full selector with final NUL resolves");
 a[0]=m;a[1]=19;CHECK(execute(g,g->getproc,a,2)==v,"real biased ordinal resolves independently of names");
 CHECK(proc(g,m,"#19")==m+0x1160u&&execute(g,m+0x1160u,NULL,0)==13,"literal hash name stays distinct from numeric ordinal");
 CHECK(proc(g,m,"state")==m+0x3000u,"exported data owns exact mapped RVA");
 expected_error(g,proc(g,m,"shortafter"),127u,"native export name comparison remains case sensitive");
 expected_error(g,proc(g,m,"NeverPresent"),127u,"missing native name fails without modeled fallback");
 old=get(g,m+0x6018u,4);put(g,m+0x6018u,4,65537u);expected_error(g,proc(g,m,"ShortAfter"),127u,"named count above bounded profile fails");
 a[0]=m;a[1]=19;CHECK(execute(g,g->getproc,a,2)==v,"numeric ordinal does not require optional name array");put(g,m+0x6018u,4,old);
 old=get(g,m+0x601cu,4);put(g,m+0x601cu,4,0x7ffffu);a[0]=m;a[1]=19;expected_error(g,execute(g,g->getproc,a,2),127u,"truncated EAT range fails safely");put(g,m+0x601cu,4,old);
 old=get(g,m+0x7000u,4);put(g,m+0x7000u,4,0x7ffffu);put(g,m+0x7ffffu,1,'X');expected_error(g,proc(g,m,"ShortAfter"),127u,"unterminated unrelated export string fails closed");put(g,m+0x7000u,4,old);
 old=get(g,m+0xc000u+3u*2u,2);put(g,m+0xc000u+3u*2u,2,65535u);expected_error(g,proc(g,m,"ShortAfter"),127u,"name ordinal index outside EAT fails");put(g,m+0xc000u+3u*2u,2,old);
 CHECK(proc(g,m,"ShortAfter")==v,"metadata failures do not damage subsequent lookup");
 old=get(g,m+0x98u+(g->width==8u?112u:96u),4);put(g,m+0x98u+(g->width==8u?112u:96u),4,0);expected_error(g,proc(g,m,"ShortAfter"),127u,"current export directory overrides cached admission fields");put(g,m+0x98u+(g->width==8u?112u:96u),4,old);
 old=get(g,m+0x98u+56u,4);put(g,m+0x98u+56u,4,0x1100u);expected_error(g,proc(g,m,"ShortAfter"),127u,"current smaller image bound rejects export metadata");put(g,m+0x98u+56u,4,old);
 release(g,m);CHECK(!handle(g,"longnative.dll"),"released native owner is absent");
 m=load(g,"manynative.dll");CHECK(m,"owned4097-name native DLL loads");v=proc(g,m,"ShortAfter");CHECK(v==m+0x1140u&&execute(g,v,NULL,0)==7,"4097th named export executes");a[0]=m;a[1]=19;CHECK(execute(g,g->getproc,a,2)==v,"ordinal works with more4096 named exports");
 {uint32_t saved[4097];unsigned i;CHECK(xxemul_write_memory(g->e,m+0x30000u,boundary,sizeof(boundary))==0,"owned bounded string-work input");for(i=0;i<4097u;++i){saved[i]=(uint32_t)get(g,m+0x7000u+i*4u,4);put(g,m+0x7000u+i*4u,4,0x30000u);}expected_error(g,proc(g,m,"ShortAfter"),127u,"finite shared-string work budget fails closed");a[0]=m;a[1]=19;CHECK(execute(g,g->getproc,a,2)==v,"ordinal bypasses unrelated string-work budget");for(i=0;i<4097u;++i)put(g,m+0x7000u+i*4u,4,saved[i]);CHECK(proc(g,m,"ShortAfter")==v,"budget exhaustion preserves metadata and later lookup");}release(g,m);
 m=load(g,"longforward.dll");CHECK(m&&!handle(g,"longnative.dll"),"forwarder provider does not eagerly load destination");v=proc(g,m,"Forwarded");CHECK(v&&execute(g,v,NULL,0)==7,"long forwarded selector reaches real terminal function");dependency=handle(g,"longnative.dll");CHECK(dependency&&v==dependency+0x1140u,"forwarded result owns actual terminal DLL");release(g,m);CHECK(!handle(g,"longnative.dll"),"forwarder dependency reference released");
 m=load(g,"badforward.dll");CHECK(m,"malformed-forwarder DLL loads before optional lookup");expected_error(g,proc(g,m,"Forwarded"),127u,"forwarder NUL outside directory is rejected");CHECK(!handle(g,"longnative.dll"),"malformed forwarder does not admit destination");release(g,m);
 m=load(g,"budgetforward.dll");CHECK(m,"shared-budget forwarder source loads");expected_error(g,proc(g,m,"Forwarded"),127u,"string-work budget is shared with forwarded named lookup");{const char next[]="longnative.#19";CHECK(xxemul_write_memory(g->e,m+0x18000u,next,sizeof(next))==0,"owned forward selector control");v=proc(g,m,"Forwarded");CHECK(v&&execute(g,v,NULL,0)==7,"same source budget still permits numeric terminal without name scan");}release(g,m);CHECK(!handle(g,"longnative.dll"),"budget-failed forward reference is released with source owner");
 m=load(g,"chain1.dll");CHECK(m,"eight-module forwarder chain loads first owner");v=proc(g,m,"Forwarded");CHECK(v&&execute(g,v,NULL,0)==7,"eight-module forward chain reaches terminal");release(g,m);CHECK(!handle(g,"longnative.dll")&&!handle(g,"chain7.dll"),"successful forward-chain references release");
 m=load(g,"chain0.dll");CHECK(m,"over-depth chain source loads");expected_error(g,proc(g,m,"Forwarded"),127u,"ninth-module forward chain fails boundedly");release(g,m);CHECK(!handle(g,"longnative.dll")&&!handle(g,"chain7.dll"),"failed over-depth chain references release with owner");
 m=load(g,"cyclea.dll");CHECK(m,"cycle source loads without resolving forwarder");expected_error(g,proc(g,m,"Forwarded"),127u,"real forwarder cycle fails boundedly");release(g,m);CHECK(!handle(g,"cyclea.dll")&&!handle(g,"cycleb.dll"),"cycle references release without leaking owner");
 m=load(g,"staticlong.dll");CHECK(m,"actual DLL dependency imports long native selector");v=proc(g,m,"Value");CHECK(v&&execute(g,v,NULL,0)==8,"DLL static IAT invokes correct provider and adds one");dependency=handle(g,"longnative.dll");CHECK(dependency&&get(g,m+0x5040u,g->width)==dependency+0x1140u,"real DLL IAT contains exact original export address");release(g,m);CHECK(!handle(g,"longnative.dll"),"static dependency ownership cleans up");
 CHECK(!load(g,"staticmissing.dll"),"missing static selector rejects importing DLL");CHECK(!handle(g,"staticmissing.dll")&&!handle(g,"longnative.dll"),"failed static resolution rolls back both modules");
}

static void genuine_queries(guest *g,const char *inventory)
{
 FILE *file=fopen(inventory,"r");char line[8192],module[64]="";uint64_t m=0,size=0;uint8_t *before=NULL,*after=NULL;size_t first=execution_count;unsigned queries=0;
 CHECK(file!=NULL,"open independent on-disk EAT inventory");
 while(fgets(line,sizeof(line),file)){
  char *kind=strtok(line,"\t\r\n"),*name=strtok(NULL,"\t\r\n"),*value=strtok(NULL,"\t\r\n");uint64_t a[3],actual,expected;CHECK(kind&&name&&value,"valid bounded independent query row");
  if(kind[0]=='M'){
   CHECK(!m&&strlen(name)<sizeof(module),"one genuine owner per read-only query process");strcpy(module,name);size=strtoull(value,NULL,0);a[0]=text(g,0x100,module,0);a[1]=0;a[2]=1;m=op(g,"LoadLibraryExA",a,3);CHECK(m&&size&&size<=0x1000000u,"map genuine DLL without resolving references");CHECK(g->scratch+0x10000u<=m||m+size<=g->scratch,"real text allocation and genuine module ranges are disjoint");before=malloc((size_t)size);after=malloc((size_t)size);CHECK(before&&after&&xxemul_read_memory(g->e,m,before,(size_t)size)==0,"snapshot full genuine mapped DLL before queries");
  }else{
   CHECK(m,"genuine module row precedes its selectors");expected=strtoull(value,NULL,0);if(kind[0]=='O'){a[0]=m;a[1]=strtoull(name,NULL,0);actual=execute(g,g->getproc,a,2);}else actual=proc(g,m,name);CHECK(actual==m+expected,"genuine selector equals independently parsed relocated EAT RVA");++queries;printf("GENUINE_QUERY %s %s %s RVA=%" PRIx64 "\n",module,kind,name,actual-m);
  }
 }
 fclose(file);CHECK(m&&queries>=3,"genuine direct-export cases actually ran");CHECK(xxemul_read_memory(g->e,m,after,(size_t)size)==0&&!memcmp(before,after,(size_t)size),"all genuine DLL bytes remain unchanged by export queries");
 {char path[2048];FILE *out;snprintf(path,sizeof(path),"%s/%s.mapped.bin",g->cwd,module);out=fopen(path,"wb");CHECK(out&&fwrite(after,1,(size_t)size,out)==size,"retain external full mapped-byte control");fclose(out);}
 expected_error(g,proc(g,m,"OwnedExportThatDoesNotExist_6195"),127u,"genuine unknown export does not create a modeled function");
 release(g,m);{size_t i;for(i=first;i<execution_count;++i)CHECK(execution_addresses[i]<m||execution_addresses[i]-m>=size,"zero genuine DLL instructions during load/query/unload");}
 CHECK(!handle(g,module),"read-only genuine mapping releases");printf("GENUINE_READ_ONLY %s queries=%u dll_instructions=0 mapped_bytes=%" PRIu64 " PASS\n",module,queries,size);free(before);free(after);
}

int main(int argc,char **argv)
{
 guest g;unsigned bits;if(argc!=4&&argc!=6)return 2;bits=(unsigned)atoi(argv[3]);initialize(&g,argv[1],argv[2],bits,argc==6?2:0);if(argc==6){CHECK(!strcmp(argv[4],"--genuine"),"explicit read-only genuine mode");genuine_queries(&g,argv[5]);}else forward_resolution(&g);xxemul_destroy(g.e);printf("Native forward exports bits=%u checks=%u PASS\n",bits,checks);return 0;
}
