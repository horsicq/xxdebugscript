/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Rebuild relocated ET_DYN memory through the public script API, then reload
 * the resulting library at a different bias and execute its initializers. */
#include <xxdebugscript/xxdebugscript.h>
#include <xxemul/xxemul.h>
#include <xxemul/xxemul_elf.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint8_t memory[0x9000]; unsigned width,rela,phase,terminated,destroyed,machine,thumb,big; size_t chunk; uint64_t bias; } target;
static unsigned checks,failures;
#define CHECK(c) do{++checks;if(!(c)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#c);++failures;}}while(0)
static uint64_t get(const uint8_t*p,unsigned n){uint64_t v=0;unsigned i;for(i=0;i<n;i++)v|=(uint64_t)p[i]<<(i*8u);return v;}
static void put(uint8_t*p,unsigned n,uint64_t v){unsigned i;for(i=0;i<n;i++)p[i]=(uint8_t)(v>>(i*8u));}
static uint64_t target_get(const target*m,const uint8_t*p,unsigned n){uint64_t v=0;unsigned i;if(!m->big)return get(p,n);for(i=0;i<n;++i)v=(v<<8u)|p[i];return v;}
static void target_put(const target*m,uint8_t*p,unsigned n,uint64_t v){unsigned i;for(i=0;i<n;++i)p[i]=(uint8_t)(v>>((m->big?n-1u-i:i)*8u));}
static uint8_t*ph(target*m,unsigned i){return m->memory+0x2000+(m->width==8?64:52)+i*(m->width==8?56:32);}
static void program(target*m,unsigned i,unsigned type,uint64_t off,uint64_t addr,uint64_t files,uint64_t mem,unsigned flags)
{uint8_t*p=ph(m,i);put(p,4,type);if(m->width==8){put(p+4,4,flags);put(p+8,8,off);put(p+16,8,addr);put(p+24,8,addr);put(p+32,8,files);put(p+40,8,mem);put(p+48,8,0x1000);}else{put(p+4,4,off);put(p+8,4,addr);put(p+12,4,addr);put(p+16,4,files);put(p+20,4,mem);put(p+24,4,flags);put(p+28,4,0x1000);}}
static uint8_t*tag(target*m,uint64_t key){unsigned i;for(i=0;i<64;i++){uint8_t*p=m->memory+0x8100+i*m->width*2u;uint64_t t=target_get(m,p,m->width);if(t==key)return p;if(!t)break;}return NULL;}
static void initialize(target*m,unsigned width,int rela)
{
 uint8_t*h,*p;unsigned i;uint64_t tags[]={4,5,6,10,11,12,25,27,0,0,0,0};uint64_t vals[]={0x8300,0x83a0,0x8340,13,0,0x5000,0x8000,0,0x83c0,0,0,0};
 memset(m,0,sizeof(*m));m->width=width;m->rela=(unsigned)rela;m->machine=width==8?62u:3u;m->bias=width==8?UINT64_C(0x180000000):UINT64_C(0x10000000);h=m->memory+0x2000;
 memcpy(h,"\177ELF",4);h[4]=width==8?2:1;h[5]=h[6]=1;put(h+16,2,3);put(h+18,2,width==8?62:3);put(h+20,4,1);put(h+(width==8?32:28),width,width==8?64:52);
 put(h+(width==8?40:32),width,0xf000);put(h+(width==8?52:40),2,width==8?64:52);put(h+(width==8?54:42),2,width==8?56:32);put(h+(width==8?56:44),2,4);put(h+(width==8?58:46),2,width==8?64:40);put(h+(width==8?60:48),2,4);
 program(m,0,1,0,0x2000,0x800,0x800,4);program(m,1,1,0x1000,0x5000,0x100,0x100,5);program(m,2,1,0x2000,0x8000,0x500,0x800,6);program(m,3,2,0x2100,0x8100,12*width*2u,12*width*2u,6);
 if(width==8){m->memory[0x5000]=0xff;m->memory[0x5001]=5;put(m->memory+0x5002,4,0x8020-0x5006);m->memory[0x5006]=0xc3;m->memory[0x5020]=0x83;m->memory[0x5021]=5;put(m->memory+0x5022,4,0x8020-0x5027);m->memory[0x5026]=2;m->memory[0x5027]=0xc3;}
 else for(i=0;i<2;i++){unsigned a=0x5000+i*0x20;memcpy(m->memory+a,"\xe8\0\0\0\0\x58",6);m->memory[a+6]=i?0x83:0xff;m->memory[a+7]=0x80;put(m->memory+a+8,4,0x8020-(a+5));m->memory[a+12]=i?2:0xc3;if(i)m->memory[a+13]=0xc3;}
 m->memory[0x5040]=0xb8;put(m->memory+0x5041,4,7);m->memory[0x5045]=0xc3;put(m->memory+0x8020,4,0x11223344);
 put(m->memory+0x8000,width,m->bias+0x5020);put(m->memory+0x8010,width,m->bias+0x8020);
 tags[8]=rela?7:17;tags[9]=rela?8:18;tags[10]=rela?9:19;vals[4]=width==8?24:16;vals[7]=width;vals[9]=2u*width*(rela?3u:2u);vals[10]=width*(rela?3u:2u);
 for(i=0;i<12;i++){put(m->memory+0x8100+i*width*2u,width,tags[i]);put(m->memory+0x8100+i*width*2u+width,width,vals[i]);}
 put(m->memory+0x8300,4,1);put(m->memory+0x8304,4,3);put(m->memory+0x8308,4,1);put(m->memory+0x8310,4,2);
 memcpy(m->memory+0x83a0,"\0Value\0state",13);
 for(i=1;i<=2;i++){p=m->memory+0x8340+i*(width==8?24:16);put(p,4,i==1?1:7);if(width==8){p[4]=i==1?0x12:0x11;put(p+6,2,i);put(p+8,8,i==1?0x5040:0x8020);put(p+16,8,i==1?6:4);}else{put(p+4,4,i==1?0x5040:0x8020);put(p+8,4,i==1?6:4);p[12]=i==1?0x12:0x11;put(p+14,2,i);}}
 for(i=0;i<2;i++){p=m->memory+0x83c0+i*width*(rela?3u:2u);put(p,width,i?0x8010:0x8000);put(p+width,width,8);if(rela)put(p+2*width,width,i?0x8020:0x5020);}
}

static uint64_t function_address(const target *m, uint64_t address, unsigned flag)
{
    return address | ((m->machine == 40u && (m->thumb & flag)) ? 1u : 0u);
}

static xxdebugscript_mode target_mode(const target *m)
{
    if (m->machine == 8u) return m->big ? XXDEBUGSCRIPT_MODE_MIPS32_BE : XXDEBUGSCRIPT_MODE_MIPS32;
    if (m->machine == 183u) return XXDEBUGSCRIPT_MODE_ARM64;
    if (m->machine == 40u) return (m->thumb & 1u) ? XXDEBUGSCRIPT_MODE_ARM_T32 : XXDEBUGSCRIPT_MODE_ARM_A32;
    return m->width == 8u ? XXDEBUGSCRIPT_MODE_X86_64 : XXDEBUGSCRIPT_MODE_X86_32;
}

/* Each constructor actually adds to the same guest data word. ARM uses an
 * in-code relative literal; AArch64 uses ADR. Thumb variants keep bit zero
 * in ELF function/initializer addresses and return through BX LR. */
static void initialize_arm(target *m, unsigned machine, int rela, unsigned thumb)
{
    unsigned width = machine == 183u ? 8u : 4u, i;
    uint8_t *symbol;
    initialize(m, width, rela);
    m->machine = machine;
    m->thumb = thumb;
    put(m->memory + 0x2012, 2, machine);
    if (machine == 40u) put(m->memory + 0x2024, 4, 0x05000200u); /* EABI5, soft float. */
    memset(m->memory + 0x5000, 0, 0x100);
    for (i = 0; i < 2u; ++i) {
        unsigned at = 0x5000u + i * 0x20u;
        if (machine == 183u) {
            unsigned displacement = 0x8020u - at;
            put(m->memory + at, 4, 0x10000001u | ((displacement & 3u) << 29) | ((displacement >> 2) << 5)); /* ADR x1,state */
            put(m->memory + at + 4, 4, 0xb9400020u); /* LDR w0,[x1] */
            put(m->memory + at + 8, 4, 0x11000000u | ((i + 1u) << 10)); /* ADD w0,w0,#1/#2 */
            put(m->memory + at + 12, 4, 0xb9000020u); /* STR w0,[x1] */
            put(m->memory + at + 16, 4, 0xd65f03c0u); /* RET */
        } else if (thumb & (1u << i)) {
            put(m->memory + at, 2, 0x4904u); /* LDR r1,[pc,#0x10] */
            put(m->memory + at + 2, 2, 0x4479u); /* ADD r1,pc */
            put(m->memory + at + 4, 2, 0x6808u); /* LDR r0,[r1] */
            put(m->memory + at + 6, 2, 0x3000u | (i + 1u));
            put(m->memory + at + 8, 2, 0x6008u); /* STR r0,[r1] */
            put(m->memory + at + 10, 2, 0x4770u); /* BX lr */
            put(m->memory + at + 20, 4, 0x8020u - (at + 6u));
        } else {
            put(m->memory + at, 4, 0xe59f1010u); /* LDR r1,[pc,#0x10] */
            put(m->memory + at + 4, 4, 0xe08f1001u); /* ADD r1,pc,r1 */
            put(m->memory + at + 8, 4, 0xe5910000u); /* LDR r0,[r1] */
            put(m->memory + at + 12, 4, 0xe2800000u | (i + 1u));
            put(m->memory + at + 16, 4, 0xe5810000u); /* STR r0,[r1] */
            put(m->memory + at + 20, 4, 0xe12fff1eu); /* BX lr */
            put(m->memory + at + 24, 4, 0x8020u - (at + 12u));
        }
    }
    if (machine == 183u) {
        put(m->memory + 0x5040, 4, 0x528000e0u); put(m->memory + 0x5044, 4, 0xd65f03c0u);
    } else if (thumb & 4u) {
        put(m->memory + 0x5040, 2, 0x2007u); put(m->memory + 0x5042, 2, 0x4770u);
    } else {
        put(m->memory + 0x5040, 4, 0xe3a00007u); put(m->memory + 0x5044, 4, 0xe12fff1eu);
    }
    put(tag(m, 12) + width, width, function_address(m, 0x5000, 1u));
    put(m->memory + 0x8000, width, m->bias + function_address(m, 0x5020, 2u));
    put(m->memory + 0x83c0 + width, width, machine == 183u ? 1027u : 23u);
    put(m->memory + 0x83c0 + width * (rela ? 3u : 2u) + width, width, machine == 183u ? 1027u : 23u);
    if (rela) put(m->memory + 0x83c0 + 2u * width, width, function_address(m, 0x5020, 2u));
    symbol = m->memory + 0x8340 + (width == 8u ? 24u : 16u);
    put(symbol + (width == 8u ? 8u : 4u), width, function_address(m, 0x5040, 4u));
}

static void mips_program(target *m, unsigned index, unsigned type, uint32_t offset,
                         uint32_t address, uint32_t files, uint32_t memory, unsigned flags)
{
    uint8_t *p; unsigned i;
    program(m,index,type,offset,address,files,memory,flags);
    p=ph(m,index);
    if(m->big)for(i=0;i<8u;++i){uint64_t value=get(p+i*4u,4);target_put(m,p+i*4u,4,value);}
}

/* Real o32 PIC code derives GP from T9, consumes a relocated local GOT entry,
 * and stores the constructor's result in JR RA's delay slot. */
static void initialize_mips(target *m, int big, int rela, int global_got)
{
    uint8_t *h,*symbol; unsigned i,j;
    uint32_t keys[]={4,5,6,10,11,12,25,27,0,0,0,3,0x7000000a,0x70000011,0x70000013,
                     0x70000001,0x70000005,0x70000006,0x70000012,0};
    uint32_t values[]={0x8300,0x83a0,0x8340,13,16,0x5000,0x8000,4,0x83c0,0,0,0x8200,5,3,3,1,2,0,18,0};
    memset(m,0,sizeof(*m));m->width=4;m->machine=8;m->big=(unsigned)big;m->rela=(unsigned)rela;m->bias=0x10000000u;
    h=m->memory+0x2000;memcpy(h,"\177ELF",4);h[4]=1;h[5]=big?2:1;h[6]=1;
    target_put(m,h+16,2,3);target_put(m,h+18,2,8);target_put(m,h+20,4,1);
    target_put(m,h+28,4,52);target_put(m,h+32,4,0xf000);target_put(m,h+36,4,0x70001007u);
    target_put(m,h+40,2,52);target_put(m,h+42,2,32);target_put(m,h+44,2,4);
    target_put(m,h+46,2,40);target_put(m,h+48,2,4);
    mips_program(m,0,1,0,0x2000,0x800,0x800,4);
    mips_program(m,1,1,0x1000,0x5000,0x100,0x100,5);
    mips_program(m,2,1,0x2000,0x8000,0x500,0x800,6);
    mips_program(m,3,2,0x2100,0x8100,sizeof(keys)*2u,sizeof(keys)*2u,6);
    for(i=0;i<2u;++i){
        uint32_t at=0x5000u+i*0x20u,delta=0x101f0u-at;
        uint32_t code[]={0x3c1c0000u|((delta+0x8000u)>>16),0x279c0000u|(delta&0xffffu),
                         0x0399e021u,0x8f888018u,0x8d020000u,0x24420000u|(i+1u),0x03e00008u,0xad020000u};
        for(j=0;j<8u;++j)target_put(m,m->memory+at+j*4u,4,code[j]);
    }
    target_put(m,m->memory+0x5040,4,0x03e00008u);
    target_put(m,m->memory+0x5044,4,0x24020007u); /* Return 7 in the delay slot. */
    target_put(m,m->memory+0x8000,4,m->bias+0x5020);target_put(m,m->memory+0x8010,4,m->bias+0x8020);
    target_put(m,m->memory+0x8020,4,0x11223344);
    target_put(m,m->memory+0x8200,4,0x13579bdf);target_put(m,m->memory+0x8204,4,0x80000000);
    target_put(m,m->memory+0x8208,4,m->bias+0x8020);target_put(m,m->memory+0x820c,4,m->bias+0x5040);
    target_put(m,m->memory+0x8210,4,m->bias); /* A zero local addend still receives bias. */
    if(global_got){values[14]=1;target_put(m,m->memory+0x8214,4,m->bias+0x5040);target_put(m,m->memory+0x8218,4,m->bias+0x8020);}
    keys[8]=rela?7:17;keys[9]=rela?8:18;keys[10]=rela?9:19;values[9]=3u*(rela?12u:8u);values[10]=rela?12u:8u;
    for(i=0;i<sizeof(keys)/sizeof(keys[0]);++i){target_put(m,m->memory+0x8100+i*8u,4,keys[i]);target_put(m,m->memory+0x8104+i*8u,4,values[i]);}
    {const uint32_t hash[]={1,3,1,0,2,0};for(i=0;i<6u;++i)target_put(m,m->memory+0x8300+i*4u,4,hash[i]);}
    memcpy(m->memory+0x83a0,"\0Value\0state",13);
    for(i=1;i<=2u;++i){symbol=m->memory+0x8340+i*16u;target_put(m,symbol,4,i==1u?1:7);target_put(m,symbol+4,4,i==1u?0x5040:0x8020);target_put(m,symbol+8,4,i==1u?8:4);symbol[12]=i==1u?0x12:0x11;target_put(m,symbol+14,2,i);}
    for(i=1;i<3u;++i){uint8_t *record=m->memory+0x83c0+i*(rela?12u:8u);target_put(m,record,4,i==1u?0x8000:0x8010);target_put(m,record+4,4,3);if(rela)target_put(m,record+8,4,i==1u?0x5020:0x8020);}
}
static void destroy(void*c){++((target*)c)->destroyed;}
static xxdebugscript_status launch(void*c,const xxdebugscript_launch_options*o){target*m=c;if(!o||!o->path||m->phase)return XXDEBUGSCRIPT_E_STATE;m->phase=1;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status wait_event(void*c,xxdebugscript_event*e){target*m=c;memset(e,0,sizeof(*e));if(m->phase==1){e->kind=XXDEBUGSCRIPT_EVENT_CREATED;e->image_base=m->bias+0x2000;e->entry=m->bias+0x5000;e->mode=target_mode(m);}else if(m->phase==2){e->kind=XXDEBUGSCRIPT_EVENT_BREAKPOINT;e->address=m->bias+0x5000;e->breakpoint_id=1;}else if(m->phase==3)e->kind=XXDEBUGSCRIPT_EVENT_EXITED;else return XXDEBUGSCRIPT_E_STATE;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status resume(void*c,int step){target*m=c;(void)step;m->phase=2;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status terminate(void*c,int code){target*m=c;(void)code;m->phase=3;++m->terminated;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status read_memory(void*c,uint64_t a,void*b,size_t n,size_t*d){target*m=c;*d=0;if(a<m->bias||a-m->bias>=sizeof(m->memory))return XXDEBUGSCRIPT_E_ACCESS;if(n>sizeof(m->memory)-(size_t)(a-m->bias))n=sizeof(m->memory)-(size_t)(a-m->bias);if(m->chunk&&n>m->chunk)n=m->chunk;memcpy(b,m->memory+(size_t)(a-m->bias),n);*d=n;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status mode(void*c,xxdebugscript_mode*m){*m=target_mode((target*)c);return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status registers(void*c,xxdebugscript_registers*r){target*m=c;memset(r,0,sizeof(*r));mode(c,&r->mode);r->ip=r->pc=m->bias+0x5000;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status bp(void*c,xxdebugscript_bp_type t,uint64_t a,uint32_t n,uint32_t*id){target*m=c;if(t!=XXDEBUGSCRIPT_BP_SOFTWARE||a!=m->bias+0x5000||n!=1)return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;*id=1;return XXDEBUGSCRIPT_OK;}
static xxdebugscript_status remove_bp(void*c,uint32_t id){(void)c;return id==1?XXDEBUGSCRIPT_OK:XXDEBUGSCRIPT_E_NOT_FOUND;}
static xxdebugscript_status write_memory(void*c,uint64_t a,const void*b,size_t n,size_t*d){(void)c;(void)a;(void)b;(void)n;*d=0;return XXDEBUGSCRIPT_E_UNSUPPORTED;}
static xxdebugscript_status set_registers(void*c,const xxdebugscript_registers*r){(void)c;(void)r;return XXDEBUGSCRIPT_E_UNSUPPORTED;}
static const xxdebugscript_target_ops ops={.abi_version=XXDEBUGSCRIPT_TARGET_ABI,.destroy=destroy,.launch=launch,.wait_event=wait_event,.resume=resume,.terminate=terminate,.read_memory=read_memory,.write_memory=write_memory,.get_registers=registers,.set_registers=set_registers,.get_mode=mode,.set_breakpoint=bp,.remove_breakpoint=remove_bp};
static xxemul_status load_word(xxemul*e,uint64_t address,unsigned width,uint64_t*value){uint8_t b[8];xxemul_status status=xxemul_read_memory(e,address,b,width);unsigned i;*value=0;if(status==0){if(xxemul_get_mode(e)==XXEMUL_MODE_MIPS32_BE)for(i=0;i<width;++i)*value=(*value<<8u)|b[i];else *value=get(b,width);}return status;}
static xxemul_status store_word(xxemul*e,uint64_t address,unsigned width,uint64_t value){uint8_t b[8];put(b,width,value);return xxemul_write_memory(e,address,b,width);}
static void call(xxemul*e,const xxemul_elf_shared_info*info,uint64_t address,unsigned width,uint32_t expected)
{
 if(info->arch==XXEMUL_ARCH_MIPS){
  xxemul_mips_state state;xxemul_step_info step;uint64_t done=info->auxiliary_address;unsigned i;
  uint32_t sp=(uint32_t)((info->stack_address+info->stack_size)&~UINT64_C(15))-16u;
  CHECK(xxemul_get_mips_state(e,&state)==0);state.pc=(uint32_t)address;state.gpr[25]=(uint32_t)address;state.gpr[28]=0;state.gpr[29]=sp;state.gpr[31]=(uint32_t)done;
  CHECK(xxemul_set_mips_state(e,&state)==0);
  for(i=0;i<64u;++i){xxemul_status status=xxemul_step(e,&step);if(status)fprintf(stderr,"MIPS call status%u at%"PRIx64"\n",status,step.address);CHECK(status==0);if(status)break;CHECK(xxemul_get_mips_state(e,&state)==0);if(state.pc==done)break;}
  CHECK(i<64u&&state.pc==done&&state.gpr[29]==sp);
  if(expected!=UINT32_MAX)CHECK(state.gpr[2]==expected);else CHECK(state.gpr[28]==info->load_bias+0x101f0u);
  return;
 }
 if(info->arch==XXEMUL_ARCH_ARM){
  xxemul_arm_state state;xxemul_step_info step;uint64_t done=info->auxiliary_address;unsigned i;
  CHECK(xxemul_get_arm_state(e,&state)==0);state.sp=(info->stack_address+info->stack_size)&~UINT64_C(15);
  if(info->machine==183u){state.pc=address;state.gpr[30]=done;}
  else{
   uint8_t branch[4];put(branch,4,0xe12fff1cu);CHECK(xxemul_write_memory(e,done+0x40u,branch,4)==0);
   state.pc=done+0x40u;state.gpr[12]=address;state.gpr[14]=done;
  }
  CHECK(xxemul_set_arm_state(e,&state)==0);
  for(i=0;i<64;i++){xxemul_status status=xxemul_step(e,&step);if(status)fprintf(stderr,"ARM%u call status%u at%"PRIx64"\n",info->machine,status,step.address);CHECK(status==0);if(status)break;CHECK(xxemul_get_arm_state(e,&state)==0);if(state.pc==done)break;}
  CHECK(i<64&&state.pc==done);CHECK(state.sp==((info->stack_address+info->stack_size)&~UINT64_C(15)));
  if(expected!=UINT32_MAX)CHECK((uint32_t)state.gpr[0]==expected);
  return;
 }
 xxemul_x86_state state;xxemul_step_info step;uint64_t done=info->auxiliary_address,sp=(info->stack_address+info->stack_size)&~UINT64_C(15);unsigned i;
 CHECK(xxemul_get_x86_state(e,&state)==0);sp-=width==8?8:4;CHECK(store_word(e,sp,(uint8_t)width,done)==0);state.ip=address;state.gpr[XXEMUL_X86_RSP]=sp;CHECK(xxemul_set_x86_state(e,&state)==0);
 for(i=0;i<64;i++){CHECK(xxemul_step(e,&step)==0);CHECK(xxemul_get_x86_state(e,&state)==0);if(state.ip==done)break;}
 CHECK(i<64);if(expected!=UINT32_MAX)CHECK((uint32_t)state.gpr[XXEMUL_X86_RAX]==expected);
}
static void verify(target*m,const char*path)
{
 FILE*f=fopen(path,"rb");uint8_t*b;long size;xxemul_elf_shared_config config={0};xxemul_elf_result result;xxemul_elf_shared*module;const xxemul_elf_shared_info*info;xxemul*e;uint64_t v,address;unsigned i;
 CHECK(f!=NULL);if(!f)return;CHECK(fseek(f,0,SEEK_END)==0);size=ftell(f);rewind(f);CHECK(size==0x2500);if(size<=0){fclose(f);return;}b=malloc((size_t)size);CHECK(b!=NULL);if(!b){fclose(f);return;}CHECK(fread(b,1,(size_t)size,f)==(size_t)size);fclose(f);
 CHECK(target_get(m,b+16,2)==3&&target_get(m,b+24,m->width)==0);CHECK(!memcmp(b+(m->width==8?64:52),m->memory+0x2000+(m->width==8?64:52),4*(m->width==8?56:32)));CHECK(target_get(m,b+0x2000,m->width)==function_address(m,0x5020,2u)&&target_get(m,b+0x2010,m->width)==0x8020);
 if(m->machine==8u){
  CHECK(!memcmp(b+0x2100,m->memory+0x8100,0x100));CHECK(!memcmp(b+0x2300,m->memory+0x8300,0x100));
  CHECK(target_get(m,b+0x2200,4)==0x13579bdfu);
  CHECK(target_get(m,b+0x2204,4)==((target_get(m,m->memory+0x8204,4)&0x80000000u)?0x80000000u:0x8100u));
  CHECK(target_get(m,b+0x2208,4)==0x8020u&&target_get(m,b+0x220c,4)==0x5040u&&target_get(m,b+0x2210,4)==0u);
  if(target_get(m,tag(m,0x70000013u)+4,4)==1u)CHECK(target_get(m,b+0x2214,4)==0x5040u&&target_get(m,b+0x2218,4)==0x8020u);
 }else CHECK(!memcmp(b+0x2100,m->memory+0x8100,0x300));
 CHECK(target_get(m,b+(m->width==8?40:32),m->width)==0);
 config.load_bias=m->width==8?UINT64_C(0x190000000):UINT64_C(0x30000000);module=xxemul_elf_shared_create(b,(size_t)size,&config,&result);if(!module)fprintf(stderr,"fresh shared load: %s\n",result.diagnostic);CHECK(module!=NULL);free(b);if(!module)return;info=xxemul_elf_shared_get_info(module);e=xxemul_elf_shared_emulator(module);
 CHECK(info->load_bias==config.load_bias&&info->image_address==config.load_bias+0x2000);CHECK(xxemul_elf_shared_find_export(module,"state",&address)==0&&address==config.load_bias+0x8020);CHECK(load_word(e,address,4,&v)==0&&v==0x11223344);CHECK(load_word(e,config.load_bias+0x8010,(uint8_t)m->width,&v)==0&&v==address);
 if(m->machine==8u){
  CHECK(load_word(e,config.load_bias+0x8200,4,&v)==0&&v==0x13579bdfu);
  CHECK(load_word(e,config.load_bias+0x8204,4,&v)==0&&v==((target_get(m,m->memory+0x8204,4)&0x80000000u)?0x80000000u:config.load_bias+0x8100u));
  CHECK(load_word(e,config.load_bias+0x8208,4,&v)==0&&v==address);
  CHECK(load_word(e,config.load_bias+0x820c,4,&v)==0&&v==config.load_bias+0x5040u);
  CHECK(load_word(e,config.load_bias+0x8210,4,&v)==0&&v==config.load_bias);
  if(target_get(m,tag(m,0x70000013u)+4,4)==1u){CHECK(load_word(e,config.load_bias+0x8214,4,&v)==0&&v==config.load_bias+0x5040u);CHECK(load_word(e,config.load_bias+0x8218,4,&v)==0&&v==address);}
 }
 CHECK(xxemul_elf_shared_initializer_count(module)==2);for(i=0;i<2;i++){CHECK(xxemul_elf_shared_initializer_at(module,i,&v)==0&&v==config.load_bias+function_address(m,i?0x5020:0x5000,i?2u:1u));call(e,info,v,m->width,UINT32_MAX);CHECK(load_word(e,address,4,&v)==0&&v==0x11223344+(i?3u:1u));}
 CHECK(xxemul_elf_shared_find_export(module,"Value",&address)==0&&address==config.load_bias+function_address(m,0x5040,4u));call(e,info,address,m->width,7);xxemul_elf_shared_destroy(module);
}
static void run(target*m,const char*name,int expected,const char*reason)
{
 xxdebugscript_target t={&ops,m};xxdebug_script*s;const char*error=NULL;char path[128],text[768];int ok;FILE*f;
 snprintf(path,sizeof(path),"shared-rebuild-%u-%s.so",m->width*8,name);remove(path);snprintf(text,sizeof(text),"function init(){DEBUGGER.create(c);}function c(){DEBUGGER.setEntryPointBreakpoint(d);}function d(){var o=DEBUGGER.dumpAndRebuildAsELF(%"PRIu64",0);if(!o.isELF())throw 'format';if(!o.save('%s'))throw 'save';DEBUGGER.stop();}",m->bias+0x2000,path);
 s=xxdebug_script_new_target(&t,"owned-relocated-shared-memory");CHECK(s!=NULL);if(!s)return;ok=xxdebug_script_run(s,text,strlen(text),name,&error);if(ok!=expected)fprintf(stderr,"%u %s: ok%d error%s\n",m->width*8,name,ok,error?error:"");CHECK(ok==expected);if(ok)verify(m,path);else{CHECK(error&&(!reason||strstr(error,reason)));f=fopen(path,"rb");CHECK(f==NULL);if(f)fclose(f);}CHECK(m->terminated==1);xxdebug_script_free(s);CHECK(m->destroyed==1);remove(path);
}
static void cases(unsigned width)
{
 target m;uint8_t*p;unsigned entry=width*(width==8?3u:2u),normal_rela=width==8;
 initialize(&m,width,(int)normal_rela);run(&m,"relative",1,NULL);initialize(&m,width,(int)normal_rela);m.chunk=7;run(&m,"short-transfers",1,NULL);
 initialize(&m,width,!normal_rela);run(&m,"alternate-relative-table",1,NULL);
 initialize(&m,width,(int)normal_rela);put(m.memory+0x83c0+width,width,8|(width==8?UINT64_C(1)<<32:UINT64_C(1)<<8));run(&m,"symbol-relative",0,"symbol-zero");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x83c0+width,width,1);run(&m,"unknown-relocation",0,"symbol-zero");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x83c0+entry,width,0x8000);if(normal_rela)put(m.memory+0x83c0+entry+2*width,width,0x5020);run(&m,"duplicate-target",0,"duplicate");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x83c0,width,0x9000);run(&m,"target-outside",0,"target");
 if(normal_rela){initialize(&m,width,1);put(m.memory+0x8000,width,m.bias+0x5021);run(&m,"changed-rela-cell",0,"changed after relocation");}
 initialize(&m,width,(int)normal_rela);put(m.memory+0x83c0+width,width,0);run(&m,"array-without-fixup",0,"initializer pointer");
 initialize(&m,width,(int)normal_rela);put(tag(&m,12),width,1);run(&m,"needed",0,"dependencies");
 {const uint64_t tags[]={UINT64_C(0x6ffffefb),UINT64_C(0x6ffffefc),UINT64_C(0x7ffffffd),UINT64_C(0x7fffffff)};const char*names[]={"depaudit","audit","auxiliary","filter"};unsigned i;for(i=0;i<4;i++){initialize(&m,width,(int)normal_rela);put(tag(&m,12),width,tags[i]);put(tag(&m,tags[i])+width,width,1);run(&m,names[i],0,"external shared ELF loader actions");}}
 initialize(&m,width,(int)normal_rela);put(tag(&m,12),width,0x6ffffffb);put(tag(&m,0x6ffffffb)+width,width,0x08000000);run(&m,"pie",0,"PIE");
 initialize(&m,width,(int)normal_rela);put(tag(&m,12),width,4);run(&m,"duplicate-tag",0,"duplicate");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x8100+11*width*2u,width,0x70000000);run(&m,"unterminated-dynamic",0,"unterminated");
 initialize(&m,width,(int)normal_rela);put(tag(&m,4)+width,width,0);run(&m,"missing-hash",0,"DT_HASH");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x8308,4,3);run(&m,"hash-index",0,"hash index");
 initialize(&m,width,(int)normal_rela);p=m.memory+0x8340+(width==8?24:16);put(p+(width==8?6:14),2,0);run(&m,"undefined-symbol",0,"imports");
 initialize(&m,width,(int)normal_rela);m.memory[0x8340+(width==8?24+4:16+12)]=0x16;run(&m,"tls-symbol",0,"TLS/IFUNC");
 initialize(&m,width,(int)normal_rela);m.memory[0x8340+(width==8?24+4:16+12)]=0x1a;run(&m,"ifunc-symbol",0,"TLS/IFUNC");
 initialize(&m,width,(int)normal_rela);put(ph(&m,3),4,4);run(&m,"missing-dynamic",0,"PT_DYNAMIC");
 initialize(&m,width,(int)normal_rela);put(ph(&m,3),4,3);run(&m,"interpreter",0,"PT_INTERP");
 initialize(&m,width,(int)normal_rela);put(ph(&m,3)+(width==8?8:4),width,0x2108);run(&m,"dynamic-offset-mismatch",0,"PT_DYNAMIC");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x2000+24,width,0x5000);run(&m,"nonzero-entry",0,"e_entry=0");
 initialize(&m,width,(int)normal_rela);put(m.memory+0x2000+18,2,0xffff);run(&m,"unsupported-shared-architecture",0,"architecture");
 initialize(&m,width,(int)normal_rela);{uint64_t address=0x2000+(width==8?8u:12u);put(m.memory+0x83c0+entry,width,address);if(normal_rela)put(m.memory+0x83c0+entry+2*width,width,0);put(m.memory+address,width,m.bias);}run(&m,"ehdr-target",0,"ELF or dynamic metadata");
 initialize(&m,width,(int)normal_rela);{uint64_t address=0x2000+(width==8?64u:52u)+(width==8?24u:12u);put(m.memory+0x83c0+entry,width,address);if(normal_rela)put(m.memory+0x83c0+entry+2*width,width,0);put(m.memory+address,width,m.bias);}run(&m,"phdr-target",0,"ELF or dynamic metadata");
 initialize(&m,width,(int)normal_rela);m.bias=0;put(m.memory+0x8000,width,0x5020);put(m.memory+0x8010,width,0x8020);put(tag(&m,normal_rela?8:18)+width,width,4u*entry);{unsigned i;for(i=2;i<4;i++){uint8_t*r=m.memory+0x83c0+i*entry;put(r,width,0x8600+(i-2u)*(width/2u));put(r+width,width,8);if(normal_rela)put(r+2*width,width,0);}}run(&m,"overlapping-bss-targets",0,"overlapping shared ELF BSS");

}
static void arm_cases(unsigned machine)
{
    target m;
    unsigned width = machine == 183u ? 8u : 4u, rela = machine == 183u;
    unsigned type = machine == 183u ? 1027u : 23u;
    initialize_arm(&m, machine, (int)rela, 0u); run(&m, "arm-relative", 1, NULL);
    initialize_arm(&m, machine, (int)!rela, 0u); run(&m, "arm-alternate-relative-table", 1, NULL);
    initialize_arm(&m, machine, (int)rela, 0u); m.chunk = 7; run(&m, "arm-short-transfers", 1, NULL);
    if (machine == 40u) {
        initialize_arm(&m, machine, 0, 7u); run(&m, "thumb-relative", 1, NULL);
        initialize_arm(&m, machine, 1, 7u); run(&m, "thumb-rela", 1, NULL);
        initialize_arm(&m, machine, 0, 2u); run(&m, "arm-thumb-array-interworking", 1, NULL);
    }
    initialize_arm(&m, machine, (int)rela, 0u);
    put(m.memory + 0x83c0 + width, width, type | (width == 8u ? UINT64_C(1) << 32 : UINT64_C(1) << 8));
    run(&m, "arm-symbol-relative", 0, "symbol-zero");
    initialize_arm(&m, machine, (int)rela, 0u);
    put(m.memory + 0x83c0 + width, width, machine == 183u ? 257u : 2u);
    run(&m, "arm-absolute-relocation", 0, "symbol-zero");
    initialize_arm(&m, machine, 1, 0u); put(m.memory + 0x8000, width, m.bias + 0x5024);
    run(&m, "arm-changed-rela-cell", 0, "changed after relocation");
    initialize_arm(&m, machine, (int)rela, 0u); put(tag(&m, 12) + width, width, 0x5002);
    run(&m, "arm-misaligned-init", 0, "aligned");
    initialize_arm(&m, machine, (int)rela, 0u);
    put(m.memory + 0x8000, width, m.bias + 0x5022);
    if (rela) put(m.memory + 0x83c0 + 2u * width, width, 0x5022);
    run(&m, "arm-misaligned-array", 0, "initializer pointer");
}

static void mips_cases(int big)
{
    target m;
    initialize_mips(&m,big,0,0);run(&m,"mips-local-got-rel",1,NULL);
    initialize_mips(&m,big,1,0);run(&m,"mips-local-got-rela",1,NULL);
    initialize_mips(&m,big,0,1);run(&m,"mips-defined-global-got",1,NULL);
    initialize_mips(&m,big,0,1);m.memory[0x835d]=0x20;run(&m,"mips-pic-symbol-annotation",1,NULL);
    initialize_mips(&m,big,0,0);m.chunk=3;run(&m,"mips-short-transfers",1,NULL);
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x8204,4,m.bias+0x8100);run(&m,"mips-nongnu-got",1,NULL);
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,0x7000000au)+4,4,0);run(&m,"mips-reserved-count",0,"GOT symbol/count");
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,0x70000011u)+4,4,4);run(&m,"mips-symbol-count",0,"GOT symbol/count");
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,0x70000013u)+4,4,4);run(&m,"mips-gotsym-range",0,"GOT symbol/count");
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,3)+4,4,0x84f8);run(&m,"mips-got-truncated",0,"GOT exceeds");
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,3)+4,4,0x8300);run(&m,"mips-got-metadata-overlap",0,"GOT overlaps");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x83c8,4,0x8208);run(&m,"mips-explicit-implicit-overlap",0,"overlaps implicit GOT");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x83cc,4,0x103);run(&m,"mips-symbol-relative",0,"symbol-zero");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x83cc,4,2);run(&m,"mips-absolute-relocation",0,"symbol-zero");
    initialize_mips(&m,big,1,0);target_put(&m,m.memory+0x8000,4,m.bias+0x5024);run(&m,"mips-changed-rela-cell",0,"changed after relocation");
    initialize_mips(&m,big,0,1);target_put(&m,m.memory+0x8214,4,m.bias+0x5044);run(&m,"mips-changed-global-got",0,"GOT cell changed");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x8204,4,0x90008100u);run(&m,"mips-ambiguous-reserved-marker",0,"ambiguous MIPS");
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,12)+4,4,0x5002);run(&m,"mips-unaligned-init",0,"aligned");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x2024,4,0x72001007u);run(&m,"mips-compressed-isa",0,"MIPS ELF ABI");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x2024,4,0x90001007u);run(&m,"mips-release6",0,"MIPS ELF ABI");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x2024,4,0x70001207u);run(&m,"mips-old-fp64-abi",0,"MIPS ELF ABI");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x2024,4,0x70001047u);run(&m,"mips-on32-abi",0,"MIPS ELF ABI");
    initialize_mips(&m,big,0,0);target_put(&m,m.memory+0x2024,4,0x71001007u);run(&m,"mips-other-ase",0,"MIPS ELF ABI");
    initialize_mips(&m,big,0,0);m.memory[0x835d]=0x80;run(&m,"mips-micromips-symbol",0,"compressed MIPS symbol");
    initialize_mips(&m,big,0,0);m.memory[0x835d]=0x40;run(&m,"mips-unsupported-symbol-isa",0,"compressed MIPS symbol");
    initialize_mips(&m,big,0,0);m.memory[0x835d]=0xf0;run(&m,"mips-mips16-symbol",0,"compressed MIPS symbol");
    initialize_mips(&m,big,0,0);target_put(&m,tag(&m,0x70000012u),4,0x70000036u);run(&m,"mips-xhash-translation",0,"auxiliary loader metadata");
}

int main(void)
{
    cases(4); cases(8); arm_cases(40u); arm_cases(183u);mips_cases(0);mips_cases(1);
    printf("ELF shared rebuild: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
