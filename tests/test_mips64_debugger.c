/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Fresh debugger execution of a real ELF64 n64 .so above 4 GB. */
#include <xxdebug/xxdebug.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { unsigned entry, step, exited, failed; uint64_t base; } probe;
#define REQUIRE(p,c) do { if (!(c)) { fprintf(stderr,"FAIL line %u: %s\n",__LINE__,#c); (p)->failed=1; return XXDEBUG_ACTION_STOP; } } while(0)
static xxdebug_action entry(void *u, xxdebug *d, const xxdebug_event *e)
{
    probe *p=u; xxdebug_mips64_regs r, copy; xxdebug_mips_regs narrow;
    char text[128]; uint32_t length=0; xxdebug_mode mode;
    ++p->entry;
    REQUIRE(p,e->address > UINT64_C(0xffffffff));
    REQUIRE(p,xxdebug_get_mode(d,0,&mode)==XXDEBUG_OK);
    REQUIRE(p,mode==XXDEBUG_MODE_MIPS64 || mode==XXDEBUG_MODE_MIPS64_BE);
    REQUIRE(p,xxdebug_get_mips_regs(d,0,&narrow)==XXDEBUG_E_UNSUPPORTED);
    REQUIRE(p,xxdebug_get_mips64_regs(d,0,&r)==XXDEBUG_OK);
    REQUIRE(p,r.pc==e->address && r.gpr[29]>UINT64_C(0xffffffff) && !(r.gpr[29]&15u));
    REQUIRE(p,xxdebug_disassemble(d,r.pc,mode,text,sizeof(text),&length)==XXDEBUG_OK && length==4 && strcmp(text,"(bad)"));
    copy=r; copy.gpr[24]=UINT64_C(0xfedcba9876543210);
    copy.hi=UINT64_C(0x8877665544332211); copy.lo=UINT64_C(0x1122334455667788);
    REQUIRE(p,xxdebug_set_mips64_regs(d,0,&copy)==XXDEBUG_OK);
    REQUIRE(p,xxdebug_get_mips64_regs(d,0,&copy)==XXDEBUG_OK);
    REQUIRE(p,copy.gpr[24]==UINT64_C(0xfedcba9876543210) && copy.hi==UINT64_C(0x8877665544332211) && copy.lo==UINT64_C(0x1122334455667788));
    REQUIRE(p,xxdebug_set_mips64_regs(d,0,&r)==XXDEBUG_OK);
    return XXDEBUG_ACTION_STEP;
}
static xxdebug_action step(void *u, xxdebug *d, const xxdebug_event *e)
{
    probe *p=u; xxdebug_mips64_regs r; ++p->step;
    REQUIRE(p,e->address>UINT64_C(0xffffffff));
    REQUIRE(p,xxdebug_get_mips64_regs(d,0,&r)==XXDEBUG_OK && r.pc==e->address);
    return XXDEBUG_ACTION_CONTINUE;
}
static xxdebug_action exited(void *u, xxdebug *d, const xxdebug_event *e)
{
    probe *p=u; (void)d; ++p->exited;
    REQUIRE(p,e->u.exit.exit_code==0); return XXDEBUG_ACTION_CONTINUE;
}
static xxdebug_action exception(void *u, xxdebug *d, const xxdebug_event *e)
{
    probe *p=u; (void)d; p->failed=1;
    fprintf(stderr,"exception %u at 0x%" PRIx64 "\n",e->u.exception.code,e->address);
    return XXDEBUG_ACTION_STOP;
}
int main(int argc,char **argv)
{
    probe p={0}; xxdebug *d=NULL; xxdebug_callbacks cb={0}; xxdebug_launch_options launch={0};
    if(argc!=3) return 2;
    p.base=strtoull(argv[2],NULL,0); if(p.base<=UINT64_C(0xffffffff)) return 2;
    cb.user=&p; cb.on_entry_point=entry; cb.on_single_step=step; cb.on_process_exited=exited; cb.on_exception=exception;
    if(xxdebug_create(xxdebug_backend_emul(),&cb,&d)!=XXDEBUG_OK) return 1;
    launch.path=argv[1]; launch.format=XXDEBUG_FORMAT_AUTO; launch.image_base=p.base;
    launch.flags=XXDEBUG_LAUNCH_BREAK_ON_ENTRY; launch.instruction_slice=0x1000;
    if(xxdebug_launch(d,&launch)!=XXDEBUG_OK || xxdebug_run(d)!=XXDEBUG_OK) p.failed=1;
    xxdebug_destroy(d);
    if(p.failed || p.entry!=1 || p.step!=1 || p.exited!=1) {
        fprintf(stderr,"entry=%u step=%u exit=%u failed=%u\n",p.entry,p.step,p.exited,p.failed); return 1;
    }
    printf("{\"base\":%" PRIu64 ",\"entry\":1,\"step\":1,\"exit\":0,\"register_bits\":64,\"passed\":true}\n",p.base);
    return 0;
}
