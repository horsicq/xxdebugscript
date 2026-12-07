/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Verify the public debugger register file reports actual effective TEB bases. */
#include <xxdebug/xxdebug.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK(c) do { ++checks; if (!(c)) {fprintf(stderr,"segment base regression line%d\n",__LINE__);exit(1);} } while(0)
static uint64_t word(xxdebug*d,uint64_t at,unsigned width)
{
    uint8_t bytes[8];size_t read=0u;uint64_t result=0u;unsigned i;
    CHECK(xxdebug_read_memory(d,at,bytes,width,&read)==XXDEBUG_OK&&read==width);
    for(i=0u;i<width;++i)result|=(uint64_t)bytes[i]<<(8u*i);
    return result;
}
int main(int argc,char**argv)
{
    xxdebug*d=NULL;xxdebug_event event;xxdebug_launch_options launch;xxdebug_x86_regs regs;
    unsigned width,segment,i;uint64_t teb,peb,image;
    if(argc!=4)return 2;
    width=(unsigned)atoi(argv[3])/8u;segment=width==8u?XXDEBUG_X86_GS:XXDEBUG_X86_FS;
    CHECK(xxdebug_create(xxdebug_backend_emul(),NULL,&d)==XXDEBUG_OK);
    memset(&launch,0,sizeof(launch));launch.path=argv[1];launch.working_directory=argv[2];launch.format=width==8u?XXDEBUG_FORMAT_PE64:XXDEBUG_FORMAT_PE32;
    CHECK(xxdebug_launch(d,&launch)==XXDEBUG_OK);
    CHECK(xxdebug_wait_event(d,&event,XXDEBUG_INFINITE)==XXDEBUG_OK&&event.kind==XXDEBUG_EVENT_PROCESS_CREATED);
    CHECK(xxdebug_get_regs(d,0u,&regs)==XXDEBUG_OK&&regs.mode==(width==8u?XXDEBUG_MODE_X86_64:XXDEBUG_MODE_X86_32));
    teb=regs.seg_base[segment];CHECK(teb!=0u);CHECK(word(d,teb+(width==8u?0x30u:0x18u),width)==teb);
    for(i=0u;i<XXDEBUG_X86_SEG_COUNT;++i)if(i!=segment)CHECK(regs.seg_base[i]==0u);
    peb=word(d,teb+(width==8u?0x60u:0x30u),width);CHECK(peb!=0u);
    image=word(d,peb+(width==8u?0x10u:0x08u),width);CHECK(image==event.u.module.base&&word(d,image,2u)==0x5a4du);
    CHECK(xxdebug_terminate(d,0)==XXDEBUG_OK);xxdebug_destroy(d);
    printf("{\"bits\":%u,\"segment_base_checks\":%u,\"passed\":true}\n",width*8u,checks);return 0;
}
