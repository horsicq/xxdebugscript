/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Synthetic owned in-memory loader/PE fixtures; no host module lookup. */
#include "xxdebugscript_pe_exports.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct fixture { uint8_t bytes[0x18000]; uint64_t base; unsigned width; int short_read; } fixture;
static unsigned checks;
#define CHECK(c) do { ++checks; if (!(c)) { fprintf(stderr,"PE resolver failed line%d\n",__LINE__); exit(1); } } while(0)
static void put(fixture *f, size_t at, unsigned width, uint64_t value)
{ unsigned i; for (i=0u;i<width;++i) f->bytes[at+i]=(uint8_t)(value>>(8u*i)); }
static xxdebugscript_status read_memory(void *context,uint64_t address,void *out,size_t size,size_t *read)
{
    fixture *f=(fixture*)context;*read=0u;
    if(address<f->base || size>sizeof(f->bytes) || address-f->base>sizeof(f->bytes)-size)return XXDEBUGSCRIPT_E_ACCESS;
    if(f->short_read&&size) --size;
    memcpy(out,f->bytes+(size_t)(address-f->base),size);*read=size;return XXDEBUGSCRIPT_OK;
}
static void unicode(fixture*f,size_t at,const char*text)
{size_t i;for(i=0u;text[i];++i)put(f,at+2u*i,2u,(unsigned char)text[i]);}
static void module(fixture*f,size_t node,size_t name_at,const char*name,size_t image)
{
    size_t descriptor=node+(f->width==8u?0x58u:0x2cu),opt=image+0x98u;
    put(f,descriptor,2u,strlen(name)*2u);put(f,descriptor+2u,2u,strlen(name)*2u+2u);
    put(f,descriptor+(f->width==8u?8u:4u),f->width,f->base+name_at);unicode(f,name_at,name);
    put(f,node+(f->width==8u?0x30u:0x18u),f->width,f->base+image);put(f,node+(f->width==8u?0x40u:0x20u),4u,0x4000u);
    memcpy(f->bytes+image,"MZ",2u);put(f,image+0x3cu,4u,0x80u);memcpy(f->bytes+image+0x80u,"PE\0\0",4u);
    put(f,image+0x84u,2u,f->width==8u?0x8664u:0x14cu);put(f,image+0x94u,2u,f->width==8u?0xf0u:0xe0u);
    put(f,opt,2u,f->width==8u?0x20bu:0x10bu);put(f,opt+56u,4u,0x4000u);
    put(f,opt+(f->width==8u?108u:92u),4u,16u);put(f,opt+(f->width==8u?112u:96u),4u,0x1000u);put(f,opt+(f->width==8u?116u:100u),4u,0x400u);
}
static void setup(fixture*f,unsigned width)
{
    size_t head=0x2000u+(width==8u?0x10u:0x0cu),e1=0x9000u,e2=0xd000u;
    memset(f,0,sizeof(*f));f->width=width;f->base=width==8u?UINT64_C(0x100100000):UINT64_C(0x100000);
    put(f,width==8u?0x60u:0x30u,width,f->base+0x1000u);put(f,0x1000u+(width==8u?0x18u:0x0cu),width,f->base+0x2000u);
    put(f,head,width,f->base+0x3000u);put(f,0x3000u,width,f->base+0x3100u);put(f,0x3100u,width,f->base+head);
    module(f,0x3000u,0x4000u,"foo.dll",0x8000u);module(f,0x3100u,0x4100u,"BAR.DLL",0xc000u);
    put(f,e1+16u,4u,7u);put(f,e1+20u,4u,3u);put(f,e1+24u,4u,4u);put(f,e1+28u,4u,0x1100u);put(f,e1+32u,4u,0x1140u);put(f,e1+36u,4u,0x1160u);
    put(f,0x9100u,4u,0x2000u);put(f,0x9104u,4u,0x1300u);put(f,0x9108u,4u,0x1320u);
    put(f,0x9140u,4u,0x1200u);put(f,0x9144u,4u,0x1210u);put(f,0x9148u,4u,0x1220u);put(f,0x914cu,4u,0x1240u);
    put(f,0x9160u,2u,0u);put(f,0x9162u,2u,0u);put(f,0x9164u,2u,1u);put(f,0x9166u,2u,2u);
    memcpy(f->bytes+0x9200u,"Direct",7u);memcpy(f->bytes+0x9210u,"Alias",6u);memcpy(f->bytes+0x9220u,"Forward",8u);memcpy(f->bytes+0x9240u,"OrdinalForward",15u);
    memcpy(f->bytes+0x9300u,"bar.Next",9u);memcpy(f->bytes+0x9320u,"BAR.#7",7u);
    put(f,e2+16u,4u,7u);put(f,e2+20u,4u,1u);put(f,e2+24u,4u,1u);put(f,e2+28u,4u,0x1100u);put(f,e2+32u,4u,0x1140u);put(f,e2+36u,4u,0x1160u);
    put(f,0xd100u,4u,0x2000u);put(f,0xd140u,4u,0x1200u);put(f,0xd160u,2u,0u);memcpy(f->bytes+0xd200u,"Next",5u);
}
static void expected(fixture*f,const char*module_name,const char*name,xxdebugscript_status wanted,uint64_t rva)
{
    uint64_t address=UINT64_MAX;xxdebugscript_status status=xxdebugscript_pe_resolve(read_memory,f,f->base,f->width,module_name,name,&address);
    CHECK(status==wanted);CHECK(address==(wanted==XXDEBUGSCRIPT_OK?f->base+rva:0u));
}
static void run(unsigned width)
{
    fixture f;uint64_t address=99u;
    setup(&f,width);
    expected(&f,"FOO","Direct",XXDEBUGSCRIPT_OK,0xa000u);
    expected(&f,"foo.DlL","Alias",XXDEBUGSCRIPT_OK,0xa000u); /* More names than EAT entries is legal. */
    expected(&f,"foo.dll","Forward",XXDEBUGSCRIPT_OK,0xe000u);
    expected(&f,"foo","OrdinalForward",XXDEBUGSCRIPT_OK,0xe000u);
    expected(&f,"bar","#7",XXDEBUGSCRIPT_OK,0xe000u);
    expected(&f,"foo","direct",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
    expected(&f,"absent","Direct",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
    expected(&f,"foo","Unknown",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
    expected(&f,"bar","#8",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
    expected(&f,"foo.dll/path","Direct",XXDEBUGSCRIPT_E_INVALID_ARGUMENT,0u);
    CHECK(xxdebugscript_pe_resolve(read_memory,&f,0u,width,"foo","Direct",&address)==XXDEBUGSCRIPT_E_UNSUPPORTED&&address==0u);
    CHECK(xxdebugscript_pe_resolve(read_memory,&f,f.base,2u,"foo","Direct",&address)==XXDEBUGSCRIPT_E_UNSUPPORTED&&address==0u);
    setup(&f,width);f.short_read=1;expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_ACCESS,0u);
    setup(&f,width);f.bytes[0x8000u]=0;expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x803cu,4u,UINT32_MAX);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x8098u,2u,width==8u?0x10bu:0x20bu);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_UNSUPPORTED,0u);
    setup(&f,width);put(&f,0x8094u,2u,0xffffu);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x8098u+(width==8u?108u:92u),4u,17u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x3100u,width,f.base+0x3000u);expected(&f,"absent","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x3000u+(width==8u?0x58u:0x2cu),2u,3u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x9014u,4u,0x10001u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x901cu,4u,0u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x9140u,4u,0x4000u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x9160u,2u,3u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x9100u,4u,0x4000u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x9100u,4u,0u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
    setup(&f,width);memcpy(f.bytes+0x9300u,"missing.Next",13u);expected(&f,"foo","Forward",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
    setup(&f,width);memcpy(f.bytes+0x9300u,"foo.Forward",12u);expected(&f,"foo","Forward",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);memcpy(f.bytes+0x9320u,"bar.#no",8u);expected(&f,"foo","OrdinalForward",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x9104u,4u,0x13ffu);f.bytes[0x93ffu]='x';expected(&f,"foo","Forward",XXDEBUGSCRIPT_E_BAD_IMAGE,0u);
    setup(&f,width);put(&f,0x8098u+(width==8u?112u:96u),4u,0u);put(&f,0x8098u+(width==8u?116u:100u),4u,0u);expected(&f,"foo","Direct",XXDEBUGSCRIPT_E_NOT_FOUND,0u);
}
int main(void)
{run(4u);run(8u);printf("PE target export resolver: %u checks passed\n",checks);return 0;}
