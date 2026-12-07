/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include "../src/xxdebugscript_dotnet.h"
#include <stdio.h>
#include <string.h>

static unsigned checks, failures;

static void put16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
}

static void put32(unsigned char *p, unsigned v)
{
    put16(p, v);
    put16(p + 2, v >> 16);
}

static void text(unsigned char *p, const char *s)
{
    memcpy(p, s, strlen(s) + 1);
}

static void image(unsigned char *p)
{
    unsigned at = 0x2a0;
    memset(p, 0, 0x600);
    put16(p, 0x5a4d); put32(p + 0x3c, 0x80); put32(p + 0x80, 0x4550);
    put16(p + 0x84, 0x14c); put16(p + 0x86, 1); put16(p + 0x94, 0xe0);
    put16(p + 0x96, 0x102); put16(p + 0x98, 0x10b);
    put32(p + 0xa0, 0x400); put32(p + 0xb4, 0x400000);
    put32(p + 0xb8, 0x1000); put32(p + 0xbc, 0x200);
    put32(p + 0xd0, 0x3000); put32(p + 0xd4, 0x200);
    put16(p + 0xdc, 3); put32(p + 0xf4, 16);
    put32(p + 0x168, 0x2000); put32(p + 0x16c, 72);
    memcpy(p + 0x178, ".text", 5);
    put32(p + 0x180, 0x400); put32(p + 0x184, 0x2000);
    put32(p + 0x188, 0x400); put32(p + 0x18c, 0x200);
    put32(p + 0x19c, 0x60000040);
    put32(p + 0x200, 72); put16(p + 0x204, 2); put16(p + 0x206, 5);
    put32(p + 0x208, 0x2080); put32(p + 0x20c, 0x1d0);
    put32(p + 0x210, 1); put32(p + 0x214, 0x06000001);

    put32(p + 0x280, 0x424a5342); put16(p + 0x284, 1); put16(p + 0x286, 1);
    put32(p + 0x28c, 12); memcpy(p + 0x290, "v4.0.30319", 10);
    put16(p + 0x29e, 5);
    put32(p + at, 0x80); put32(p + at + 4, 0x80);
    memcpy(p + at + 8, "#~", 3); at += 12;
    put32(p + at, 0x100); put32(p + at + 4, 0x80);
    memcpy(p + at + 8, "#Strings", 9); at += 20;
    put32(p + at, 0x180); put32(p + at + 4, 0x20);
    memcpy(p + at + 8, "#Blob", 6); at += 16;
    put32(p + at, 0x1a0); put32(p + at + 4, 0x10);
    memcpy(p + at + 8, "#GUID", 6); at += 16;
    put32(p + at, 0x1b0); put32(p + at + 4, 0x20);
    memcpy(p + at + 8, "#US", 4);

    p[0x304] = 2; p[0x307] = 1;
    put32(p + 0x308, 0x00020447);
    put32(p + 0x318, 1); put32(p + 0x31c, 2); put32(p + 0x320, 1);
    put32(p + 0x324, 1); put32(p + 0x328, 1); put32(p + 0x32c, 1);
    put16(p + 0x332, 1); put16(p + 0x334, 1);
    put16(p + 0x33a, 4); put16(p + 0x33c, 12); put16(p + 0x33e, 21);
    put16(p + 0x340, 4); put16(p + 0x342, 28); put16(p + 0x344, 34);
    put32(p + 0x346, 1); put16(p + 0x34a, 1);
    put16(p + 0x350, 1); put16(p + 0x352, 1);
    put32(p + 0x354, 0x2300); put16(p + 0x35a, 0x10);
    put16(p + 0x35c, 10); put16(p + 0x35e, 1); put16(p + 0x360, 1);
    put16(p + 0x362, 9); put16(p + 0x364, 46); put16(p + 0x366, 5);
    put16(p + 0x368, 9);

    p[0x380] = 0; text(p + 0x381, "<Module>"); text(p + 0x38a, "M");
    text(p + 0x38c, "External"); text(p + 0x395, "System");
    text(p + 0x39c, "Other"); text(p + 0x3a2, "Other.Space");
    text(p + 0x3ae, "Run");

    p[0x400] = 0;
    p[0x401] = 3; p[0x402] = 0; p[0x403] = 0; p[0x404] = 1;
    p[0x405] = 3; p[0x406] = 0; p[0x407] = 0; p[0x408] = 1;
    p[0x409] = 4; p[0x40a] = 7; p[0x40b] = 2; p[0x40c] = 0x0e; p[0x40d] = 8;
    p[0x40e] = 3; p[0x40f] = 0; p[0x410] = 0; p[0x411] = 2;

    p[0x430] = 0;
    p[0x431] = 9; p[0x432] = 0x41; p[0x433] = 0;
    p[0x434] = 0xe9; p[0x435] = 0; p[0x436] = 0x3c; p[0x437] = 0xd8;
    p[0x438] = 0x0d; p[0x439] = 0xdf; p[0x43a] = 0;
    p[0x43b] = 1; p[0x43c] = 0;

    put16(p + 0x500, 0x3003); put16(p + 0x502, 8);
    put32(p + 0x504, 1); put32(p + 0x508, 0x11000001); p[0x50c] = 0x2a;
}

static void run(const char *name, const unsigned char *bytes, const char *body)
{
    static const char prefix[] =
        "var assertion=0;"
        "function check(v){++assertion;if(!v)throw 'check '+assertion;}"
        "function reject(fn){var raised=false;try{fn();}catch(e){raised=true;}check(raised);}"
        "function same(a,b){check(a.length==b.length);var i=0;while(i<a.length){check(a[i]==b[i]);i++;}}";
    JSCtx *js = js_new();
    xxdebugscript_dotnet *state = js ? xxdebugscript_dotnet_create(js) : NULL;
    JSVal result = js_undefined();
    int ok = 0;
    ++checks;
    if (state) {
        xxdebugscript_dotnet_bind(state, bytes, 0x600);
        xxdebugscript_dotnet_install(state);
        ok = js_eval(js, prefix, "metadata-helper-assertions", &result);
        js_release(js, result);
        result = js_undefined();
        if (ok) ok = js_eval(js, body, name, &result);
    }
    if (!ok) {
        fprintf(stderr, "%s: %s\n", name, js ? js_error(js) : "cannot allocate context");
        ++failures;
    }
    if (js) js_release(js, result);
    if (state) xxdebugscript_dotnet_free(state);
    if (js) js_free(js);
}

int main(void)
{
    unsigned char bytes[0x600];
    static const char names[] =
        "DotNet.openMetadata();\n"
        "var h=DotNet.stream('#Strings');check(h.at==0x380&&h.size==0x80);\n"
        "check(DotNet.heapName(h,12,'External')&&DotNet.heapName(h,46,'Run'));\n"
        "check(!DotNet.heapName(h,12,'Other')&&!DotNet.heapName(h,12,'Externalx'));\n"
        "check(!DotNet.heapName(h,0x80,'External')&&!DotNet.heapName(h,11,'External'));\n"
        "check(DotNet.heapName({at:0x38c,size:9},0,'External'));\n"
        "check(!DotNet.heapName({at:0x38c,size:8},0,'External'));\n"
        "reject(function(){DotNet.heapName(h,12,'External',0);});\n"
        "reject(function(){DotNet.heapName({at:0x580,size:0x81},0,'');});\n"
        "check(DotNet.typeRefIs(0x01000001,'System','External'));\n"
        "check(DotNet.typeRefIs(0x01000002,'Other.Space','Other'));\n"
        "check(!DotNet.typeRefIs(0x01000001,'System','external'));\n"
        "check(!DotNet.typeRefIs(0x01000001,'system','External'));\n"
        "check(!DotNet.typeRefIs(0x01000000,'System','External'));\n"
        "check(!DotNet.typeRefIs(0x01000003,'System','External'));\n"
        "check(!DotNet.typeRefIs(0x06000001,'System','External'));\n"
        "reject(function(){DotNet.typeRefIs('0x01000001','System','External');});\n"
        "reject(function(){DotNet.typeRefIs(-1,'System','External');});\n"
        "check(DotNet.codedTypeRefIs(5,'System','External'));\n"
        "check(DotNet.codedTypeRefIs(9,'Other.Space','Other'));\n"
        "check(!DotNet.codedTypeRefIs(4,'System','External'));\n"
        "check(!DotNet.codedTypeRefIs(6,'System','External'));\n"
        "check(!DotNet.codedTypeRefIs(1,'System','External'));\n"
        "check(!DotNet.codedTypeRefIs(13,'System','External'));\n"
        "reject(function(){DotNet.codedTypeRefIs(5,'System');});\n"
        "check(DotNet.memberIs(0x0a000001,'System','External','Run'));\n"
        "check(!DotNet.memberIs(0x0a000001,'System','External','run'));\n"
        "check(!DotNet.memberIs(0x0a000001,'Other.Space','Other','Run'));\n"
        "check(!DotNet.memberIs(0x0a000002,'System','External','Run'));\n"
        "check(!DotNet.memberIs(0x06000001,'System','External','Run'));\n"
        "reject(function(){DotNet.memberIs(0x0a000001,'System','External',0);});\n";
    static const char signatures[] =
        "DotNet.openMetadata();var m=DotNet.getMethod(0x06000001);"
        "check(m.locals==0x11000001&&m.code==0x50c&&m.length==1);"
        "check(DotNet.sameBlob(1,5)&&DotNet.sameBlob(1,1));"
        "check(DotNet.read(DotNet.blob(14).at+2,1)==2);"
        "check(!DotNet.sameBlob(1,14));check(!DotNet.sameBlob(1,9));"
        "check(!DotNet.sameBlob(0,1)&&DotNet.sameBlob(0,0));"
        "reject(function(){DotNet.sameBlob(0x20,1);});"
        "reject(function(){DotNet.sameBlob(1);});"
        "check(DotNet.localSignature(m,[7,2,0x0e,8]));"
        "check(!DotNet.localSignature(m,[7,2,0x0e,9]));"
        "check(!DotNet.localSignature(m,[7,2,0x0e])&&!DotNet.localSignature(m,[7,2,0x0e,8,0]));"
        "check(!DotNet.localSignature(m,[7,2,256,8])&&!DotNet.localSignature(m,new Array(4)));"
        "m.locals=0;check(!DotNet.localSignature(m,[7,2,0x0e,8]));"
        "m.locals=0x06000001;check(!DotNet.localSignature(m,[7,2,0x0e,8]));"
        "m.locals=0x11000002;check(!DotNet.localSignature(m,[7,2,0x0e,8]));"
        "m.locals=0x11000001;check(DotNet.localSignature(m,[7,2,0x0e,8]));"
        "reject(function(){DotNet.localSignature(m,{0:7,length:1});});"
        "reject(function(){DotNet.localSignature({},[]);});";
    static const char strings[] =
        "DotNet.openMetadata();var units=[0x41,0xe9,0xd83c,0xdf0d];"
        "same(DotNet.userUnits(0x70000001),units);"
        "same(DotNet.userString(0x70000001),units);"
        "same(DotNet.userUnits(0x7000000b),[]);"
        "var expected=[0,9,65,0,233,0,60,216,13,223,0,1,0];"
        "while(expected.length<32)expected.push(0);same(DotNet.userStringPool(),expected);"
        "reject(function(){DotNet.userUnits(0);});"
        "reject(function(){DotNet.userUnits(0x71000001);});"
        "reject(function(){DotNet.userUnits(0x7000000c);});"
        "reject(function(){DotNet.userUnits(0x70000001,0);});"
        "reject(function(){DotNet.userStringPool(0);});";
    static const char closed[] =
        "check(!DotNet.typeRefIs(0x01000001,'System','External'));"
        "check(!DotNet.codedTypeRefIs(5,'System','External'));"
        "check(!DotNet.memberIs(0x0a000001,'System','External','Run'));"
        "reject(function(){DotNet.sameBlob(1,5);});"
        "reject(function(){DotNet.localSignature({locals:0x11000001},[]);});"
        "reject(function(){DotNet.userUnits(0x70000001);});"
        "reject(function(){DotNet.userStringPool();});";

    image(bytes);
    run("heap names and metadata identity", bytes, names);
    run("blob identity and local signatures", bytes, signatures);
    run("UTF16 user strings and raw pool", bytes, strings);
    run("helpers reject a closed image", bytes, closed);
    printf("metadata helper groups: %u, failed: %u\n", checks, failures);
    return failures ? 1 : 0;
}
