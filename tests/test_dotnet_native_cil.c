/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Focused native CIL/heap tests over constructed bytes, independent of producer
 * templates and external fixture packages. */
#include "../src/xxdebugscript_dotnet.h"
#include <stdio.h>
#include <stdint.h>

static unsigned checks, failures;

static void run(const char *name, const uint8_t *bytes, size_t length, const char *body)
{
    static const uint8_t empty = 0;
    static const char prefix[] =
        "function check(v){if(!v)throw 'check failed';}"
        "function reject(fn){var raised=false;try{fn();}catch(e){raised=true;}check(raised);}"
        "function same(a,b){check(a.length==b.length);var i=0;while(i<a.length){check(a[i]==b[i]);i++;}}";
    JSCtx *js = js_new();
    xxdebugscript_dotnet *state = js ? xxdebugscript_dotnet_create(js) : NULL;
    JSVal result = js_undefined();
    int ok = 0;
    checks++;
    if (state) {
        xxdebugscript_dotnet_bind(state, bytes ? bytes : &empty, length);
        xxdebugscript_dotnet_install(state);
        ok = js_eval(js, prefix, "native-cil-assertions", &result);
        js_release(js, result); result = js_undefined();
        if (ok) ok = js_eval(js, body, name, &result);
    }
    if (!ok) {
        fprintf(stderr, "%s: %s\n", name, js ? js_error(js) : "cannot allocate context");
        failures++;
    }
    if (js) js_release(js, result);
    if (state) xxdebugscript_dotnet_free(state);
    if (js) js_free(js);
}

int main(void)
{
    static const uint8_t ret[] = {0x2a};
    static const uint8_t integers[] = {0x15,0x16,0x1e,0x1f,0x80,0x20,0,0,0,0x80,0x2a};
    static const uint8_t wide[] = {0x21,0xff,0xff,0xff,0xff,0xff,0xff,0x1f,0,0x2a};
    static const uint8_t inexact[] = {0x21,0,0,0,0,0,0,0x20,0,0x2a};
    static const uint8_t invalid_op[] = {0x24};
    static const uint8_t prefix_only[] = {0xfe};
    static const uint8_t invalid_prefix[] = {0xfe,8};
    static const uint8_t short_operand[] = {0x20,0,0,0};
    static const uint8_t branch_loop[] = {0x2b,0xfe};
    static const uint8_t branch_next[] = {0x2b,0,0x2a};
    static const uint8_t branch_end[] = {0x2b,0};
    static const uint8_t branch_before[] = {0x2b,0xfd,0x2a};
    static const uint8_t branch_middle[] = {0x2b,1,0x20,0,0,0,0,0x2a};
    static const uint8_t long_branch[] = {0x38,0,0,0,0,0x2a};
    static const uint8_t switch_good[] = {0x45,2,0,0,0,0,0,0,0,1,0,0,0,0,0x2a};
    static const uint8_t switch_empty[] = {0x45,0,0,0,0,0x2a};
    static const uint8_t switch_middle[] = {0x45,1,0,0,0,0xff,0xff,0xff,0xff,0x2a};
    static const uint8_t switch_large[] = {0x45,1,0,1,0};
    static const uint8_t switch_truncated[] = {0x45,1,0,0};
    static const uint8_t switch_missing[] = {0x45,1,0,0,0};
    static const uint8_t locals[] = {0x0c,0x13,4,0xfe,0x0e,0x34,0x12,0x12,5,0xfe,0x0d,0x78,0x56,0x2a};

    run("operand widths and primitive flags", ret, sizeof(ret),
        "check(DotNet.opWidth(0x20,false)==4);check(DotNet.opWidth(0x21,false)==8);"
        "check(DotNet.opWidth(0x45,false)==-2);check(DotNet.opWidth(0x0e,true)==2);"
        "check(DotNet.opWidth(0x24,false)==-1);check(DotNet.opWidth(8,true)==-1);"
        "reject(function(){DotNet.opWidth('32',false);});reject(function(){DotNet.opWidth(32,0);});"
        "reject(function(){DotNet.opWidth(256,false);});reject(function(){DotNet.opWidth(-1,false);});"
        "reject(function(){DotNet.opWidth(1.5,false);});reject(function(){DotNet.opWidth(0/0,false);});");
    run("integer forms", integers, sizeof(integers),
        "var m={code:0,length:11};var a=DotNet.instructions(m);check(a.length==6);same(m.targets,[]);"
        "check(DotNet.integer(m,a[0])==-1);check(DotNet.integer(m,a[1])==0);"
        "check(DotNet.integer(m,a[2])==8);check(DotNet.integer(m,a[3])==-128);"
        "check(DotNet.integer(m,a[4])==-2147483648);check(DotNet.integer(m,a[5])==null);"
        "check(a[4].value==0x80000000);check(a[4].width==5);check(DotNet.codeRead(m,6,4)==0x80000000);");
    run("exact eight-byte read", wide, sizeof(wide),
        "var m={code:0,length:10};var a=DotNet.instructions(m);check(a.length==2);"
        "check(a[0].width==9&&a[0].value==0);check(DotNet.codeRead(m,1,8)==0x1fffffffffffff);");
    run("inexact eight-byte read", inexact, sizeof(inexact),
        "var m={code:0,length:10};reject(function(){DotNet.codeRead(m,1,8);});");
    run("invalid opcode", invalid_op, sizeof(invalid_op),
        "reject(function(){DotNet.instructions({code:0,length:1});});");
    run("truncated opcode prefix", prefix_only, sizeof(prefix_only),
        "reject(function(){DotNet.instructions({code:0,length:1});});");
    run("invalid prefixed opcode", invalid_prefix, sizeof(invalid_prefix),
        "reject(function(){DotNet.instructions({code:0,length:2});});");
    run("truncated integer operand", short_operand, sizeof(short_operand),
        "reject(function(){DotNet.instructions({code:0,length:4});});");
    run("negative branch target at instruction start", branch_loop, sizeof(branch_loop),
        "var m={code:0,length:2};var a=DotNet.instructions(m);same(m.targets,[0]);"
        "check(DotNet.branchTarget(m,a[0])==0);");
    run("forward branch and replacement boundaries", branch_next, sizeof(branch_next),
        "var m={code:0,length:3,extra:false};var a=DotNet.instructions(m);same(m.targets,[2]);"
        "check(DotNet.branchTarget(m,a[0])==2);DotNet.safeSpan(m,0,2);DotNet.safeSpan(m,2,3);"
        "reject(function(){DotNet.safeSpan(m,0,3);});reject(function(){DotNet.safeSpan(m,2,2);});"
        "reject(function(){DotNet.safeSpan(m,0,1);});m.targets=[];reject(function(){DotNet.safeSpan(m,0,3);});"
        "m.extra=true;reject(function(){DotNet.safeSpan(m,0,2);});");
    run("branch to method end rejected", branch_end, sizeof(branch_end),
        "reject(function(){DotNet.instructions({code:0,length:2});});");
    run("branch before method rejected", branch_before, sizeof(branch_before),
        "reject(function(){DotNet.instructions({code:0,length:3});});");
    run("branch into operand rejected", branch_middle, sizeof(branch_middle),
        "reject(function(){DotNet.instructions({code:0,length:8});});");
    run("long branch", long_branch, sizeof(long_branch),
        "var m={code:0,length:6};var a=DotNet.instructions(m);same(m.targets,[5]);"
        "check(a[0].width==5);check(DotNet.branchTarget(m,a[0])==5);"
        "reject(function(){DotNet.branchTarget(m,{at:0,op:0x38,width:2});});");
    run("switch boundaries", switch_good, sizeof(switch_good),
        "var m={code:0,length:15};var a=DotNet.instructions(m);same(m.targets,[13,14]);"
        "check(a[0].width==13&&a.length==3);");
    run("zero case switch", switch_empty, sizeof(switch_empty),
        "var m={code:0,length:6};var a=DotNet.instructions(m);same(m.targets,[]);check(a[0].width==5);");
    run("switch into operand rejected", switch_middle, sizeof(switch_middle),
        "reject(function(){DotNet.instructions({code:0,length:10});});");
    run("switch count bound", switch_large, sizeof(switch_large),
        "reject(function(){DotNet.instructions({code:0,length:5});});");
    run("truncated switch count", switch_truncated, sizeof(switch_truncated),
        "reject(function(){DotNet.instructions({code:0,length:4});});");
    run("missing switch entries", switch_missing, sizeof(switch_missing),
        "reject(function(){DotNet.instructions({code:0,length:5});});");
    run("CIL operand range and exact argument types", ret, sizeof(ret),
        "var m={code:0,length:1};check(DotNet.codeRead(m,0,1)==0x2a);"
        "reject(function(){DotNet.codeRead(m,0,0);});reject(function(){DotNet.codeRead(m,0,9);});"
        "reject(function(){DotNet.codeRead(m,1,1);});reject(function(){DotNet.codeRead(m,-1,1);});"
        "reject(function(){DotNet.codeRead(m,0.5,1);});reject(function(){DotNet.codeRead(m,0,'1');});"
        "reject(function(){DotNet.instructions({code:-1,length:1});});"
        "reject(function(){DotNet.instructions({code:0,length:2});});"
        "reject(function(){DotNet.instructions({code:0,length:0x1000001});});"
        "reject(function(){DotNet.instructions({code:0/0,length:1});});"
        "reject(function(){DotNet.instructions({code:1/0,length:1});});");
    run("empty method instruction list", ret, sizeof(ret),
        "var m={code:1,length:0};same(DotNet.instructions(m),[]);same(m.targets,[]);");
    run("byte templates and wildcard", ret, sizeof(ret),
        "var m={code:0,length:1};check(DotNet.match(m,[0x2a]));check(DotNet.match(m,[-1]));"
        "check(!DotNet.match(m,[0]));check(!DotNet.match(m,[]));"
        "reject(function(){DotNet.match(m,{length:1,0:0x2a});});"
        "reject(function(){DotNet.match(m,[256]);});reject(function(){DotNet.match(m,new Array(1));});"
        "reject(function(){DotNet.match(m,['42']);});");
    run("local variable operands", locals, sizeof(locals),
        "var m={code:0,length:14};var a=DotNet.instructions(m);check(a.length==6);"
        "check(DotNet.localIndex(m,a[0],true)==2);check(DotNet.localIndex(m,a[1],true)==4);"
        "check(DotNet.localIndex(m,a[2],true)==0x1234);check(DotNet.localIndex(m,a[3],false)==5);"
        "check(DotNet.localIndex(m,a[4],false)==0x5678);check(DotNet.localIndex(m,a[5],false)==-1);"
        "reject(function(){DotNet.localIndex(m,a[0],1);});");
    run("canonical UTF8 scalars and selected subrange", NULL, 0,
        "same(DotNet.utf16([0,65,0xc3,0xa9,0xe4,0xb8,0x96,0xf0,0x9f,0x8c,0x8d],0,11),"
        "[0,65,0xe9,0x4e16,0xd83c,0xdf0d]);same(DotNet.utf16([],0,0),[]);"
        "same(DotNet.utf16([65,255],0,1),[65]);");
    run("malformed UTF8 scalar encodings", NULL, 0,
        "var bad=[[0xc0,0x80],[0xc1,0x80],[0xe0,0x80,0x80],[0xf0,0x80,0x80,0x80],"
        "[0xed,0xa0,0x80],[0xf4,0x90,0x80,0x80],[0x80],[0xff],[0xf5,0x80,0x80,0x80],"
        "[0xc2],[0xe4,0x80],[0xc3,65]];var i=0;while(i<bad.length){"
        "(function(a){reject(function(){DotNet.utf16(a,0,a.length);});})(bad[i]);i++;}");
    run("UTF8 primitive array values and bounds", NULL, 0,
        "reject(function(){DotNet.utf16({length:1,0:65},0,1);});"
        "reject(function(){DotNet.utf16([256],0,1);});reject(function(){DotNet.utf16([-1],0,1);});"
        "reject(function(){DotNet.utf16(['65'],0,1);});reject(function(){DotNet.utf16([0/0],0,1);});"
        "reject(function(){DotNet.utf16(new Array(1),0,1);});"
        "reject(function(){DotNet.utf16([65],0,2);});reject(function(){DotNet.utf16([65],-1,1);});"
        "reject(function(){DotNet.utf16([65],0.5,0);});");
    run("#US token bytes, flags and empty string", NULL, 0,
        "var p=[0];check(DotNet.appendString(p,[])==0x70000001);same(p,[0,1,0]);"
        "check(DotNet.appendString(p,[65])==0x70000003);same(p,[0,1,0,3,65,0,0]);"
        "var q=[0];DotNet.appendString(q,[0x100,0xd800]);same(q,[0,5,0,1,0,0xd8,1]);"
        "var r=[0];DotNet.appendString(r,[7]);same(r,[0,3,7,0,1]);");
    run("#US compressed length thresholds", NULL, 0,
        "var sizes=[63,64,8191,8192],expected=[[0x7f],[0x80,0x81],[0xbf,0xff],[0xc0,0,0x40,1]],i=0;"
        "while(i<sizes.length){var u=[],j=0;while(j<sizes[i]){u.push(65);j++;}var p=[0];"
        "check(DotNet.appendString(p,u)==0x70000001);j=0;while(j<expected[i].length){check(p[j+1]==expected[i][j]);j++;}i++;}");
    run("#US invalid arrays leave pool unchanged", NULL, 0,
        "var p=[0];reject(function(){DotNet.appendString(p,[0x10000]);});same(p,[0]);"
        "reject(function(){DotNet.appendString(p,[-1]);});same(p,[0]);"
        "reject(function(){DotNet.appendString(p,new Array(1));});same(p,[0]);"
        "reject(function(){DotNet.appendString(p,{length:1,0:65});});same(p,[0]);"
        "reject(function(){DotNet.appendString({length:1,0:0},[65]);});"
        "reject(function(){DotNet.appendString([],[65]);});reject(function(){DotNet.appendString([1],[65]);});"
        "reject(function(){DotNet.appendString([256],[65]);});"
        "reject(function(){DotNet.appendString(new Array(0xffffff),[]);});");
    printf("native .NET CIL/heap groups: %u, failed: %u\n", checks, failures);
    return failures ? 1 : 0;
}
