/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Independent public binding tests. Callback metadata is an owned abstract
 * target contract; actual guest export ownership is verified by PE replay. */
#define main qualified_symbols_reused_hook_tests_main
#include "test_api_hook_callbacks.c"
#undef main

static unsigned cases;
static uint64_t primary(machine *m)
{ return m->width == 4u ? UINT64_C(0x77001000) : UINT64_C(0x140010000); }
static const char *symbols(void *context, uint64_t address)
{
    machine *m = context; uint64_t first = primary(m);
    if (address == first) return "user32.dll!MessageBoxA";
    if (address == first + 0x100u) return "oledlg.dll!#8";
    if (address == first + 0x200u) return "BareSymbol";
    if (address == first + 0x300u) return "container!inner!Leaf";
    return NULL;
}
static xxdebugscript_status resolve_symbol(void *context, const char *module, const char *name, uint64_t *address)
{
    machine *m = context; *address = 0u;
    if (strcmp(module, "user32.dll") || strcmp(name, "MessageBoxA")) return XXDEBUGSCRIPT_E_NOT_FOUND;
    *address = primary(m); return XXDEBUGSCRIPT_OK;
}
static const xxdebugscript_target_ops symbol_ops = {
    .abi_version=XXDEBUGSCRIPT_TARGET_ABI,.launch=launch,.wait_event=wait_event,.resume=resume,.terminate=terminate,
    .read_memory=read_memory,.write_memory=write_memory,.get_registers=get_regs,.set_registers=set_regs,.get_mode=mode,
    .set_breakpoint=set_bp,.remove_breakpoint=remove_bp,.resolve_symbol=resolve_symbol,.symbol_name=symbols
};
static void binding(unsigned width, const char *body, int expected)
{
    machine m; memset(&m, 0, sizeof(m)); m.width = width;
    m.regs.mode = width == 4u ? XXDEBUGSCRIPT_MODE_X86_32 : XXDEBUGSCRIPT_MODE_X86_64;
    xxdebugscript_target target = {&symbol_ops, &m};
    xxdebug_script *script = xxdebug_script_new_target(&target, __FILE__);
    const char *error = NULL; char source[0x2000]; CHECK(script != NULL);
    if (!script) return;
    snprintf(source, sizeof(source),
             "function check(x){if(!x)throw 'symbol assert';}function init(){DEBUGGER.create(function(){var p=%llu;%s;DEBUGGER.stop();});}",
             (unsigned long long)primary(&m), body);
    int success = xxdebug_script_run(script, source, strlen(source), "qualified-api-symbols", &error);
    if (success != expected) fprintf(stderr, "unexpected symbol result width=%u error=%s\n", width, error ? error : "none");
    CHECK(success == expected);
    if (!expected) { CHECK(error && *error); CHECK(error && strstr(error, "boolean")); }
    CHECK(m.terminated == 1u);
    CHECK(m.resumed == 0u && m.original == 0u && m.active == 0u); /* No mocked guest execution. */
    xxdebug_script_free(script); ++cases;
}
int main(void)
{
    static const char *invalid[] = {"undefined", "null", "0", "1", "'true'", "{}", "[]", "function(){}"};
    for (unsigned width = 4u; width <= 8u; width += 4u) {
        binding(width,
            "check(DEBUGGER.symbolName(p)==='MessageBoxA');"
            "check(DEBUGGER.symbolName(p,false)==='MessageBoxA');"
            "var full=DEBUGGER.symbolName(p,true);check(full==='user32.dll!MessageBoxA');"
            "check(DEBUGGER.resolveApi(full)===p);"
            "check(DEBUGGER.symbolName(p+0x100)==='#8');check(DEBUGGER.symbolName(p+0x100,true)==='oledlg.dll!#8');"
            "check(DEBUGGER.symbolName(p+0x200)==='BareSymbol');check(DEBUGGER.symbolName(p+0x200,true)==='BareSymbol');"
            "check(DEBUGGER.symbolName(p+0x300)==='Leaf');check(DEBUGGER.symbolName(p+0x300,true)==='container!inner!Leaf');"
            "check(DEBUGGER.symbolName(0)===null&&DEBUGGER.symbolName(0,false)===null&&DEBUGGER.symbolName(0,true)===null);"
            "check(DEBUGGER.symbolName()===null);"
            "check(DEBUGGER.symbolName(p,true,'ignored')===full);check(DEBUGGER.symbolName(p,false,'ignored')==='MessageBoxA');", 1);
        for (unsigned i = 0u; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            char body[160]; snprintf(body, sizeof(body), "DEBUGGER.symbolName(p,%s)", invalid[i]);
            binding(width, body, 0);
            snprintf(body, sizeof(body), "DEBUGGER.symbolName(0,%s)", invalid[i]);
            binding(width, body, 0);
        }
    }
    printf("API qualified symbols: %u cases, %u checks, %u failures\n", cases, checks, failures);
    return failures ? 1 : 0;
}
