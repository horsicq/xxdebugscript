/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Options are tested through the public API and real interpreter, with an
 * engine-independent mock. Inspection cases must never touch target ops. */
#include <xxdebugscript/xxdebugscript.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;
#define CHECK(condition) do { ++checks; if (!(condition)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); ++failures; \
} } while (0)

typedef struct mock_target {
    xxdebug_script *script;
    unsigned calls, destroyed, event_index;
    int active_test, rejected_active_setter;
} mock_target;

static void mock_destroy(void *context) { ++((mock_target *)context)->destroyed; }
static xxdebugscript_status mock_launch(void *context, const xxdebugscript_launch_options *options)
{
    mock_target *target = (mock_target *)context;
    const char *error = NULL;
    (void)options;
    ++target->calls;
    if (!target->active_test) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    target->rejected_active_setter = !xxdebug_script_set_options(target->script, "KEY=changed;NEW=value", &error);
    CHECK(target->rejected_active_setter && error && *error);
    return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status mock_wait(void *context, xxdebugscript_event *event)
{
    mock_target *target = (mock_target *)context;
    ++target->calls;
    if (!target->active_test || target->event_index > 1) return XXDEBUGSCRIPT_E_STATE;
    memset(event, 0, sizeof(*event));
    if (target->event_index++ == 0) {
        event->kind = XXDEBUGSCRIPT_EVENT_CREATED;
        event->image_base = event->entry = 0x1000;
        event->image_size = 0x1000;
        event->mode = XXDEBUGSCRIPT_MODE_X86_64;
    } else {
        event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
        event->exit_code = 0;
    }
    return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status mock_resume(void *context, int step)
{
    mock_target *target = (mock_target *)context;
    ++target->calls;
    CHECK(target->active_test && !step);
    return target->active_test ? XXDEBUGSCRIPT_OK : XXDEBUGSCRIPT_E_UNSUPPORTED;
}
static xxdebugscript_status mock_terminate(void *context, int code)
{ (void)code; ++((mock_target *)context)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status mock_read(void *context, uint64_t address, void *buffer, size_t size, size_t *read)
{
    (void)address; (void)buffer; (void)size;
    ++((mock_target *)context)->calls; *read = 0; return XXDEBUGSCRIPT_E_UNSUPPORTED;
}
static xxdebugscript_status mock_write(void *context, uint64_t address, const void *buffer, size_t size, size_t *written)
{
    (void)address; (void)buffer; (void)size;
    ++((mock_target *)context)->calls; *written = 0; return XXDEBUGSCRIPT_E_UNSUPPORTED;
}
static xxdebugscript_status mock_get_regs(void *context, xxdebugscript_registers *registers)
{ (void)registers; ++((mock_target *)context)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status mock_set_regs(void *context, const xxdebugscript_registers *registers)
{ (void)registers; ++((mock_target *)context)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status mock_mode(void *context, xxdebugscript_mode *mode)
{ (void)mode; ++((mock_target *)context)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }
static xxdebugscript_status mock_set_bp(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id)
{
    (void)type; (void)address; (void)size; (void)id;
    ++((mock_target *)context)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED;
}
static xxdebugscript_status mock_remove_bp(void *context, uint32_t id)
{ (void)id; ++((mock_target *)context)->calls; return XXDEBUGSCRIPT_E_UNSUPPORTED; }

static const xxdebugscript_target_ops mock_ops = {
    .abi_version = XXDEBUGSCRIPT_TARGET_ABI,
    .destroy = mock_destroy, .launch = mock_launch, .wait_event = mock_wait,
    .resume = mock_resume, .terminate = mock_terminate,
    .read_memory = mock_read, .write_memory = mock_write,
    .get_registers = mock_get_regs, .set_registers = mock_set_regs,
    .get_mode = mock_mode, .set_breakpoint = mock_set_bp, .remove_breakpoint = mock_remove_bp
};

static xxdebug_script *fresh(mock_target *target)
{
    xxdebugscript_target descriptor = {&mock_ops, target};
    memset(target, 0, sizeof(*target));
    target->script = xxdebug_script_new_target(&descriptor, "__xxdebugscript_options_no_input__");
    CHECK(target->script != NULL);
    return target->script;
}

static void finish(mock_target *target)
{
    if (!target->script) return;
    CHECK(target->active_test ? target->calls == 4 : target->calls == 0);
    xxdebug_script_free(target->script);
    CHECK(target->destroyed == 1);
    target->script = NULL;
}

static void setter(xxdebug_script *script, const char *text, int success)
{
    const char *error = "not cleared";
    int ok = xxdebug_script_set_options(script, text, &error);
    if (ok != success) fprintf(stderr, "set_options unexpected result: %s\n", error ? error : "no error");
    CHECK(ok == success);
    CHECK(success ? error == NULL : error && *error);
}

static void run_source(xxdebug_script *script, const char *source, const char *name, int success)
{
    const char *error = "not cleared";
    int ok = xxdebug_script_run(script, source, strlen(source), name, &error);
    if (ok != success) fprintf(stderr, "%s unexpected result: %s\n", name, error ? error : "no error");
    CHECK(ok == success);
    CHECK(success ? error == NULL : error && *error);
}

static void backward_compatibility(void)
{
    mock_target target;
    xxdebug_script *script = fresh(&target);
    if (!script) return;
    run_source(script,
        "function init() { if (DEBUGGER.getOption('MISSING') !== undefined) throw 'unknown option'; }",
        "no-default-hook", 1);
    CHECK(xxdebug_script_exit_code(script) == -1);
    run_source(script,
        "var typoCalled = false;"
        "function getDefaultOPtions() { typoCalled = true; return 'TYPO=1'; }"
        "function init() {"
        " if (typoCalled || DEBUGGER.getOption('TYPO') !== undefined) throw 'noncanonical hook called';"
        "}", "noncanonical-hook-ignored", 1);
    finish(&target);
}

static void defaults_and_precedence(void)
{
    mock_target target;
    xxdebug_script *script = fresh(&target);
    if (!script) return;
    setter(script, "SHOW=false;COUNT=9;HOST_ONLY=caller", 1);
    run_source(script,
        "var stage = 0;"
        "if (DEBUGGER.getOption('SHOW') !== false || DEBUGGER.getOption('ONLY_DEFAULT') !== undefined)"
        " throw 'top-level must see only caller options';"
        "function getDefaultOptions() {"
        " if (stage !== 0) throw 'default hook order'; stage = 1;"
        " return 'SHOW=true;COUNT=1;COUNT=2;ONLY_DEFAULT=present;EMPTY=;Case=upper;case=lower';"
        "}"
        "function init() {"
        " if (stage !== 1) throw 'defaults were not called before init';"
        " if (DEBUGGER.getOption('SHOW')) throw 'false became a truthy string';"
        " if (DEBUGGER.getOption('SHOW') !== false || DEBUGGER.getOption('COUNT') !== 9) throw 'override precedence';"
        " if (DEBUGGER.getOption('HOST_ONLY') !== 'caller' || DEBUGGER.getOption('ONLY_DEFAULT') !== 'present') throw 'option merge';"
        " if (DEBUGGER.getOption('EMPTY') !== '' || DEBUGGER.getOption('MISSING') !== undefined) throw 'empty/unknown';"
        " if (DEBUGGER.getOption('Case') !== 'upper' || DEBUGGER.getOption('case') !== 'lower' || DEBUGGER.getOption('CASE') !== undefined) throw 'key case';"
        "}", "defaults-before-init-and-overrides", 1);
    finish(&target);
}

static void typed_values(void)
{
    static const char text[] =
        " ; ; ENABLED=true; DISABLED=false; QUOTED_FALSE=\"false\";"
        "N=42;NEG=-2.5;SCI=1.25e+2;HEX=0x2a;NHEX=-0x10;PHEX=+0x10;DOT=.5;"
        "MAX=9007199254740991;MIN=-9007199254740991;EMPTY=;QEMPTY='';"
        "BARE= alpha beta ;EQ=left=right;SEMI='a;b=c';SPACES='  x  ';"
        "NL='left\\nright';TAB='a\\tb';CR='a\\rb';"
        "BS='C:\\\\tmp\\\\out';PATH=C:\\tmp\\out.exe;"
        "SQUOTE='it\\'s';DQUOTE=\"a\\\"b\";"
        "UPPER=True;QNUMBER='123';QNONFINITE='Infinity';DUP=1;DUP=2;;;";
    mock_target target;
    xxdebug_script *script = fresh(&target);
    if (!script) return;
    setter(script, text, 1);
    run_source(script,
        "function require(v) { if (!v) throw 'typed option mismatch'; }"
        "function init() {"
        " require(DEBUGGER.getOption('ENABLED') === true);"
        " require(DEBUGGER.getOption('DISABLED') === false);"
        " if (DEBUGGER.getOption('DISABLED')) throw 'false is truthy';"
        " require(DEBUGGER.getOption('QUOTED_FALSE') === 'false');"
        " require(DEBUGGER.getOption('N') === 42 && DEBUGGER.getOption('NEG') === -2.5);"
        " require(DEBUGGER.getOption('SCI') === 125 && DEBUGGER.getOption('HEX') === 42);"
        " require(DEBUGGER.getOption('NHEX') === -16 && DEBUGGER.getOption('PHEX') === 16);"
        " require(DEBUGGER.getOption('DOT') === .5);"
        " require(DEBUGGER.getOption('MAX') === 9007199254740991 && DEBUGGER.getOption('MIN') === -9007199254740991);"
        " require(DEBUGGER.getOption('EMPTY') === '' && DEBUGGER.getOption('QEMPTY') === '');"
        " require(DEBUGGER.getOption('BARE') === 'alpha beta' && DEBUGGER.getOption('EQ') === 'left=right');"
        " require(DEBUGGER.getOption('SEMI') === 'a;b=c' && DEBUGGER.getOption('SPACES') === '  x  ');"
        " require(DEBUGGER.getOption('NL') === 'left\\nright' && DEBUGGER.getOption('TAB') === 'a\\tb');"
        " require(DEBUGGER.getOption('CR') === 'a\\rb');"
        " require(DEBUGGER.getOption('BS') === 'C:\\\\tmp\\\\out');"
        " require(DEBUGGER.getOption('PATH') === 'C:\\\\tmp\\\\out.exe');"
        " require(DEBUGGER.getOption('SQUOTE') === \"it's\" && DEBUGGER.getOption('DQUOTE') === 'a\"b');"
        " require(DEBUGGER.getOption('UPPER') === 'True' && DEBUGGER.getOption('QNUMBER') === '123');"
        " require(DEBUGGER.getOption('QNONFINITE') === 'Infinity' && DEBUGGER.getOption('DUP') === 2);"
        "}", "typed-values-and-quoted-escapes", 1);
    finish(&target);
}

static void never_evaluate_values(void)
{
    mock_target target;
    xxdebug_script *script = fresh(&target);
    if (!script) return;
    setter(script, "EXPR=(sideEffect=99);CALL=DEBUGGER.stop()", 1);
    run_source(script,
        "var sideEffect = 0;"
        "function init() {"
        " if (sideEffect !== 0 || DEBUGGER.getOption('EXPR') !== '(sideEffect=99)') throw 'option was evaluated';"
        " if (DEBUGGER.getOption('CALL') !== 'DEBUGGER.stop()') throw 'call text changed';"
        "}", "option-values-are-data", 1);
    finish(&target);
}

static void malformed_overrides_are_atomic(void)
{
    static const char *bad[] = {
        "KEEP=9;BROKEN", "KEEP=9;=value", "KEEP=9;1KEY=value", "KEEP=9;BAD-KEY=value",
        "KEEP=9;BAD KEY=value", "KEEP=9;caf\xc3\xa9=value", "KEEP=9;Q='unterminated",
        "KEEP=9;Q=\"value\"junk", "KEEP=9;Q='bad\\q'", "KEEP=9;Q='bad\\",
        "KEEP=9;N=1e309", "KEEP=9;N=9007199254740992", "KEEP=9;N=-9007199254740992",
        "KEEP=9;N=1e", "KEEP=9;N=12xyz", "KEEP=9;N=0xzz", "KEEP=9;N=NaN",
        "KEEP=9;N=Infinity", "KEEP=9;N=-Infinity", "KEEP=9;N=0x20000000000000"
    };
    size_t i;
    mock_target target;
    xxdebug_script *script = fresh(&target);
    if (!script) return;
    setter(script, "KEEP=7;STILL=original", 1);
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        setter(script, bad[i], 0);
        run_source(script,
            "function init() {"
            " if (DEBUGGER.getOption('KEEP') !== 7 || DEBUGGER.getOption('STILL') !== 'original' ||"
            " DEBUGGER.getOption('N') !== undefined) throw 'failed setter changed overrides';"
            "}", "malformed-setter-retains-prior-options", 1);
    }
    finish(&target);
}

static void malformed_defaults_fail_before_init(void)
{
    static const char *bad[] = {
        "function getDefaultOptions() { return 42; }",
        "function getDefaultOptions() { return false; }",
        "function getDefaultOptions() { return null; }",
        "function getDefaultOptions() { return undefined; }",
        "function getDefaultOptions() { return {}; }",
        "var getDefaultOptions = 7;",
        "function getDefaultOptions() { throw 'default hook exploded'; }",
        "function getDefaultOptions() { return 'PARTIAL=1;BROKEN'; }",
        "function getDefaultOptions() { return \"Q='bad\\\\q'\"; }"
    };
    size_t i;
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        char source[1024];
        mock_target target;
        xxdebug_script *script = fresh(&target);
        if (!script) continue;
        setter(script, "KEEP=host", 1);
        snprintf(source, sizeof(source), "%s\nfunction init() { DEBUGGER.readU8(0); throw 'init must not run'; }", bad[i]);
        run_source(script, source, "invalid-default-hook-before-init", 0);
        CHECK(target.calls == 0);
        run_source(script,
            "function init() {"
            " if (DEBUGGER.getOption('KEEP') !== 'host' || DEBUGGER.getOption('PARTIAL') !== undefined)"
            " throw 'default failure corrupted host options';"
            "}", "recover-after-invalid-default-hook", 1);
        finish(&target);
    }
}

static void replacement_clear_refresh_and_isolation(void)
{
    static const char first[] =
        "function getDefaultOptions() { return 'HOST=default;REFRESH=first'; }"
        "function init() { if (DEBUGGER.getOption('HOST') !== 'override' || DEBUGGER.getOption('REFRESH') !== 'first') throw 'first defaults'; }";
    static const char defaults_only[] =
        "function getDefaultOptions() { return 'HOST=default;REFRESH=second'; }"
        "function init() { if (DEBUGGER.getOption('HOST') !== 'default' || DEBUGGER.getOption('REFRESH') !== 'second') throw 'cleared overrides/default refresh'; }";
    mock_target target, other;
    xxdebug_script *script = fresh(&target), *second;
    if (!script) return;
    setter(script, "HOST=override;SECRET=private", 1);
    run_source(script, first, "initial-defaults", 1);
    run_source(script,
        "if (DEBUGGER.getOption('REFRESH') !== undefined) throw 'stale top-level defaults';"
        "function init() {"
        " if (DEBUGGER.getOption('REFRESH') !== undefined || DEBUGGER.getOption('HOST') !== 'override') throw 'stale hook reused';"
        "}", "repeated-run-with-no-hook", 1);
    setter(script, NULL, 1);
    run_source(script, defaults_only, "null-clears-overrides", 1);
    setter(script, "HOST=override;REMOVED=old", 1);
    setter(script, "HOST=replacement", 1);
    run_source(script,
        "function init() { if (DEBUGGER.getOption('HOST') !== 'replacement' || DEBUGGER.getOption('REMOVED') !== undefined) throw 'setter did not replace map'; }",
        "setter-replaces-instead-of-merges", 1);
    setter(script, "", 1);
    run_source(script, defaults_only, "empty-clears-overrides", 1);
    second = fresh(&other);
    if (second) {
        run_source(second,
            "function init() { if (DEBUGGER.getOption('HOST') !== undefined || DEBUGGER.getOption('SECRET') !== undefined || DEBUGGER.getOption('REFRESH') !== undefined) throw 'options leaked across scripts'; }",
            "fresh-script-isolation", 1);
        finish(&other);
    }
    finish(&target);
}

static void size_and_count_limits(void)
{
    const size_t limit = 1048576;
    char *text = (char *)malloc(limit + 2);
    char *keys = (char *)malloc(65536);
    size_t length = 0, base_length;
    unsigned i;
    mock_target target;
    xxdebug_script *script = fresh(&target);
    CHECK(text != NULL && keys != NULL);
    if (!script || !text || !keys) { free(text); free(keys); if (script) finish(&target); return; }
    memcpy(text, "BIG=", 4);
    memset(text + 4, 'a', limit - 4);
    text[limit] = 0;
    setter(script, text, 1);
    text[limit] = 'a'; text[limit + 1] = 0;
    setter(script, text, 0);
    run_source(script,
        "function init() { if (DEBUGGER.getOption('BIG').length !== 1048572) throw '1 MiB limit/atomic retention'; }",
        "text-size-limit-retains-last-valid-map", 1);
    for (i = 0; i < 1024; ++i)
        length += (size_t)snprintf(keys + length, 65536 - length, "K%u=%u;", i, i);
    base_length = length;
    memcpy(keys + length, "K0=999", sizeof("K0=999"));
    setter(script, keys, 1);  /* Duplicate keys do not consume the distinct-key budget. */
    memcpy(keys + base_length, "OVER_LIMIT=1", sizeof("OVER_LIMIT=1"));
    setter(script, keys, 0);
    run_source(script,
        "function init() { if (DEBUGGER.getOption('K0') !== 999 || DEBUGGER.getOption('K1023') !== 1023 || DEBUGGER.getOption('OVER_LIMIT') !== undefined) throw '1024-key limit/atomic retention'; }",
        "distinct-key-limit-and-duplicate-update", 1);
    free(text); free(keys);
    finish(&target);
}

static void active_session_rejects_setter(void)
{
    mock_target target;
    xxdebug_script *script = fresh(&target);
    if (!script) return;
    setter(script, "KEY=original", 1);
    target.active_test = 1;
    run_source(script,
        "function init() { DEBUGGER.create(created); }"
        "function created() { if (DEBUGGER.getOption('KEY') !== 'original' || DEBUGGER.getOption('NEW') !== undefined) throw 'active setter changed options'; }",
        "active-session-setter-is-rejected", 1);
    CHECK(target.rejected_active_setter);
    CHECK(xxdebug_script_exit_code(script) == 0);
    finish(&target);
}

int main(void)
{
    backward_compatibility();
    defaults_and_precedence();
    typed_values();
    never_evaluate_values();
    malformed_overrides_are_atomic();
    malformed_defaults_fail_before_init();
    replacement_clear_refresh_and_isolation();
    size_and_count_limits();
    active_session_rejects_setter();
    printf("options: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
