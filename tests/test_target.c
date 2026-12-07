/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Exercise the engine-independent target contract and optional adapters. */
#include <xxdebugscript/xxdebugscript.h>

#if XXDEBUGSCRIPT_WITH_XXDEBUG
#include <xxdebugscript/xxdebugscript_xxdebug.h>
#endif
#if XXDEBUGSCRIPT_WITH_XXEMUL
#include <xxdebugscript/xxdebugscript_xxemul.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;
#define CHECK(condition) do { \
    ++checks; \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        ++failures; \
    } \
} while (0)

typedef struct fake_target {
    unsigned char memory[64];
    xxdebugscript_registers registers;
    unsigned event_index, resume_count, step_count;
    unsigned next_id, removed, active;
    size_t maximum_read;
    unsigned read_calls;
    int launched, terminated, destroyed;
    xxdebugscript_bp_type bp_type[4];
    uint64_t bp_address[4];
    uint32_t bp_size[4];
} fake_target;

static void fake_destroy(void *context)
{
    ++((fake_target *)context)->destroyed;
}

static xxdebugscript_status fake_launch(void *context, const xxdebugscript_launch_options *options)
{
    fake_target *f = (fake_target *)context;
    CHECK(options && options->path);
    CHECK(options->format == XXDEBUGSCRIPT_FORMAT_PE64);
    CHECK(options->flags == XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT);
    CHECK(options->argc == 2);
    CHECK(options->argv && !strcmp(options->argv[1], "argument with spaces"));
    CHECK(options->working_directory && !strcmp(options->working_directory, "."));
    f->launched = 1;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_wait(void *context, xxdebugscript_event *event)
{
    fake_target *f = (fake_target *)context;
    if (!f->launched) return XXDEBUGSCRIPT_E_STATE;
    memset(event, 0, sizeof(*event));
    switch (f->event_index++) {
        case 0:
            event->kind = XXDEBUGSCRIPT_EVENT_CREATED;
            event->image_base = 0x1000;
            event->image_size = sizeof(f->memory);
            event->entry = f->registers.pc;
            event->mode = XXDEBUGSCRIPT_MODE_X86_64;
            break;
        case 1:
            CHECK(f->resume_count == 1 && f->step_count == 1);
            f->registers.ip = f->registers.pc = 0x1011;
            event->kind = XXDEBUGSCRIPT_EVENT_STEP;
            event->address = f->registers.pc;
            break;
        case 2:
            CHECK(f->resume_count == 2 && (f->active & (1u << 2)));
            f->registers.ip = f->registers.pc = 0x1012;
            event->kind = XXDEBUGSCRIPT_EVENT_BREAKPOINT;
            event->breakpoint_id = 2;
            event->address = f->registers.pc;
            break;
        case 3:
            CHECK(f->resume_count == 3);
            CHECK(!(f->active & (1u << 2)) && (f->active & (1u << 3)));
            event->kind = XXDEBUGSCRIPT_EVENT_WATCHPOINT;
            event->breakpoint_id = 3;
            event->address = 0x1020;
            break;
        case 4:
            CHECK(f->terminated);
            CHECK(f->active == 0);
            event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
            event->exit_code = 0;
            break;
        default: return XXDEBUGSCRIPT_E_STATE;
    }
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_resume(void *context, int step)
{
    fake_target *f = (fake_target *)context;
    CHECK(!f->terminated);
    CHECK(step == (f->resume_count == 0));
    ++f->resume_count;
    f->step_count += step != 0;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_terminate(void *context, int exit_code)
{
    fake_target *f = (fake_target *)context;
    CHECK(exit_code == 0);
    f->terminated = 1;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_read(void *context, uint64_t address, void *buffer, size_t size, size_t *read)
{
    fake_target *f = (fake_target *)context;
    *read = 0;
    if (address < 0x1000 || size > sizeof(f->memory) || address - 0x1000 > sizeof(f->memory) - size)
        return XXDEBUGSCRIPT_E_ACCESS;
    if (f->maximum_read && size > f->maximum_read) size = f->maximum_read;
    memcpy(buffer, f->memory + (size_t)(address - 0x1000), size);
    *read = size;
    ++f->read_calls;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_write(void *context, uint64_t address, const void *buffer, size_t size, size_t *written)
{
    fake_target *f = (fake_target *)context;
    *written = 0;
    if (address < 0x1000 || size > sizeof(f->memory) || address - 0x1000 > sizeof(f->memory) - size)
        return XXDEBUGSCRIPT_E_ACCESS;
    memcpy(f->memory + (size_t)(address - 0x1000), buffer, size);
    *written = size;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_get_registers(void *context, xxdebugscript_registers *registers)
{
    *registers = ((fake_target *)context)->registers;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_set_registers(void *context, const xxdebugscript_registers *registers)
{
    ((fake_target *)context)->registers = *registers;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_mode(void *context, xxdebugscript_mode *mode)
{
    (void)context;
    *mode = XXDEBUGSCRIPT_MODE_X86_64;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_set_breakpoint(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id)
{
    fake_target *f = (fake_target *)context;
    if (f->next_id >= 3) return XXDEBUGSCRIPT_E_STATE;
    *id = ++f->next_id;
    f->bp_type[*id] = type;
    f->bp_address[*id] = address;
    f->bp_size[*id] = size;
    f->active |= 1u << *id;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status fake_remove_breakpoint(void *context, uint32_t id)
{
    fake_target *f = (fake_target *)context;
    if (id > 3 || !(f->active & (1u << id))) return XXDEBUGSCRIPT_E_NOT_FOUND;
    f->active &= ~(1u << id);
    ++f->removed;
    return XXDEBUGSCRIPT_OK;
}

static const xxdebugscript_target_ops fake_ops = {
    .abi_version = XXDEBUGSCRIPT_TARGET_ABI,
    .destroy = fake_destroy,
    .launch = fake_launch,
    .wait_event = fake_wait,
    .resume = fake_resume,
    .terminate = fake_terminate,
    .read_memory = fake_read,
    .write_memory = fake_write,
    .get_registers = fake_get_registers,
    .set_registers = fake_set_registers,
    .get_mode = fake_mode,
    .set_breakpoint = fake_set_breakpoint,
    .remove_breakpoint = fake_remove_breakpoint
};

static void validate_contract(const char *path)
{
    fake_target f = {0};
    xxdebugscript_target_ops ops;
    xxdebugscript_target target = {&ops, &f};
    CHECK(xxdebug_script_new_target(NULL, path) == NULL);
    ops = fake_ops;
    ops.abi_version = XXDEBUGSCRIPT_TARGET_ABI + 1;
    CHECK(xxdebug_script_new_target(&target, path) == NULL);
    CHECK(f.destroyed == 0);
#define REQUIRE_OPERATION(operation) do { \
    ops = fake_ops; \
    ops.operation = NULL; \
    CHECK(xxdebug_script_new_target(&target, path) == NULL); \
    CHECK(f.destroyed == 0); \
} while (0)
    REQUIRE_OPERATION(launch);
    REQUIRE_OPERATION(wait_event);
    REQUIRE_OPERATION(resume);
    REQUIRE_OPERATION(terminate);
    REQUIRE_OPERATION(read_memory);
    REQUIRE_OPERATION(write_memory);
    REQUIRE_OPERATION(get_registers);
    REQUIRE_OPERATION(set_registers);
    REQUIRE_OPERATION(get_mode);
    REQUIRE_OPERATION(set_breakpoint);
    REQUIRE_OPERATION(remove_breakpoint);
#undef REQUIRE_OPERATION
    target.ops = &fake_ops;
    CHECK(xxdebug_script_new_target(&target, NULL) == NULL);
    CHECK(f.destroyed == 0);
    xxdebugscript_target_dispose(&target);
    CHECK(f.destroyed == 1);
    CHECK(target.ops == NULL && target.context == NULL);
    xxdebugscript_target_dispose(&target);
    CHECK(f.destroyed == 1);
}

static void generic_session(const char *path)
{
    static const char source[] =
        "var stage = 0;\n"
        "function require(v) { if (!v) throw 'target contract'; }\n"
        "function init() { DEBUGGER.create(created); }\n"
        "function created() {\n"
        " require(stage === 0 && DEBUGGER.imageBase() === 0x1000);\n"
        " require(DEBUGGER.pointerSize() === 8 && DEBUGGER.ip() === 0x1010);\n"
        " require(DEBUGGER.readU32(0x1004) === 0x11223344);\n"
        " require(DEBUGGER.writeU32(0x1004, 0xaabbccdd));\n"
        " require(DEBUGGER.readU32(0x1004) === 0xaabbccdd);\n"
        " require(DEBUGGER.reg('rax') === 0x99);\n"
        " require(DEBUGGER.setReg('rax', 0x1234));\n"
        " require(DEBUGGER.reg('rax') === 0x1234);\n"
        " require(DEBUGGER.findSignature('aa ?? cc', 0x1000, 64) === 0x1030);\n"
        " var unused = DEBUGGER.setBreakpoint(0x1038, unexpected);\n"
        " DEBUGGER.removeBreakpoint(unused);\n"
        " DEBUGGER.setBreakpointOnce(0x1012, breakpoint);\n"
        " DEBUGGER.setWriteWatch(0x1020, 4, watchpoint, 1);\n"
        " DEBUGGER.onStep(stepped); stage = 1; DEBUGGER.step();\n"
        "}\n"
        "function unexpected() { throw 'removed breakpoint fired'; }\n"
        "function stepped() {\n"
        " require(stage === 1 && DEBUGGER.ip() === 0x1011);\n"
        " stage = 2; DEBUGGER.cont();\n"
        "}\n"
        "function breakpoint() { require(stage === 2); stage = 3; }\n"
        "function watchpoint() { require(stage === 3); stage = 4; DEBUGGER.stop(); }\n";
    fake_target f = {0};
    xxdebugscript_target target = {&fake_ops, &f};
    xxdebug_script *script;
    const char *error = NULL;
    const char *args[] = {path, "argument with spaces"};
    f.registers.mode = XXDEBUGSCRIPT_MODE_X86_64;
    f.registers.ip = f.registers.pc = 0x1010;
    f.registers.gpr[0] = 0x99;
    f.registers.gpr[30] = 0x9876;
    f.registers.sp = 0x2000;
    f.registers.flags = 0x202;
    f.memory[4] = 0x44; f.memory[5] = 0x33;
    f.memory[6] = 0x22; f.memory[7] = 0x11;
    f.memory[48] = 0xaa; f.memory[49] = 0xbb; f.memory[50] = 0xcc;
    script = xxdebug_script_new_target(&target, path);
    CHECK(script != NULL);
    if (!script) return;
    CHECK(f.destroyed == 0);
    xxdebug_script_set_launch(script, XXDEBUGSCRIPT_FORMAT_PE64,
        XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT, 2, args, ".");
    if (!xxdebug_script_run(script, source, sizeof(source) - 1, "abstract-target", &error)) {
        fprintf(stderr, "abstract target: %s\n", error ? error : "unknown error");
        CHECK(0);
    }
    CHECK(xxdebug_script_exit_code(script) == 0);
    CHECK(f.launched && f.terminated && f.event_index == 5);
    CHECK(f.resume_count == 3 && f.step_count == 1);
    CHECK(f.removed == 3 && f.active == 0);
    CHECK(f.bp_type[2] == XXDEBUGSCRIPT_BP_SOFTWARE && f.bp_address[2] == 0x1012);
    CHECK(f.bp_type[3] == XXDEBUGSCRIPT_BP_HW_WRITE && f.bp_address[3] == 0x1020 && f.bp_size[3] == 4);
    CHECK(f.registers.gpr[0] == 0x1234 && f.registers.gpr[30] == 0x9876);
    CHECK(f.registers.sp == 0x2000 && f.registers.flags == 0x202);
    CHECK(f.memory[4] == 0xdd && f.memory[7] == 0xaa);
    xxdebug_script_free(script);
    CHECK(f.destroyed == 1);
}

static void signature_partial_reads(const char *path)
{
    static const char source[] =
        "function init() {\n"
        " if (DEBUGGER.findSignature('aa ?? cc dd ee', 0x1000, 64) !== 0x1001)\n"
        "   throw 'signature crossing short reads was lost';\n"
        " if (DEBUGGER.findSignature('aa bb cc dd ff', 0x1000, 64) !== null)\n"
        "   throw 'absent signature matched';\n"
        "}\n";
    fake_target f = {0};
    xxdebugscript_target target = {&fake_ops, &f};
    xxdebug_script *script;
    const char *error = NULL;
    f.maximum_read = 2;
    f.memory[1] = 0xaa; f.memory[2] = 0xbb; f.memory[3] = 0xcc;
    f.memory[4] = 0xdd; f.memory[5] = 0xee;
    script = xxdebug_script_new_target(&target, path);
    CHECK(script != NULL);
    if (!script) return;
    if (!xxdebug_script_run(script, source, sizeof(source) - 1, "short-read-signature", &error)) {
        fprintf(stderr, "short-read signature: %s\n", error ? error : "unknown error");
        CHECK(0);
    }
    CHECK(f.read_calls >= 3);
    CHECK(!f.launched);
    xxdebug_script_free(script);
    CHECK(f.destroyed == 1);
}

#if XXDEBUGSCRIPT_WITH_XXDEBUG || XXDEBUGSCRIPT_WITH_XXEMUL
/* One scenario is shared verbatim by both engines. The fixture's counter
 * is at COM offset 0x128; its guest INT3 is deliberately left unowned. */
static const char adapter_source[] =
    "var entry, counter, steps = 0, loops = 0, hardware = 0, writes = 0;\n"
    "function require(v) { if (!v) throw 'adapter parity'; }\n"
    "function init() { DEBUGGER.create(created); }\n"
    "function created() { DEBUGGER.setEntryPointBreakpoint(atEntry); }\n"
    "function atEntry() {\n"
    " entry = DEBUGGER.ip(); counter = entry - 0x100 + 0x128;\n"
    " require(DEBUGGER.readU8(entry) === 0xb9);\n"
    " require(DEBUGGER.writeU16(counter, 0));\n"
    " require(DEBUGGER.setReg('bx', 0x3456) && DEBUGGER.reg('bx') === 0x3456);\n"
    " DEBUGGER.setBreakpointOnce(entry + 3, atLoop);\n"
    " DEBUGGER.setHardwareBreakpoint(entry + 7, atHardware, 1);\n"
    " DEBUGGER.setWriteWatch(counter, 2, atWrite, 3);\n"
    " DEBUGGER.setBreakpointOnce(entry + 17, beforeExit);\n"
    " DEBUGGER.onStep(stepped); DEBUGGER.step();\n"
    "}\n"
    "function stepped() {\n"
    " steps++; require(steps === 1 && DEBUGGER.reg('cx') === 3);\n"
    " DEBUGGER.onStep(); DEBUGGER.cont();\n"
    "}\n"
    "function atLoop() { loops++; require(loops === 1); }\n"
    "function atHardware() { hardware++; require(hardware === 1); }\n"
    "function atWrite() {\n"
    " writes++; require(DEBUGGER.readU16(counter) === writes);\n"
    "}\n"
    "function beforeExit() {\n"
    " require(steps === 1 && loops === 1 && hardware === 1 && writes === 3);\n"
    " require(DEBUGGER.readU16(counter) === 3);\n"
    "}\n";

static void run_adapter(xxdebug_script *script, const char *label)
{
    const char *error = NULL;
    CHECK(script != NULL);
    if (!script) return;
    xxdebug_script_set_launch(script, XXDEBUGSCRIPT_FORMAT_COM,
        XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT, 0, NULL, NULL);
    if (!xxdebug_script_run(script, adapter_source, sizeof(adapter_source) - 1, label, &error)) {
        fprintf(stderr, "%s: %s\n", label, error ? error : "unknown error");
        CHECK(0);
    }
    CHECK(xxdebug_script_exit_code(script) == 7);
    xxdebug_script_free(script);
}
#endif

#if XXDEBUGSCRIPT_WITH_XXDEBUG
static void debugger_session(const char *path)
{
    xxdebug *debugger = NULL;
    CHECK(xxdebug_create(xxdebug_backend_emul(), NULL, &debugger) == XXDEBUG_OK);
    if (!debugger) return;
    run_adapter(xxdebug_script_new(debugger, path), "xxdebug adapter");
    /* Script destruction leaves the caller-owned debugger usable. */
    CHECK(xxdebug_get_backend(debugger) == xxdebug_backend_emul());
    CHECK(xxdebug_has_exited(debugger));
    xxdebug_destroy(debugger);
}
#endif

#if XXDEBUGSCRIPT_WITH_XXEMUL
static void emulator_sessions(const char *path)
{
    static const char borrowed_source[] =
        "function init() { DEBUGGER.create(created); }\n"
        "function created() { DEBUGGER.setEntryPointBreakpoint(atEntry); }\n"
        "function atEntry() {\n"
        " if (DEBUGGER.reg('bx') !== 0x1234) throw 'borrowed register lost';\n"
        " if (!DEBUGGER.setReg('bx', 0x4321)) throw 'register write failed';\n"
        " DEBUGGER.stop();\n"
        "}\n";
    xxemul_status status;
    xxemul_x86_state before, after;
    xxemul *emulator;
    xxdebug_script *script;
    const char *error = NULL;
    unsigned char opcode = 0;
    uint64_t entry = 0;
    run_adapter(xxdebug_script_new_emul(NULL, path), "direct xxemul adapter");

    emulator = xxemul_create_dos_file(XXEMUL_DOS_COM, path, &status);
    CHECK(emulator != NULL && status == XXEMUL_STATUS_OK);
    if (!emulator) return;
    CHECK(xxemul_get_x86_state(emulator, &before) == XXEMUL_STATUS_OK);
    before.gpr[XXEMUL_X86_RBX] = 0x1234;
    memset(before.xmm[3], 0xa5, sizeof(before.xmm[3]));
    CHECK(xxemul_set_x86_state(emulator, &before) == XXEMUL_STATUS_OK);
    CHECK(xxemul_get_current_address(emulator, &entry) == XXEMUL_STATUS_OK);
    script = xxdebug_script_new_emul(emulator, path);
    CHECK(script != NULL);
    if (script) {
        xxdebug_script_set_launch(script, XXDEBUGSCRIPT_FORMAT_COM, 0, 0, NULL, NULL);
        if (!xxdebug_script_run(script, borrowed_source, sizeof(borrowed_source) - 1, "borrowed-emulator", &error)) {
            fprintf(stderr, "borrowed emulator: %s\n", error ? error : "unknown error");
            CHECK(0);
        }
        CHECK(xxdebug_script_exit_code(script) == 0);
        xxdebug_script_free(script);
        CHECK(xxemul_get_x86_state(emulator, &after) == XXEMUL_STATUS_OK);
        CHECK(after.gpr[XXEMUL_X86_RBX] == 0x4321);
        CHECK(memcmp(after.xmm[3], before.xmm[3], sizeof(before.xmm[3])) == 0);
        CHECK(memcmp(after.segment, before.segment, sizeof(before.segment)) == 0);
        CHECK(xxemul_read_memory(emulator, entry, &opcode, 1) == XXEMUL_STATUS_OK && opcode == 0xb9);
        /* The adapter must remove its hooks and entry trap before releasing
         * the wrapper, so the caller can continue the same emulator. */
        CHECK(xxemul_step(emulator, NULL) == XXEMUL_STATUS_OK);
        CHECK(xxemul_get_x86_state(emulator, &after) == XXEMUL_STATUS_OK);
        CHECK(after.gpr[XXEMUL_X86_RCX] == 3);
    }
    xxemul_destroy(emulator);
}
#endif

int main(int argc, char **argv)
{
    char *path;
    size_t size;
    if (argc < 2) {
        fprintf(stderr, "usage: %s FIXTURE_DIR\n", argv[0]);
        return 2;
    }
    size = strlen(argv[1]) + sizeof("/test.com");
    path = (char *)malloc(size);
    if (!path) return 2;
    snprintf(path, size, "%s/test.com", argv[1]);
    validate_contract(path);
    generic_session(path);
    signature_partial_reads(path);
#if XXDEBUGSCRIPT_WITH_XXDEBUG
    debugger_session(path);
#endif
#if XXDEBUGSCRIPT_WITH_XXEMUL
    emulator_sessions(path);
#endif
    free(path);
    printf("target contract: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
