/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Validate DOS reconstruction through JavaScript against a stopped-memory
 * target. Input/output files are generated only in the test working directory. */
#include <xxdebugscript/xxdebugscript.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOAD_SEGMENT 0x1000u
#define LOAD_BASE (LOAD_SEGMENT * 16u)
#define IMAGE_SIZE 512u

typedef struct {
    unsigned phase, terminated, destroyed, register_writes, expected_writes;
    size_t chunk;
    int empty_read, excess_read;
    xxdebugscript_registers registers;
    uint8_t body[IMAGE_SIZE], input[55];
    size_t input_size;
} memory_target;

static unsigned checks, failures;
#define CHECK(condition) do { ++checks; if (!(condition)) { \
    ++failures; fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
} } while (0)

static unsigned word(const uint8_t *bytes)
{
    return (unsigned)bytes[0] | (unsigned)bytes[1] << 8;
}

static void put_word(uint8_t *bytes, unsigned value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
}

static void initialize(memory_target *target)
{
    unsigned index;
    memset(target, 0, sizeof(*target));
    for (index = 0; index < IMAGE_SIZE; ++index) target->body[index] = (uint8_t)(0x40u + index * 37u);
    /* Both words have consumed DOS loader relocations. The second addition
     * wraps at 16 bits and must be reversed modulo 65536. */
    put_word(target->body + 3, 0x0200u + LOAD_SEGMENT);
    put_word(target->body + 0x101, (0xff80u + LOAD_SEGMENT) & 65535u);
    target->registers.mode = XXDEBUGSCRIPT_MODE_X86_16;
    target->registers.segments[0] = target->registers.segments[3] = LOAD_SEGMENT - 16;
    target->registers.segments[1] = LOAD_SEGMENT + 8;
    target->registers.segments[2] = LOAD_SEGMENT + 0x10;
    target->registers.ip = 0x10;
    target->registers.pc = LOAD_BASE + 0x90;
    target->registers.sp = target->registers.gpr[4] = 0x80;
    target->registers.gpr[1] = 0xabc;
    target->registers.flags = 0x202;
    target->input[0] = 'M'; target->input[1] = 'Z';
    put_word(target->input + 2, 48);
    put_word(target->input + 4, 1);
    put_word(target->input + 8, 2);
    put_word(target->input + 12, 65535);
    put_word(target->input + 24, 28);
    memset(target->input + 32, 0x5c, 16);
    memcpy(target->input + 48, "TAIL\0\xaa\xff", 7);
    target->input_size = sizeof(target->input);
}

static void destroy_target(void *context) { ++((memory_target *)context)->destroyed; }
static xxdebugscript_status launch(void *context, const xxdebugscript_launch_options *options)
{
    memory_target *target = (memory_target *)context;
    if (!options || !options->path || target->phase) return XXDEBUGSCRIPT_E_STATE;
    target->phase = 1;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status wait_event(void *context, xxdebugscript_event *event)
{
    memory_target *target = (memory_target *)context;
    memset(event, 0, sizeof(*event));
    if (target->phase == 1) {
        event->kind = XXDEBUGSCRIPT_EVENT_CREATED;
        event->entry = target->registers.pc;
        event->mode = target->registers.mode;
    } else if (target->phase == 2) {
        event->kind = XXDEBUGSCRIPT_EVENT_BREAKPOINT;
        event->address = target->registers.pc;
        event->breakpoint_id = 1;
    } else if (target->phase == 3) event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
    else return XXDEBUGSCRIPT_E_STATE;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status resume(void *context, int step)
{
    memory_target *target = (memory_target *)context;
    (void)step;
    if (target->phase != 1) return XXDEBUGSCRIPT_E_STATE;
    target->phase = 2;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status terminate(void *context, int code)
{
    memory_target *target = (memory_target *)context;
    (void)code;
    ++target->terminated;
    target->phase = 3;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status read_memory(void *context, uint64_t address, void *buffer, size_t size, size_t *done)
{
    memory_target *target = (memory_target *)context;
    size_t offset;
    *done = 0;
    if (target->empty_read) return XXDEBUGSCRIPT_OK;
    if (address < LOAD_BASE || address - LOAD_BASE >= IMAGE_SIZE) return XXDEBUGSCRIPT_E_ACCESS;
    offset = (size_t)(address - LOAD_BASE);
    if (size > IMAGE_SIZE - offset) size = IMAGE_SIZE - offset;
    if (target->chunk && size > target->chunk) size = target->chunk;
    memcpy(buffer, target->body + offset, size);
    *done = size + (target->excess_read ? 1u : 0u);
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status write_memory(void *context, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    (void)context; (void)address; (void)buffer; (void)size;
    *done = 0;
    return XXDEBUGSCRIPT_E_UNSUPPORTED;
}

static xxdebugscript_status get_mode(void *context, xxdebugscript_mode *mode)
{
    *mode = ((memory_target *)context)->registers.mode;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status get_registers(void *context, xxdebugscript_registers *registers)
{
    *registers = ((memory_target *)context)->registers;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status set_registers(void *context, const xxdebugscript_registers *registers)
{
    memory_target *target = (memory_target *)context;
    /* Unlike the engine adapters, this target copies the common structure
     * verbatim. The public setter must keep its redundant views coherent. */
    CHECK(registers->pc == ((uint64_t)registers->segments[1] << 4) + registers->ip);
    CHECK(registers->sp == registers->gpr[4]);
    target->registers = *registers;
    ++target->register_writes;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status set_breakpoint(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id)
{
    memory_target *target = (memory_target *)context;
    if (type != XXDEBUGSCRIPT_BP_SOFTWARE || address != target->registers.pc || size != 1)
        return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    *id = 1;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status remove_breakpoint(void *context, uint32_t id)
{
    (void)context;
    return id == 1 ? XXDEBUGSCRIPT_OK : XXDEBUGSCRIPT_E_NOT_FOUND;
}

static const xxdebugscript_target_ops operations = {
    .abi_version = XXDEBUGSCRIPT_TARGET_ABI, .destroy = destroy_target,
    .launch = launch, .wait_event = wait_event, .resume = resume, .terminate = terminate,
    .read_memory = read_memory, .write_memory = write_memory, .get_mode = get_mode,
    .get_registers = get_registers, .set_registers = set_registers,
    .set_breakpoint = set_breakpoint, .remove_breakpoint = remove_breakpoint
};

static void verify_file(memory_target *target, const char *path, unsigned relocation_count, int overlay)
{
    uint8_t bytes[IMAGE_SIZE + 64], expected[IMAGE_SIZE];
    size_t header_size = relocation_count ? 48u : 32u;
    size_t module_end = header_size + IMAGE_SIZE;
    size_t expected_size = module_end + (overlay ? 7u : 0u);
    size_t size;
    unsigned index;
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL);
    if (!file) return;
    size = fread(bytes, 1, sizeof(bytes), file);
    CHECK(!ferror(file) && size == expected_size);
    CHECK(fclose(file) == 0);
    if (size != expected_size) return;
    CHECK(bytes[0] == 'M' && bytes[1] == 'Z');
    CHECK(word(bytes + 2) == module_end % 512u);
    CHECK(word(bytes + 4) == (module_end + 511u) / 512u);
    CHECK(word(bytes + 6) == relocation_count && word(bytes + 8) == header_size / 16u);
    CHECK(word(bytes + 10) == 16 && word(bytes + 12) == 32);
    CHECK(word(bytes + 14) == 0x10 && word(bytes + 16) == 0x80);
    CHECK(word(bytes + 20) == 0x10 && word(bytes + 22) == 8);
    CHECK(word(bytes + 18) == 0 && word(bytes + 24) == 28 && word(bytes + 26) == 0);
    if (relocation_count) {
        CHECK(word(bytes + 28) == 3 && word(bytes + 30) == 0);
        CHECK(word(bytes + 32) == 1 && word(bytes + 34) == 0x10);
    }
    for (index = 28u + relocation_count * 4u; index < header_size; ++index) CHECK(!bytes[index]);
    memcpy(expected, target->body, sizeof(expected));
    if (relocation_count) {
        put_word(expected + 3, 0x0200);
        put_word(expected + 0x101, 0xff80);
        CHECK(word(target->body + 3) == 0x1200 && word(target->body + 0x101) == 0x0f80);
    }
    CHECK(!memcmp(bytes + header_size, expected, sizeof(expected)));
    if (overlay) CHECK(!memcmp(bytes + module_end, target->input + 48, 7));
}

static void run_case(memory_target *target, const char *name, const char *collection,
                     const char *arguments, const char *options, int success, unsigned relocation_count)
{
    static const char input_path[] = "mz-rebuild-input.exe";
    static const char output_path[] = "mz-rebuild-output.exe";
    xxdebugscript_target descriptor = {&operations, target};
    xxdebug_script *script;
    const char *error = NULL;
    char source[4096];
    FILE *file;
    int ok;
    remove(output_path);
    file = fopen(input_path, "wb");
    CHECK(file != NULL);
    if (!file) return;
    CHECK(fwrite(target->input, 1, target->input_size, file) == target->input_size);
    CHECK(fclose(file) == 0);
    script = xxdebug_script_new_target(&descriptor, input_path);
    CHECK(script != NULL);
    if (!script) { remove(input_path); return; }
    CHECK(xxdebug_script_set_options(script, options, &error));
    snprintf(source, sizeof(source),
        "function init(){DEBUGGER.create(created);}"
        "function created(){DEBUGGER.setEntryPointBreakpoint(entry);}"
        "function entry(){%s%s"
        "var d=DEBUGGER.dumpAndRebuildAsMZ(%s);"
        "if(!d.isMZ()||d.isPE()||d.isELF())throw 'dump format';"
        "if(!d.save('%s'))throw 'save failed';DEBUGGER.stop();}",
        success ?
            "if(DEBUGGER.reg('cs')!==4104||DEBUGGER.reg('ss')!==4112||"
            "DEBUGGER.reg('ds')!==4080||DEBUGGER.reg('es')!==4080||"
            "DEBUGGER.reg('ip_offset')!==16||DEBUGGER.reg('ip')!==65680||"
            "DEBUGGER.ip()!==65680)throw 'segment register view';" : "",
        collection, arguments, output_path);
    ok = xxdebug_script_run(script, source, strlen(source), name, &error);
    if (ok != success) fprintf(stderr, "%s: success=%d error=%s\n", name, ok, error ? error : "none");
    CHECK(ok == success);
    if (success) verify_file(target, output_path, relocation_count, options && strstr(options, "=true") != NULL);
    else {
        CHECK(error && *error);
        file = fopen(output_path, "rb");
        CHECK(file == NULL);
        if (file) fclose(file);
    }
    CHECK(target->terminated == 1);
    CHECK(target->register_writes == target->expected_writes);
    xxdebug_script_free(script);
    CHECK(target->destroyed == 1);
    remove(input_path);
    remove(output_path);
}

#define COLLECT "DEBUGGER.clearRelocations();DEBUGGER.addRelocation(257,16);DEBUGGER.addRelocation(3,16);DEBUGGER.setRelocationsComplete();"
#define ARGS "4096,512,16,32"

int main(void)
{
    memory_target target;
    xxdebugscript_target_ops stale_operations = operations;
    xxdebugscript_target stale_target = {&stale_operations, &target};
    CHECK(XXDEBUGSCRIPT_TARGET_ABI >= 4);
    initialize(&target);
    stale_operations.abi_version = 3;
    CHECK(xxdebug_script_new_target(&stale_target, "unused-mz-input") == NULL && !target.destroyed);
    initialize(&target); run_case(&target, "two-consumed-relocations", COLLECT, ARGS, NULL, 1, 2);
    initialize(&target); target.chunk = 7; run_case(&target, "short-transfers", COLLECT, ARGS, NULL, 1, 2);
    initialize(&target); run_case(&target, "overlay-preserved", COLLECT, ARGS, "ADD_OVERLAY=true", 1, 2);
    initialize(&target); run_case(&target, "overlay-disabled", COLLECT, ARGS, "ADD_OVERLAY=false", 1, 2);
    initialize(&target); target.expected_writes = 8;
    run_case(&target, "segment-register-writes",
        "if(!DEBUGGER.setReg('ds',4660)||DEBUGGER.reg('ds')!==4660||"
        "DEBUGGER.reg('cs')!==4104||DEBUGGER.reg('ss')!==4112||"
        "DEBUGGER.reg('es')!==4080||DEBUGGER.reg('sp')!==128||"
        "DEBUGGER.reg('flags')!==514||DEBUGGER.reg('cx')!==2748)"
        "throw 'DS write changed other registers';"
        "if(!DEBUGGER.setReg('ds',4080))throw 'DS restore';"
        "if(!DEBUGGER.setReg('cs',4105)||DEBUGGER.reg('ip_offset')!==16||"
        "DEBUGGER.ip()!==65696)throw 'CS linear PC';"
        "if(!DEBUGGER.setReg('ip_offset',32)||DEBUGGER.ip()!==65712)throw 'offset linear PC';"
        "if(!DEBUGGER.setReg('cs',4104)||!DEBUGGER.setReg('ip_offset',16))throw 'entry restore';"
        "if(!DEBUGGER.setReg('sp',136)||DEBUGGER.reg('sp')!==136||"
        "!DEBUGGER.setReg('sp',128))throw 'SP write';"
        "if(DEBUGGER.setReg('cs',65536)||DEBUGGER.setReg('ds',-1)||"
        "DEBUGGER.reg('cs')!==4104||DEBUGGER.reg('ds')!==4080)"
        "throw 'out-of-range segment accepted';"
        COLLECT, ARGS, NULL, 1, 2);
    initialize(&target);
    put_word(target.body + 3, 0x0200); put_word(target.body + 0x101, 0xff80);
    run_case(&target, "complete-zero-relocations", "DEBUGGER.clearRelocations();DEBUGGER.setRelocationsComplete();", ARGS, NULL, 1, 0);

    initialize(&target); run_case(&target, "no-collection", "", ARGS, NULL, 0, 0);
    initialize(&target); run_case(&target, "incomplete", "DEBUGGER.clearRelocations();DEBUGGER.addRelocation(3,16);", ARGS, NULL, 0, 0);
    initialize(&target); run_case(&target, "wrong-relocation-type", "DEBUGGER.clearRelocations();DEBUGGER.addRelocation(3,3);DEBUGGER.setRelocationsComplete();", ARGS, NULL, 0, 0);
    initialize(&target); run_case(&target, "duplicate", "DEBUGGER.clearRelocations();DEBUGGER.addRelocation(3,16);DEBUGGER.addRelocation(3,16);DEBUGGER.setRelocationsComplete();", ARGS, NULL, 0, 0);
    initialize(&target); run_case(&target, "overlap", "DEBUGGER.clearRelocations();DEBUGGER.addRelocation(3,16);DEBUGGER.addRelocation(4,16);DEBUGGER.setRelocationsComplete();", ARGS, NULL, 0, 0);
    initialize(&target); run_case(&target, "relocation-bounds", "DEBUGGER.clearRelocations();DEBUGGER.addRelocation(511,16);DEBUGGER.setRelocationsComplete();", ARGS, NULL, 0, 0);
    initialize(&target); run_case(&target, "minimum-over-maximum", COLLECT, "4096,512,32,16", NULL, 0, 0);
    initialize(&target); run_case(&target, "overlay-type", COLLECT, ARGS, "ADD_OVERLAY='true'", 0, 0);
    initialize(&target); run_case(&target, "argument-type", COLLECT, "'4096',512,16,32", NULL, 0, 0);
    initialize(&target); run_case(&target, "fractional-argument", COLLECT, "4096,511.5,16,32", NULL, 0, 0);
    initialize(&target); run_case(&target, "zero-image", COLLECT, "4096,0,16,32", NULL, 0, 0);
    initialize(&target); run_case(&target, "outside-conventional-memory", COLLECT, "65535,512,16,32", NULL, 0, 0);
    initialize(&target); target.registers.mode = XXDEBUGSCRIPT_MODE_X86_32;
    run_case(&target, "wrong-mode",
        "if(DEBUGGER.setReg('ds',4660))throw '32-bit segment write accepted';" COLLECT,
        ARGS, NULL, 0, 0);
    initialize(&target); target.registers.pc++;
    run_case(&target, "inconsistent-pc", COLLECT, ARGS, NULL, 0, 0);
    initialize(&target); target.registers.segments[2] = 0xf000;
    run_case(&target, "outside-stack", COLLECT, ARGS, NULL, 0, 0);
    initialize(&target); target.empty_read = 1;
    run_case(&target, "zero-transfer", COLLECT, ARGS, NULL, 0, 0);
    initialize(&target); target.excess_read = 1;
    run_case(&target, "oversized-transfer", COLLECT, ARGS, NULL, 0, 0);
    initialize(&target); target.input[0] = 0;
    run_case(&target, "non-mz-input", COLLECT, ARGS, NULL, 0, 0);
    initialize(&target); put_word(target.input + 2, 1); put_word(target.input + 8, 0);
    run_case(&target, "malformed-overlay-header", COLLECT, ARGS, "ADD_OVERLAY=true", 0, 0);
    initialize(&target); put_word(target.input + 4, 4);
    run_case(&target, "truncated-overlay-input", COLLECT, ARGS, "ADD_OVERLAY=true", 0, 0);
    printf("DOS MZ rebuild: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
