/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Exercise ELF reconstruction through the public scripting API with a
 * stopped-memory target. Generated files belong to the test working directory. */
#include <xxdebugscript/xxdebugscript.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned width, phase, terminated, destroyed;
    size_t chunk;
    uint64_t base, entry, code_address, data_address;
    uint64_t code_offset, data_offset;
    size_t file_size;
    uint8_t header[512], code[32], data[16];
} memory_target;

static unsigned checks, failures;
#define CHECK(condition) do { ++checks; if (!(condition)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); ++failures; } } while (0)

static uint64_t get(const uint8_t *p, unsigned width)
{
    uint64_t result = 0;
    unsigned i;
    for (i = 0; i < width; ++i) result |= (uint64_t)p[i] << (i * 8);
    return result;
}

static void put(uint8_t *p, unsigned width, uint64_t value)
{
    unsigned i;
    for (i = 0; i < width; ++i) p[i] = (uint8_t)(value >> (i * 8));
}

static uint8_t *phdr(memory_target *m, unsigned index)
{
    return m->header + (m->width == 8 ? 64 : 52) + index * (m->width == 8 ? 56 : 32);
}

static void set_segment(memory_target *m, unsigned index, uint32_t type,
                        uint64_t offset, uint64_t address, uint64_t filesz,
                        uint64_t memsz, uint32_t flags, uint64_t align)
{
    uint8_t *p = phdr(m, index);
    put(p, 4, type);
    if (m->width == 8) {
        put(p + 4, 4, flags); put(p + 8, 8, offset);
        put(p + 16, 8, address); put(p + 24, 8, address);
        put(p + 32, 8, filesz); put(p + 40, 8, memsz); put(p + 48, 8, align);
    } else {
        put(p + 4, 4, offset); put(p + 8, 4, address); put(p + 12, 4, address);
        put(p + 16, 4, filesz); put(p + 20, 4, memsz);
        put(p + 24, 4, flags); put(p + 28, 4, align);
    }
}

static void initialize(memory_target *m, unsigned width)
{
    unsigned i;
    memset(m, 0, sizeof(*m));
    m->width = width;
    m->base = width == 8 ? UINT64_C(0x400000) : UINT64_C(0x8048000);
    m->entry = m->code_address = m->base + 0x1000;
    m->data_address = m->base + 0x3000;
    m->code_offset = 0x1000; m->data_offset = 0x2000; m->file_size = 0x2010;
    memcpy(m->header, "\177ELF", 4);
    m->header[4] = width == 8 ? 2 : 1;
    m->header[5] = m->header[6] = 1;
    put(m->header + 16, 2, 2); put(m->header + 18, 2, width == 8 ? 62 : 3);
    put(m->header + 20, 4, 1); put(m->header + 24, width, m->entry);
    put(m->header + (width == 8 ? 32 : 28), width, width == 8 ? 64 : 52);
    put(m->header + (width == 8 ? 40 : 32), width, 0x8000); /* Unmapped section table. */
    put(m->header + (width == 8 ? 52 : 40), 2, width == 8 ? 64 : 52);
    put(m->header + (width == 8 ? 54 : 42), 2, width == 8 ? 56 : 32);
    put(m->header + (width == 8 ? 56 : 44), 2, 3);
    put(m->header + (width == 8 ? 58 : 46), 2, width == 8 ? 64 : 40);
    put(m->header + (width == 8 ? 60 : 48), 2, 7);
    put(m->header + (width == 8 ? 62 : 50), 2, 6);
    set_segment(m, 0, 1, 0, m->base, sizeof(m->header), sizeof(m->header), 4, 0x1000);
    set_segment(m, 1, 1, m->code_offset, m->code_address, sizeof(m->code), 64, 5, 0x1000);
    set_segment(m, 2, 1, m->data_offset, m->data_address, sizeof(m->data), 0x1010, 6, 0x1000);
    for (i = 0; i < sizeof(m->code); ++i) m->code[i] = (uint8_t)(0x30 + i);
    for (i = 0; i < sizeof(m->data); ++i) m->data[i] = (uint8_t)(0xa0 + i);
}

static void destroy_target(void *context) { ++((memory_target *)context)->destroyed; }
static xxdebugscript_status launch(void *context, const xxdebugscript_launch_options *options)
{
    memory_target *m = (memory_target *)context;
    if (!options || !options->path || m->phase) return XXDEBUGSCRIPT_E_STATE;
    m->phase = 1;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status wait_event(void *context, xxdebugscript_event *event)
{
    memory_target *m = (memory_target *)context;
    memset(event, 0, sizeof(*event));
    if (m->phase == 1) {
        event->kind = XXDEBUGSCRIPT_EVENT_CREATED;
        event->image_base = m->base; event->entry = m->entry;
        event->mode = m->width == 8 ? XXDEBUGSCRIPT_MODE_X86_64 : XXDEBUGSCRIPT_MODE_X86_32;
    } else if (m->phase == 2) {
        event->kind = XXDEBUGSCRIPT_EVENT_BREAKPOINT;
        event->address = m->entry; event->breakpoint_id = 1;
    } else if (m->phase == 3) event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
    else return XXDEBUGSCRIPT_E_STATE;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status resume(void *context, int step)
{
    memory_target *m = (memory_target *)context;
    (void)step;
    if (m->phase != 1) return XXDEBUGSCRIPT_E_STATE;
    m->phase = 2;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status terminate(void *context, int exit_code)
{
    memory_target *m = (memory_target *)context;
    (void)exit_code;
    m->phase = 3; ++m->terminated;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status read_memory(void *context, uint64_t address, void *buffer, size_t size, size_t *done)
{
    memory_target *m = (memory_target *)context;
    const uint8_t *source = NULL;
    size_t available = 0, offset;
    *done = 0;
    if (address >= m->base && address - m->base < sizeof(m->header)) {
        offset = (size_t)(address - m->base); source = m->header + offset; available = sizeof(m->header) - offset;
    } else if (address >= m->code_address && address - m->code_address < sizeof(m->code)) {
        offset = (size_t)(address - m->code_address); source = m->code + offset; available = sizeof(m->code) - offset;
    } else if (address >= m->data_address && address - m->data_address < sizeof(m->data)) {
        offset = (size_t)(address - m->data_address); source = m->data + offset; available = sizeof(m->data) - offset;
    }
    if (!source) return XXDEBUGSCRIPT_E_ACCESS;
    if (size > available) size = available;
    if (m->chunk && size > m->chunk) size = m->chunk;
    memcpy(buffer, source, size); *done = size;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status write_memory(void *context, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    (void)context; (void)address; (void)buffer; (void)size;
    *done = 0; return XXDEBUGSCRIPT_E_UNSUPPORTED;
}

static xxdebugscript_status get_mode(void *context, xxdebugscript_mode *mode)
{
    *mode = ((memory_target *)context)->width == 8 ? XXDEBUGSCRIPT_MODE_X86_64 : XXDEBUGSCRIPT_MODE_X86_32;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status get_registers(void *context, xxdebugscript_registers *registers)
{
    memory_target *m = (memory_target *)context;
    memset(registers, 0, sizeof(*registers));
    get_mode(context, &registers->mode);
    registers->ip = registers->pc = m->entry;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status set_registers(void *context, const xxdebugscript_registers *registers)
{
    (void)context; (void)registers; return XXDEBUGSCRIPT_E_UNSUPPORTED;
}

static xxdebugscript_status set_breakpoint(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id)
{
    memory_target *m = (memory_target *)context;
    if (type != XXDEBUGSCRIPT_BP_SOFTWARE || address != m->entry || size != 1) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    *id = 1; return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status remove_breakpoint(void *context, uint32_t id)
{
    (void)context;
    return id == 1 ? XXDEBUGSCRIPT_OK : XXDEBUGSCRIPT_E_NOT_FOUND;
}

static const xxdebugscript_target_ops operations = {
    .abi_version = XXDEBUGSCRIPT_TARGET_ABI, .destroy = destroy_target,
    .launch = launch, .wait_event = wait_event, .resume = resume, .terminate = terminate,
    .read_memory = read_memory, .write_memory = write_memory,
    .get_registers = get_registers, .set_registers = set_registers, .get_mode = get_mode,
    .set_breakpoint = set_breakpoint, .remove_breakpoint = remove_breakpoint
};

static void verify_file(memory_target *m, const char *path)
{
    uint8_t *bytes;
    FILE *f = fopen(path, "rb");
    long length;
    unsigned i;
    CHECK(f != NULL);
    if (!f) return;
    CHECK(fseek(f, 0, SEEK_END) == 0); length = ftell(f); rewind(f);
    CHECK(length == (long)m->file_size);
    if (length <= 0) { fclose(f); return; }
    bytes = (uint8_t *)malloc((size_t)length);
    CHECK(bytes != NULL);
    if (!bytes) { fclose(f); return; }
    CHECK(fread(bytes, 1, (size_t)length, f) == (size_t)length); fclose(f);
    if ((size_t)length == m->file_size) {
        unsigned header_size = m->width == 8 ? 64 : 52;
        unsigned program_size = m->width == 8 ? 56 : 32;
        unsigned program_count = (unsigned)get(m->header + (m->width == 8 ? 56 : 44), 2);
        CHECK(!memcmp(bytes, "\177ELF", 4));
        CHECK(bytes[4] == m->header[4]);
        CHECK(bytes[7] == m->header[7] && bytes[8] == m->header[8]);
        for (i = 9; i < 16; ++i) CHECK(bytes[i] == 0);
        CHECK(!memcmp(bytes + header_size, m->header + header_size, program_size * program_count));
        CHECK(get(bytes + 24, m->width) == m->entry);
        CHECK(get(bytes + (m->width == 8 ? 48 : 36), 4) == get(m->header + (m->width == 8 ? 48 : 36), 4));
        CHECK(get(bytes + (m->width == 8 ? 40 : 32), m->width) == 0);
        CHECK(get(bytes + (m->width == 8 ? 58 : 46), 2) == 0);
        CHECK(get(bytes + (m->width == 8 ? 60 : 48), 2) == 0);
        CHECK(get(bytes + (m->width == 8 ? 62 : 50), 2) == 0);
        CHECK(!memcmp(bytes + m->code_offset, m->code, sizeof(m->code)));
        CHECK(!memcmp(bytes + m->data_offset, m->data, sizeof(m->data)));
        for (i = sizeof(m->header); i < m->code_offset; ++i) {
            if (bytes[i]) { CHECK(0 && "file gap must be zero-filled"); break; }
        }
    }
    free(bytes);
}

static void run_case(memory_target *m, const char *name, int expected, const char *reason)
{
    xxdebugscript_target target = {&operations, m};
    xxdebug_script *script;
    const char *error = NULL;
    char path[160], source[1024];
    int ok;
    FILE *f;
    snprintf(path, sizeof(path), "elf-rebuild-%u-%s.elf", m->width * 8, name);
    remove(path);
    snprintf(source, sizeof(source),
        "function init(){DEBUGGER.create(created);}\n"
        "function created(){DEBUGGER.setEntryPointBreakpoint(entry);}\n"
        "function entry(){var d=DEBUGGER.dumpAndRebuildAsELF(%" PRIu64 ",%" PRIu64 ");"
        "if(!d.isELF()||d.isPE())throw 'dump format';"
        "if(!d.save('%s'))throw 'save failed';DEBUGGER.stop();}\n", m->base, m->entry, path);
    script = xxdebug_script_new_target(&target, "custom-stopped-elf-target");
    CHECK(script != NULL);
    if (!script) return;
    ok = xxdebug_script_run(script, source, strlen(source), name, &error);
    if (ok != expected) fprintf(stderr, "%u-bit %s: success=%d error=%s\n", m->width * 8, name, ok, error ? error : "none");
    CHECK(ok == expected);
    if (expected) verify_file(m, path);
    else {
        CHECK(error && *error);
        if (reason) CHECK(error && strstr(error, reason));
        f = fopen(path, "rb"); CHECK(f == NULL); if (f) fclose(f);
    }
    CHECK(m->terminated == 1);
    xxdebug_script_free(script);
    CHECK(m->destroyed == 1);
    remove(path);
}

static void cases(unsigned width)
{
    memory_target m;
    unsigned phsize = width == 8 ? 56 : 32;
    initialize(&m, width); run_case(&m, "scatter-bss", 1, NULL);
    initialize(&m, width); m.chunk = 7; run_case(&m, "short-transfers", 1, NULL);
    initialize(&m, width);
    m.header[7] = 3; m.header[8] = 1; /* Preserve OSABI and ABI version. */
    m.header[9] = 0x11; m.header[10] = 0x22; m.header[11] = 0x33;
    m.header[12] = 0xcd; m.header[13] = 0x80; m.header[14] = 0x61; m.header[15] = 0xc3;
    run_case(&m, "escape-hatch-padding", 1, NULL);
    if (width == 4) {
        initialize(&m, width);
        m.header[7] = 9; m.header[8] = 1; /* FreeBSD OSABI and ABI version. */
        memcpy(m.header + 12, "\xcd\x80\xc9\xc3", 4); /* Native BSD syscall hatch. */
        put(m.header + 36, 4, 0x1234); /* Preserve e_flags. */
        run_case(&m, "freebsd-native-hatch", 1, NULL);
    }
    initialize(&m, width); m.data_offset = m.code_offset; m.file_size = 0x1020;
    memcpy(m.data, m.code, sizeof(m.data));
    set_segment(&m, 2, 1, m.data_offset, m.data_address, 16, 0x1010, 6, 0x1000);
    run_case(&m, "matching-overlap", 1, NULL);

    initialize(&m, width); m.header[0] = 0; run_case(&m, "bad-magic", 0, "header");
    initialize(&m, width); put(m.header + 16, 2, 3); run_case(&m, "pie", 0, "e_entry=0");
    initialize(&m, width); put(m.header + (width == 8 ? 32 : 28), width, width == 8 ? UINT64_MAX : UINT32_MAX);
    run_case(&m, "phoff-overflow", 0, "bounds");
    initialize(&m, width); put(m.header + (width == 8 ? 56 : 44), 2, 129); run_case(&m, "too-many-phdrs", 0, "bounds");
    initialize(&m, width); put(m.header + (width == 8 ? 54 : 42), 2, phsize - 1); run_case(&m, "bad-phentsize", 0, "entry size");
    initialize(&m, width); set_segment(&m, 1, 1, m.code_offset, m.code_address, 65, 64, 5, 0x1000);
    run_case(&m, "filesz-over-memsz", 0, "size or address");
    initialize(&m, width); set_segment(&m, 1, 1, m.code_offset, m.code_address, 32, 64, 5, 3);
    run_case(&m, "non-power-align", 0, "alignment");
    initialize(&m, width); set_segment(&m, 1, 1, m.code_offset + 1, m.code_address, 32, 64, 5, 0x1000);
    run_case(&m, "incongruent-align", 0, "alignment");
    initialize(&m, width); set_segment(&m, 1, 1, m.code_offset, m.code_address, 32, 64, 4, 0x1000);
    run_case(&m, "nonexecutable-entry", 0, "original entry");
    initialize(&m, width); put(m.header + 24, width, m.entry + 1); run_case(&m, "wrong-oep", 0, "does not match");
    initialize(&m, width); set_segment(&m, 0, 1, 0, m.base, 16, 512, 4, 0x1000);
    run_case(&m, "uncovered-headers", 0, "outside");
    initialize(&m, width); set_segment(&m, 2, 1, m.code_offset, m.data_address, 16, 0x1010, 6, 0x1000);
    run_case(&m, "conflicting-overlap", 0, "different bytes");
    initialize(&m, width); put(m.header + (width == 8 ? 56 : 44), 2, 4);
    set_segment(&m, 3, 3, 0x1008, m.code_address + 8, 8, 8, 4, 1); run_case(&m, "interpreter", 0, "dynamic");
    initialize(&m, width); put(m.header + (width == 8 ? 56 : 44), 2, 4);
    set_segment(&m, 3, 2, 0x1008, m.code_address + 8, 8, 8, 4, 1); run_case(&m, "dynamic", 0, "dynamic");
    initialize(&m, width); put(m.header + (width == 8 ? 56 : 44), 2, 4);
    set_segment(&m, 3, 4, 0x4000, m.base + 0x5000, 8, 8, 4, 1); run_case(&m, "detached-note", 0, "metadata");
    initialize(&m, width); put(m.header + (width == 8 ? 56 : 44), 2, 4);
    set_segment(&m, 3, 4, 0x1008, m.code_address + 8, 8, 8, 4, 1); run_case(&m, "mapped-note", 1, NULL);
    initialize(&m, width);
    if (width == 4) m.entry = m.code_address = UINT64_C(0xfffffff0);
    else m.entry = m.code_address = UINT64_C(9007199254740990);
    put(m.header + 24, width, m.entry);
    set_segment(&m, 1, 1, m.code_offset, m.code_address, 32, 0x100, 5, 1);
    run_case(&m, "address-wrap", 0, width == 4 ? "32-bit" : "size or address");
}

int main(void)
{
    cases(4);
    cases(8);
    printf("ELF rebuild: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
