/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Direct emulator adapter. Breakpoints are instruction-address checks and
 * data-access hooks, so no xxdebug object or guest INT3 patching is needed. */
#include "xxdebugscript/xxdebugscript_xxemul.h"
#include "xxdebugscript_pe_exports.h"
#include "xxdebugscript_telemetry.h"
#include <xxemul/xxemul_config.h>
#include <xxemul/xxemul_legacy.h>
#include <xxemul/xxemul_elf.h>
#include <xxfclib/js/xx_js.h>

#if XXEMUL_ENABLE_M680X
#include <cdisasm/cdisasm_m680x.h>
#endif
#ifdef XXDEBUGSCRIPT_HAVE_CPM
#include <xxemul/xxemul_cpm.h>
#include <cdisasm/cdisasm.h>
#endif
#include <math.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
/* Declared here to keep <windows.h> and its macros out of this adapter. */
__declspec(dllimport) unsigned long long __stdcall GetTickCount64(void);
#else
#include <time.h>
#endif

/* Monotonic wall-clock milliseconds for the progress poll. */
static uint64_t emul_clock_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
#endif
}

/* Read the clock only every 4,096 steps; a call costs far more than a step. */
#define EMUL_POLL_STEP_MASK UINT64_C(0xfff)

enum emul_phase {
    EMUL_IDLE,
    EMUL_CREATED,
    EMUL_READY,
    EMUL_RUNNING,
    EMUL_EXITING,
    EMUL_DONE
};

typedef struct emul_breakpoint {
    uint32_t id;
    xxdebugscript_bp_type type;
    uint64_t address;
    uint32_t size;
} emul_breakpoint;

typedef struct emul_target {
    xxemul *emulator;
#ifdef XXDEBUGSCRIPT_HAVE_CPM
    xxemul_cpm *cpm; /* Owns the CPU when the process is a CP/M transient. */
#endif
    int owns_emulator;
    int process_prepared;
    uint64_t instruction_limit, instruction_count;
    int hooks_installed;
    enum emul_phase phase;
    xxdebugscript_format format;
    int step_mode;
    int break_on_entry;
    uint64_t image_entry; /* Image entry/first ELF initializer, before loader startup. */
    int capture_output;
    int exit_code;
    int skip_breakpoint;
    uint64_t skip_address;
    uint32_t next_id;
    emul_breakpoint *breakpoints;
    size_t breakpoint_count;
    size_t breakpoint_capacity;
    int watch_hit;
    uint32_t watch_id;
    char *output;
    size_t output_size;
    size_t output_capacity;
    int output_stream;
    int output_failed;
    char *reported_output;
    xxdebugscript_event pending;
    int has_pending;
    int trace_enabled;
    xxds_telemetry *telemetry;
    char fault_text[96];
    char symbol[256];
#if XXEMUL_ENABLE_ELF || XXEMUL_ENABLE_MSDOS
    char symbol_detail[1024];
#endif
    /* Tight-loop watchdog: a protector stub that spins forever in one page
     * without progress must not burn the whole batch timeout. */
    uint64_t loop_page, loop_steps;
    int written_tracking;
#define EMUL_WRITTEN_SKIP_MAX 256u

    /* Up to EMUL_WRITTEN_SKIP_MAX independent skip ranges (loader/helper
     * pages plus SKIP_RVA options); the C adapter filters them before the JS
     * callback. Scripts can append page ranges while unpacking multi-stage
     * protectors. */
    uint64_t written_skip_start[EMUL_WRITTEN_SKIP_MAX], written_skip_end[EMUL_WRITTEN_SKIP_MAX];
    unsigned written_skip_count;
    uint64_t *written_pages; /* open-addressed set of page numbers + 1 */
    size_t written_capacity;
    size_t written_count;
    /* Progress/cancel poll (set_poll): steps counted since it was set. */
    xxdebugscript_poll_fn poll;
    void *poll_context;
    uint64_t poll_steps, poll_last_ms;
} emul_target;

#define EMUL_WRITTEN_CAPACITY ((size_t)1u << 16)

static void emul_written_reset(emul_target *target)
{
    if (target->written_pages != NULL) memset(target->written_pages, 0, target->written_capacity * sizeof(uint64_t));
    target->written_count = 0u;
}

static void emul_written_add(emul_target *target, uint64_t page)
{
    size_t slot, probes;
    if (target->written_pages == NULL) return;
    if (target->written_count >= target->written_capacity * 3u / 4u) return; /* bounded */
    slot = (size_t)(page & (target->written_capacity - 1u));
    for (probes = 0u; probes < target->written_capacity; ++probes) {
        uint64_t value = target->written_pages[slot];
        if (value == 0u) {
            target->written_pages[slot] = page + 1u;
            ++target->written_count;
            return;
        }
        if (value == page + 1u) return;
        slot = (slot + 1u) & (target->written_capacity - 1u);
    }
}

static int emul_written_has(const emul_target *target, uint64_t page)
{
    size_t slot, probes;
    if (target->written_pages == NULL) return 0;
    slot = (size_t)(page & (target->written_capacity - 1u));
    for (probes = 0u; probes < target->written_capacity; ++probes) {
        uint64_t value = target->written_pages[slot];
        if (value == 0u) return 0;
        if (value == page + 1u) return 1;
        slot = (slot + 1u) & (target->written_capacity - 1u);
    }
    return 0;
}

static uint16_t read16(const unsigned char *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* A zero AEP in a DLL denotes no entry procedure, not executable headers. */
static int entryless_pe_dll(xxemul *emulator)
{
    uint8_t dos[64], pe[44];
    uint64_t base = xxemul_get_region_address(emulator);
    uint32_t nt;
    if (xxemul_read_memory(emulator, base, dos, sizeof(dos)) != XXEMUL_STATUS_OK || dos[0] != 'M' || dos[1] != 'Z') return 0;
    nt = read32(dos + 0x3c);
    if (base > UINT64_MAX - nt - sizeof(pe) || xxemul_read_memory(emulator, base + nt, pe, sizeof(pe)) != XXEMUL_STATUS_OK || memcmp(pe, "PE\0\0", 4u)) return 0;
    return (read16(pe + 22u) & 0x2000u) && read32(pe + 40u) == 0u;
}

static xxdebugscript_status map_status(xxemul_status status)
{
    switch (status) {
        case XXEMUL_STATUS_OK: return XXDEBUGSCRIPT_OK;
        case XXEMUL_STATUS_INVALID_ARGUMENT: return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        case XXEMUL_STATUS_OUT_OF_MEMORY: return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
        case XXEMUL_STATUS_ADDRESS_FAULT: return XXDEBUGSCRIPT_E_ACCESS;
        case XXEMUL_STATUS_IO_ERROR: return XXDEBUGSCRIPT_E_IO;
        case XXEMUL_STATUS_INVALID_IMAGE:
        case XXEMUL_STATUS_UNSUPPORTED_IMAGE: return XXDEBUGSCRIPT_E_BAD_IMAGE;
        default: return XXDEBUGSCRIPT_E_UNSUPPORTED;
    }
}

static xxdebugscript_mode current_mode(const xxemul *emulator)
{
    switch (xxemul_get_mode(emulator)) {
        case XXEMUL_MODE_X86_16: return XXDEBUGSCRIPT_MODE_X86_16;
        case XXEMUL_MODE_X86_32: return XXDEBUGSCRIPT_MODE_X86_32;
        case XXEMUL_MODE_X86_64: return XXDEBUGSCRIPT_MODE_X86_64;
        case XXEMUL_MODE_ARM_A32: return XXDEBUGSCRIPT_MODE_ARM_A32;
        case XXEMUL_MODE_ARM_T32: return XXDEBUGSCRIPT_MODE_ARM_T32;
        case XXEMUL_MODE_ARM_A64: return XXDEBUGSCRIPT_MODE_ARM64;
#if XXEMUL_ENABLE_RISCV
        case XXEMUL_MODE_RISCV32: return XXDEBUGSCRIPT_MODE_RISCV32;
        case XXEMUL_MODE_RISCV64: return XXDEBUGSCRIPT_MODE_RISCV64;
#endif
#ifdef XXDEBUGSCRIPT_HAVE_CPM
        case XXEMUL_MODE_Z80_16: return xxemul_get_cpu(emulator) == CDISASM_Z80_CPU_8080 ? XXDEBUGSCRIPT_MODE_8080 : XXDEBUGSCRIPT_MODE_Z80;
#endif
#if XXEMUL_ENABLE_MOS65XX
        case XXEMUL_MODE_MOS65XX_16: return XXDEBUGSCRIPT_MODE_MOS6502;
#endif
#if XXEMUL_ENABLE_M680X
        case XXEMUL_MODE_M680X_16: return xxemul_get_cpu(emulator) == CDISASM_M680X_CPU_6809 ? XXDEBUGSCRIPT_MODE_MC6809 : XXDEBUGSCRIPT_MODE_MC6800;
#endif
#ifdef XXEMUL_MODE_IA64
        case XXEMUL_MODE_IA64: return XXDEBUGSCRIPT_MODE_IA64;
#endif
#if XXEMUL_ENABLE_SPU
        case XXEMUL_MODE_SPU_32: return XXDEBUGSCRIPT_MODE_SPU;
#endif
#ifdef XXEMUL_MODE_SPARC32
        case XXEMUL_MODE_SPARC32: return XXDEBUGSCRIPT_MODE_SPARC32;
        case XXEMUL_MODE_SPARC64: return XXDEBUGSCRIPT_MODE_SPARC64;
#endif
#ifdef XXEMUL_MODE_PPC32_BE
        case XXEMUL_MODE_PPC32_BE: return XXDEBUGSCRIPT_MODE_PPC32_BE;
        case XXEMUL_MODE_PPC32_LE: return XXDEBUGSCRIPT_MODE_PPC32_LE;
        case XXEMUL_MODE_PPC64_BE: return XXDEBUGSCRIPT_MODE_PPC64_BE;
        case XXEMUL_MODE_PPC64_LE: return XXDEBUGSCRIPT_MODE_PPC64_LE;
#endif
        case XXEMUL_MODE_MIPS32: return XXDEBUGSCRIPT_MODE_MIPS32;
        case XXEMUL_MODE_MIPS32_BE: return XXDEBUGSCRIPT_MODE_MIPS32_BE;
        case XXEMUL_MODE_MIPS64: return XXDEBUGSCRIPT_MODE_MIPS64;
        case XXEMUL_MODE_MIPS64_BE: return XXDEBUGSCRIPT_MODE_MIPS64_BE;
        case XXEMUL_MODE_M68K: return XXDEBUGSCRIPT_MODE_M68K;
        default: return XXDEBUGSCRIPT_MODE_UNKNOWN;
    }
}

static uint64_t current_address(emul_target *target)
{
    uint64_t address = 0;
    xxemul_get_current_address(target->emulator, &address);
    return address;
}

static int suffix_matches(const char *path, const char *suffix)
{
    size_t size = strlen(path);
    const char *end = size >= 4 ? path + size - 4 : "";
    if (end[0] != '.') return 0;
    for (unsigned i = 0; i < 3; ++i)
        if (end[i + 1] != suffix[i] && end[i + 1] != suffix[i] - 'a' + 'A') return 0;
    return 1;
}

static xxdebugscript_format detect_format(const char *path)
{
    unsigned char header[64], optional[64];
    size_t size;
    xxdebugscript_format format = XXDEBUGSCRIPT_FORMAT_AUTO;
    FILE *file = fopen(path, "rb");
    if (file == NULL) return format;
    size = fread(header, 1, sizeof(header), file);
    if (size >= 20 && !memcmp(header, "\177ELF", 4)) {
        uint16_t machine = header[5] == 2 ? (uint16_t)((header[18] << 8) | header[19]) : read16(header + 18);
        if (header[4] == 1 && (machine == 2 || machine == 18 || machine == 3 || machine == 20 || (machine == 23 && header[5] == 2) || machine == 40 || machine == 243 || machine == 8)) format = XXDEBUGSCRIPT_FORMAT_ELF32;
        else if (header[4] == 2 && (machine == 43 || machine == 62 || machine == 21 || machine == 183 || machine == 243 || machine == 8)) format = XXDEBUGSCRIPT_FORMAT_ELF64;
    } else if (size >= 2 && !memcmp(header, "LX", 2)) {
        format = XXDEBUGSCRIPT_FORMAT_LX;
    } else if (size >= 2 && ((header[0] == 'M' && header[1] == 'Z') || (header[0] == 'Z' && header[1] == 'M'))) {
        format = XXDEBUGSCRIPT_FORMAT_MZ;
        uint32_t offset = size >= sizeof(header) ? read32(header + 60) : 0;
        if (offset && offset <= 0x7fffffffu && fseek(file, (long)offset, SEEK_SET) == 0) {
            size_t count = fread(optional, 1, sizeof(optional), file);
            if (count >= 2 && !memcmp(optional, "LX", 2)) {
                format = XXDEBUGSCRIPT_FORMAT_LX;
#ifdef XXEMUL_IMAGE_WINDOWS_NE
            } else if (count >= 2 && !memcmp(optional, "NE", 2)) {
                /* A Borland DOS extender starts in the DOS stub. */
                if (count < 64 || optional[0x36] != 5) format = XXDEBUGSCRIPT_FORMAT_WINDOWS_NE;
#endif
            } else if (count >= 4 && !memcmp(optional, "PE\0\0", 4)) {
                if (count < 26) {
                    fclose(file);
                    return XXDEBUGSCRIPT_FORMAT_AUTO;
                }
                uint16_t machine = read16(optional + 4), magic = read16(optional + 24);
                /* Machine fallback mirrors the xxemul_pe loader: an unrecognized
                 * machine word with a sane optional-header magic is treated as
                 * x86 per the magic (e.g. GlobalPtr.exe: machine 0x0200, x64). */
                int known_machine = machine == 0x14c || machine == 0x1c0 || machine == 0x1c2 || machine == 0x1c4 || machine == 0x8664 || machine == 0xaa64;
                format = (machine == 0x14c || machine == 0x1c0 || machine == 0x1c2 || machine == 0x1c4) && magic == 0x10b ? XXDEBUGSCRIPT_FORMAT_PE32
                         : (machine == 0x8664 || machine == 0xaa64) && magic == 0x20b ? XXDEBUGSCRIPT_FORMAT_PE64
                         : !known_machine && magic == 0x10b ? XXDEBUGSCRIPT_FORMAT_PE32
                         : !known_machine && magic == 0x20b ? XXDEBUGSCRIPT_FORMAT_PE64
                         : XXDEBUGSCRIPT_FORMAT_AUTO;
            }
        }
    } else if (size >= 8 && read32(header) == 0xfeedfacfu) {
        format = XXDEBUGSCRIPT_FORMAT_MACHO64;
    } else if (size >= 8 && read32(header) == 0xfeedfaceu) {
        format = XXDEBUGSCRIPT_FORMAT_MACHO32;
    } else if (size >= 8 && (read32(header) == UINT32_C(0xcafebabe) || read32(header) == UINT32_C(0xbebafeca) ||
                            read32(header) == UINT32_C(0xcafebabf) || read32(header) == UINT32_C(0xbfbafeca))) {
        /* Use the same enabled-CPU preference and table limit as xxdebug. */
        unsigned char table[8 + 64 * 32];
        uint64_t offset, length;
        uint32_t cpu, subtype;
        if (!fseek(file, 0, SEEK_END)) {
            long end = ftell(file);
            rewind(file);
            size_t n = fread(table, 1, sizeof(table), file);
            if (end > 0) {
                int bits = xxemul_select_macho_slice(table, n, (uint64_t)end, &offset, &length, &cpu, &subtype);
                if (bits == 32) format = XXDEBUGSCRIPT_FORMAT_MACHO32;
                if (bits == 64) format = XXDEBUGSCRIPT_FORMAT_MACHO64;
            }
        }
    } else if (size >= 4 && (read32(header) & UINT32_C(0xffffff3f)) == UINT32_C(0xf3030000)) {
        format = XXDEBUGSCRIPT_FORMAT_AMIGA_HUNK;
#ifdef XXEMUL_IMAGE_ATARI_PRG
    } else if (size >= 2 && header[0] == 0x60 && header[1] == 0x1a && !suffix_matches(path, "com")) {
        format = XXDEBUGSCRIPT_FORMAT_ATARI_PRG;
#endif
    } else if (suffix_matches(path, "prg")) {
        format = XXDEBUGSCRIPT_FORMAT_CBM_PRG;
    } else if (suffix_matches(path, "com")) {
        format = XXDEBUGSCRIPT_FORMAT_COM;
    }
    fclose(file);
    return format;
}

static xxemul_image_format image_format(xxdebugscript_format format)
{
    switch (format) {
        case XXDEBUGSCRIPT_FORMAT_COM: return XXEMUL_IMAGE_COM;
        case XXDEBUGSCRIPT_FORMAT_MZ: return XXEMUL_IMAGE_MZ;
        case XXDEBUGSCRIPT_FORMAT_PE32: return XXEMUL_IMAGE_PE32;
        case XXDEBUGSCRIPT_FORMAT_PE64: return XXEMUL_IMAGE_PE64;
        case XXDEBUGSCRIPT_FORMAT_ELF32: return XXEMUL_IMAGE_ELF32;
        case XXDEBUGSCRIPT_FORMAT_ELF64: return XXEMUL_IMAGE_ELF64;
        case XXDEBUGSCRIPT_FORMAT_MACHO32: return XXEMUL_IMAGE_MACHO32;
        case XXDEBUGSCRIPT_FORMAT_MACHO64: return XXEMUL_IMAGE_MACHO64;
        case XXDEBUGSCRIPT_FORMAT_MACHO_I386: return XXEMUL_IMAGE_MACHO_I386;
        case XXDEBUGSCRIPT_FORMAT_MACHO_ARM: return XXEMUL_IMAGE_MACHO_ARM;
        case XXDEBUGSCRIPT_FORMAT_MACHO_X64: return XXEMUL_IMAGE_MACHO_X64;
        case XXDEBUGSCRIPT_FORMAT_MACHO_ARM64: return XXEMUL_IMAGE_MACHO_ARM64;
        case XXDEBUGSCRIPT_FORMAT_CBM_PRG: return XXEMUL_IMAGE_CBM_PRG;
        case XXDEBUGSCRIPT_FORMAT_S19_6800: return XXEMUL_IMAGE_S19_6800;
        case XXDEBUGSCRIPT_FORMAT_S19_6809: return XXEMUL_IMAGE_S19_6809;
        case XXDEBUGSCRIPT_FORMAT_MACHO_ARM64E: return XXEMUL_IMAGE_MACHO_ARM64E;
#ifdef XXEMUL_IMAGE_ATARI_PRG
        case XXDEBUGSCRIPT_FORMAT_ATARI_PRG: return XXEMUL_IMAGE_ATARI_PRG;
#endif
        case XXDEBUGSCRIPT_FORMAT_AMIGA_HUNK: return XXEMUL_IMAGE_AMIGA_HUNK;
#ifdef XXEMUL_IMAGE_WINDOWS_NE
        case XXDEBUGSCRIPT_FORMAT_WINDOWS_NE: return XXEMUL_IMAGE_WINDOWS_NE;
#endif
#ifdef XXEMUL_IMAGE_DOS_EXE
        case XXDEBUGSCRIPT_FORMAT_DOS_EXE: return XXEMUL_IMAGE_DOS_EXE;
#endif
        case XXDEBUGSCRIPT_FORMAT_LX: return XXEMUL_IMAGE_OS2_LX;
        default: return 0;
    }
}

static void capture_output(void *context, int stream, const void *bytes, size_t size)
{
    emul_target *target = (emul_target *)context;
    size_t capacity;
    char *output;
    if (!target->capture_output) {
        FILE *file = stream == 2 ? stderr : stdout;
        fwrite(bytes, 1, size, file);
        fflush(file);
        return;
    }
    if (size > SIZE_MAX - target->output_size) {
        target->output_failed = 1;
        return;
    }
    if (target->output_size + size > target->output_capacity) {
        capacity = target->output_capacity ? target->output_capacity : 256;
        while (capacity < target->output_size + size) {
            if (capacity > SIZE_MAX / 2) {
                capacity = target->output_size + size;
                break;
            }
            capacity *= 2;
        }
        output = (char *)realloc(target->output, capacity);
        if (output == NULL) {
            target->output_failed = 1;
            return;
        }
        target->output = output;
        target->output_capacity = capacity;
    }
    if (size) memcpy(target->output + target->output_size, bytes, size);
    target->output_size += size;
    target->output_stream = stream;
}

static void watch_memory(void *context, uint64_t address, size_t size, int is_write)
{
    emul_target *target = (emul_target *)context;
    size_t index;
    if (!size) return;
    if (target->written_tracking && is_write) {
        uint64_t first = address >> 12u, last = (address + size - 1u) >> 12u, page;
        for (page = first; page <= last; ++page) emul_written_add(target, page);
    }
    if (target->watch_hit) return;
    for (index = 0; index < target->breakpoint_count; ++index) {
        const emul_breakpoint *bp = &target->breakpoints[index];
        if (bp->type != XXDEBUGSCRIPT_BP_HW_ACCESS && !(bp->type == XXDEBUGSCRIPT_BP_HW_WRITE && is_write)) continue;
        if (address <= bp->address ? bp->address - address >= size : address - bp->address >= bp->size) continue;
        if (getenv("XXEMUL_WIN_TRACE_WATCHES") != NULL) {
            uint64_t ip = 0;
            (void)xxemul_get_current_address(target->emulator, &ip);
            fprintf(stderr, "[xxemul watch] id=%u address=%llx size=%llu write=%d ip=%llx\n", (unsigned)bp->id,
                    (unsigned long long)address, (unsigned long long)size, is_write, (unsigned long long)ip);
        }
        target->watch_hit = 1;
        target->watch_id = bp->id;
        return;
    }
}

static int emul_x86_elf(const emul_target *target)
{
    if (target->format != XXDEBUGSCRIPT_FORMAT_ELF32 && target->format != XXDEBUGSCRIPT_FORMAT_ELF64) return 0;
    xxdebugscript_mode mode = current_mode(target->emulator);
    return mode == XXDEBUGSCRIPT_MODE_X86_32 || mode == XXDEBUGSCRIPT_MODE_X86_64;
}

static void install_hooks(emul_target *target)
{
    if (target->telemetry) xxemul_set_memory_metrics(target->emulator, &target->telemetry->memory);
    xxemul_set_output_callback(target->emulator, capture_output, target);
    xxemul_set_memory_hook(target->emulator, watch_memory, target);
    /* In x86 ELF, INT3 is a debugger stop, not the program's exit. */
    if (emul_x86_elf(target)) xxemul_set_debug_traps(target->emulator, 1);
    /* Windows breakpoints in this adapter are address-compared on every step, so the
     * engine's debug-trap mode is not needed. Worse, debug_traps makes the
     * engine skip Windows exception dispatch for int3 (xxemul_step), which
     * protectors detect as an attached debugger (VMProtect "max protection"
     * aborts with "A debugger has been found running"). Leave guest int3
     * delivery to the guest SEH/VEH handlers; unhandled int3 still surfaces as
     * XXEMUL_STATUS_BREAKPOINT and is ignored by emul_wait_event. */
    target->hooks_installed = 1;
}

static void clear_hooks(emul_target *target)
{
    if (target->emulator != NULL && target->hooks_installed) {
        xxemul_set_output_callback(target->emulator, NULL, NULL);
        xxemul_set_memory_hook(target->emulator, NULL, NULL);
        if (target->telemetry) xxemul_set_memory_metrics(target->emulator, NULL);
        xxemul_set_debug_traps(target->emulator, 0);
    }
    target->hooks_installed = 0;
}

static void emul_destroy(void *context)
{
    emul_target *target = (emul_target *)context;
    if (target == NULL) return;
    clear_hooks(target);
    if (target->owns_emulator) xxemul_destroy(target->emulator);
#ifdef XXDEBUGSCRIPT_HAVE_CPM
    if (target->cpm) xxemul_cpm_destroy(target->cpm);
#endif
    free(target->telemetry);
    free(target->breakpoints);
    free(target->written_pages);
    free(target->output);
    free(target->reported_output);
    free(target);
}

static xxdebugscript_status emul_launch(void *context, const xxdebugscript_launch_options *options)
{
    emul_target *target = (emul_target *)context;
    xxemul_status status;
    const char *self[1];
    const char *const *argv;
    int argc;
#if XXEMUL_ENABLE_ELF
    uint64_t selected_export = 0;
    const char *guest_argv[129];
#endif
    uint64_t mapped_entry = 0u;
    if (options == NULL || options->path == NULL || options->argc < 0 || (options->argc && options->argv == NULL)) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (target->phase != EMUL_IDLE) return XXDEBUGSCRIPT_E_STATE;
    if (options->flags & ~(XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY | XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT | XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF |
                           XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON)) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    if (target->process_prepared) {
        if (options->format != XXDEBUGSCRIPT_FORMAT_AUTO && options->format != target->format)
            return XXDEBUGSCRIPT_E_BAD_IMAGE;
    } else {
        target->format = options->format == XXDEBUGSCRIPT_FORMAT_AUTO ? detect_format(options->path) : options->format;
    }
    if (target->format == XXDEBUGSCRIPT_FORMAT_CPM_Z80 || target->format == XXDEBUGSCRIPT_FORMAT_CPM_8080) {
#ifdef XXDEBUGSCRIPT_HAVE_CPM
        xxemul_cpm_config config = {0};
        if (target->emulator || options->image_base) return XXDEBUGSCRIPT_E_UNSUPPORTED;
        config.cpu = target->format == XXDEBUGSCRIPT_FORMAT_CPM_Z80 ? XXEMUL_CPM_CPU_Z80 : XXEMUL_CPM_CPU_8080;
        config.program_path = options->path;
        config.working_directory = options->working_directory;
        if (options->argc > 1) {
            config.argument_count = (size_t)options->argc - 1;
            config.arguments = options->argv + 1;
        }
        target->cpm = xxemul_cpm_create(&config, capture_output, target, NULL, 0);
        if (!target->cpm) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        target->emulator = xxemul_cpm_get_cpu(target->cpm);
        target->process_prepared = 1;
#else
        return XXDEBUGSCRIPT_E_UNSUPPORTED;
#endif
    } else if (!image_format(target->format)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    if (target->emulator == NULL) {
        target->emulator = xxemul_create_image_file_at(image_format(target->format), options->path, options->image_base, &status);
        if (target->emulator == NULL) return map_status(status);
        target->owns_emulator = 1;
    }
    /* Slice selection is complete. Start the selected process by word size. */
    if (target->format >= XXDEBUGSCRIPT_FORMAT_MACHO_I386 && target->format <= XXDEBUGSCRIPT_FORMAT_MACHO_ARM64E)
        target->format = target->format <= XXDEBUGSCRIPT_FORMAT_MACHO_ARM ? XXDEBUGSCRIPT_FORMAT_MACHO32 : XXDEBUGSCRIPT_FORMAT_MACHO64;
    /* The explicit DOS loader uses the MZ process ABI after loading. */
    if (target->format == XXDEBUGSCRIPT_FORMAT_DOS_EXE) target->format = XXDEBUGSCRIPT_FORMAT_MZ;
    if (options->image_base) {
        if (target->format == XXDEBUGSCRIPT_FORMAT_COM || target->format == XXDEBUGSCRIPT_FORMAT_MZ) {
            xxemul_x86_state registers;
            if (xxemul_get_x86_state(target->emulator, &registers) != XXEMUL_STATUS_OK ||
                (((uint64_t)registers.segment[XXEMUL_X86_DS] + 0x10u) << 4) != options->image_base)
                return XXDEBUGSCRIPT_E_STATE;
        } else if (xxemul_get_region_address(target->emulator) != options->image_base) return XXDEBUGSCRIPT_E_STATE;
    }
    if (current_mode(target->emulator) == XXDEBUGSCRIPT_MODE_UNKNOWN) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    if (options->flags & (XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF | XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON))
        (void)xxemul_windows_set_dep(target->emulator,
                                     (options->flags & XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF) ? XXEMUL_WINDOWS_DEP_OFF : XXEMUL_WINDOWS_DEP_ON);
    argv = options->argv;
    argc = options->argc;
    if (!argc) {
        self[0] = options->path;
        argv = self;
        argc = 1;
    }
    if (target->format == XXDEBUGSCRIPT_FORMAT_PE32 || target->format == XXDEBUGSCRIPT_FORMAT_PE64) {
        if (!entryless_pe_dll(target->emulator))
            mapped_entry = target->process_prepared ? target->image_entry : current_address(target);
    }
    if (!target->process_prepared) {
#if XXEMUL_ENABLE_ELF
        if (target->format == XXDEBUGSCRIPT_FORMAT_ELF32 || target->format == XXDEBUGSCRIPT_FORMAT_ELF64) {
            status = xxemul_elf_primary_launch_args(target->emulator, &argc, &argv, guest_argv, sizeof(guest_argv) / sizeof(*guest_argv), &selected_export);
            if (status != XXEMUL_STATUS_OK) return status == XXEMUL_STATUS_ADDRESS_FAULT ? XXDEBUGSCRIPT_E_NOT_FOUND : map_status(status);
        }
#endif
        status = xxemul_start_process(target->emulator, image_format(target->format), options->path,
                                      options->working_directory ? options->working_directory : ".", argc, argv);
        if (status == XXEMUL_STATUS_INVALID_ARGUMENT && argc > 1 &&
            (target->format == XXDEBUGSCRIPT_FORMAT_MACHO32 ||
             (target->format == XXDEBUGSCRIPT_FORMAT_MACHO64 && xxemul_get_arch(target->emulator) == XXEMUL_ARCH_X86) ||
             xxdebugscript_mode_is_8bit(current_mode(target->emulator)) || xxemul_get_arch(target->emulator) == XXEMUL_ARCH_SPU))
            return XXDEBUGSCRIPT_E_NO_COMMAND_LINE;
        if (status != XXEMUL_STATUS_OK) return map_status(status);
    }
    target->image_entry = (target->format == XXDEBUGSCRIPT_FORMAT_PE32 || target->format == XXDEBUGSCRIPT_FORMAT_PE64) ? mapped_entry : current_address(target);
#if XXEMUL_ENABLE_ELF
    if (target->format == XXDEBUGSCRIPT_FORMAT_ELF32 || target->format == XXDEBUGSCRIPT_FORMAT_ELF64) {
        uint64_t initializer = 0;
        if (xxemul_elf_primary_get_entry(target->emulator, &initializer) == XXEMUL_STATUS_OK) {
            if (selected_export) initializer = selected_export;
            if (target->format == XXDEBUGSCRIPT_FORMAT_ELF32 && xxemul_get_arch(target->emulator) == XXEMUL_ARCH_ARM) initializer &= ~UINT64_C(1);
            target->image_entry = initializer;
        }
    }
#endif
    target->capture_output = (options->flags & XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT) != 0;
    target->break_on_entry = (options->flags & XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY) != 0;
    install_hooks(target);
    target->phase = EMUL_CREATED;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_resume(void *context, int step)
{
    emul_target *target = (emul_target *)context;
    if (target->phase != EMUL_READY) return XXDEBUGSCRIPT_E_STATE;
    target->step_mode = step != 0;
    target->phase = EMUL_RUNNING;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_terminate(void *context, int exit_code)
{
    emul_target *target = (emul_target *)context;
    if (target->phase == EMUL_IDLE || target->phase == EMUL_DONE) return XXDEBUGSCRIPT_E_STATE;
    target->exit_code = exit_code;
    target->phase = EMUL_EXITING;
    target->has_pending = 0;
    return XXDEBUGSCRIPT_OK;
}

static void fill_created(emul_target *target, xxdebugscript_event *event)
{
    event->kind = XXDEBUGSCRIPT_EVENT_CREATED;
    event->address = current_address(target);
    event->entry = target->image_entry;
    event->image_base = xxemul_get_region_address(target->emulator);
    event->image_size = xxemul_get_region_size(target->emulator);
    event->mode = current_mode(target->emulator);
}

static int try_exec(emul_target *target, xxdebugscript_event *event)
{
    xxemul_status status;
    xxemul *successor;
    if (target->format != XXDEBUGSCRIPT_FORMAT_ELF32 && target->format != XXDEBUGSCRIPT_FORMAT_ELF64) return 0;
    successor = xxemul_create_exec_successor(target->emulator, &status);
    if (successor == NULL) return 0;
    clear_hooks(target);
    if (target->owns_emulator) xxemul_destroy(target->emulator);
    target->emulator = successor;
    target->image_entry = current_address(target);
    target->owns_emulator = 1;
    target->format = (current_mode(successor) == XXDEBUGSCRIPT_MODE_X86_64 || current_mode(successor) == XXDEBUGSCRIPT_MODE_ARM64) ? XXDEBUGSCRIPT_FORMAT_ELF64
                                                                                                                                   : XXDEBUGSCRIPT_FORMAT_ELF32;
    target->breakpoint_count = 0;
    target->skip_breakpoint = 0;
    install_hooks(target);
    /* The common interface has no exec event. Refresh the main-image view
     * without calling the script's create callback a second time. */
    event->kind = XXDEBUGSCRIPT_EVENT_NONE;
    event->address = current_address(target);
    return 1;
}

#define EMUL_LOOP_STEPS UINT64_C(200000000)

/* Some packers legitimately decode a whole payload from a single hot page
 * (ANDpakk2 executes its LZMA loop for hundreds of millions of steps inside
 * one 4 KB page). XXDEBUGSCRIPT_LOOP_STEPS overrides the watchdog limit and
 * 0 disables it, so such samples can be given the time they need. */
static uint64_t emul_loop_limit(void)
{
    static uint64_t limit = UINT64_MAX;
    if (limit == UINT64_MAX) {
        const char *value = getenv("XXDEBUGSCRIPT_LOOP_STEPS");
        limit = (value != NULL && value[0] != '\0') ? strtoull(value, NULL, 0) : EMUL_LOOP_STEPS;
    }
    return limit;
}

static int emul_loop_watchdog(emul_target *target, uint64_t address, xxdebugscript_event *event)
{
    uint64_t page = address & ~UINT64_C(0xfff);
    uint64_t limit = emul_loop_limit();
    if (page != target->loop_page) {
        if (target->telemetry && target->loop_steps > target->telemetry->loop_peak)
            target->telemetry->loop_peak = target->loop_steps;
        target->loop_page = page;
        target->loop_steps = 0;
        return 0;
    }
    if (limit == 0u) return 0;
    if (++target->loop_steps < limit) return 0;
    if (target->telemetry) target->telemetry->watchdog_tripped = 1;
    target->loop_steps = 0;
    event->kind = XXDEBUGSCRIPT_EVENT_EXCEPTION;
    event->address = address;
    event->text = "protector loop (no progress within one page)";
    return 1;
}

static xxdebugscript_status emul_next_event(void *context, xxdebugscript_event *event)
{
    emul_target *target = (emul_target *)context;
    if (event == NULL) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memset(event, 0, sizeof(*event));
    if (target->phase == EMUL_CREATED) {
        fill_created(target, event);
        target->phase = EMUL_READY;
        return XXDEBUGSCRIPT_OK;
    }
    if (target->phase == EMUL_EXITING) {
        event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
        event->exit_code = target->exit_code;
        event->address = current_address(target);
        target->phase = EMUL_DONE;
        return XXDEBUGSCRIPT_OK;
    }
    if (target->phase != EMUL_RUNNING) return XXDEBUGSCRIPT_E_STATE;
    if (target->has_pending) {
        *event = target->pending;
        target->has_pending = 0;
    } else
        for (;;) {
            xxemul_step_info info;
            xxemul_status status;
            uint64_t address = current_address(target);
            size_t index;
            int stop = 0;
            if (emul_loop_watchdog(target, address, event)) {
                target->phase = EMUL_READY;
                return XXDEBUGSCRIPT_OK;
            }
            int pending_export = 0;
#if XXEMUL_ENABLE_ELF
            if (address == target->image_entry && (target->format == XXDEBUGSCRIPT_FORMAT_ELF32 || target->format == XXDEBUGSCRIPT_FORMAT_ELF64))
                pending_export = xxemul_elf_primary_function_pending(target->emulator);
#endif
            int skip = target->skip_breakpoint && target->skip_address == address;
            target->skip_breakpoint = 0;
            for (index = 0; !skip && index < target->breakpoint_count; ++index) {
                const emul_breakpoint *bp = &target->breakpoints[index];
                uint64_t range_end = bp->address + (bp->size ? bp->size : 1u);
                if (pending_export && bp->type == XXDEBUGSCRIPT_BP_ENTRY) continue;
                if (bp->type == XXDEBUGSCRIPT_BP_EXECUTE_WRITTEN) {
                    size_t skip_index;
                    int in_skip = 0;
                    if (!target->written_tracking || !emul_written_has(target, address >> 12u)) continue;
                    for (skip_index = 0; skip_index < target->written_skip_count; ++skip_index) {
                        if (address >= target->written_skip_start[skip_index] &&
                            address - target->written_skip_start[skip_index] <
                                target->written_skip_end[skip_index] - target->written_skip_start[skip_index]) {
                            in_skip = 1;
                            break;
                        }
                    }
                    if (in_skip) continue;
                } else if (!(address >= bp->address && address < range_end && (bp->type == XXDEBUGSCRIPT_BP_ENTRY || bp->type == XXDEBUGSCRIPT_BP_SOFTWARE || bp->type == XXDEBUGSCRIPT_BP_HW_EXECUTE))) {
                    continue;
                }
                {
                    event->kind = XXDEBUGSCRIPT_EVENT_BREAKPOINT;
                    event->address = address;
                    event->breakpoint_id = bp->id;
                    if (target->telemetry && bp->type == XXDEBUGSCRIPT_BP_HW_EXECUTE)
                        ++target->telemetry->hardware_breakpoints;
                    target->skip_breakpoint = 1;
                    target->skip_address = address;
                    if (!pending_export && address == target->image_entry) target->break_on_entry = 0;
                    target->phase = EMUL_READY;
                    return XXDEBUGSCRIPT_OK;
                }
            }
            if (target->break_on_entry && !pending_export && address == target->image_entry) {
                target->break_on_entry = 0;
                event->kind = XXDEBUGSCRIPT_EVENT_BREAKPOINT;
                event->address = address;
                target->phase = EMUL_READY;
                return XXDEBUGSCRIPT_OK;
            }
            if (target->poll && (++target->poll_steps & EMUL_POLL_STEP_MASK) == 0) {
                uint64_t now = emul_clock_ms();
                if (now - target->poll_last_ms >= XXDEBUGSCRIPT_POLL_MS) {
                    target->poll_last_ms = now;
                    if (target->poll(target->poll_context, target->poll_steps)) {
                        event->kind = XXDEBUGSCRIPT_EVENT_EXCEPTION;
                        event->address = address;
                        event->text = XXDEBUGSCRIPT_CANCELLED;
                        break;
                    }
                }
            }
            if (target->instruction_limit && target->instruction_count == target->instruction_limit) {
                event->kind = XXDEBUGSCRIPT_EVENT_EXCEPTION;
                event->address = address;
                event->text = "guest instruction limit reached";
                break;
            }
            if (target->instruction_limit) ++target->instruction_count;
            memset(&info, 0, sizeof(info));
            target->watch_hit = 0;
#ifdef XXDEBUGSCRIPT_HAVE_CPM
            if (target->cpm) {
                switch (xxemul_cpm_run(target->cpm, 1, NULL)) {
                    case XXEMUL_CPM_RUNNING: status = XXEMUL_STATUS_OK; break;
                    case XXEMUL_CPM_EXITED: status = XXEMUL_STATUS_HALTED; break;
                    case XXEMUL_CPM_WAITING: status = XXEMUL_STATUS_INPUT_REQUIRED; break;
                    default: status = XXEMUL_STATUS_UNSUPPORTED_INSTRUCTION; break;
                }
            } else
#endif
            {
                status = xxemul_step(target->emulator, &info);
            }
#if XXEMUL_ENABLE_WINDOWS
            if (target->trace_enabled && status == XXEMUL_STATUS_OK) xxemul_windows_trace_record(target->emulator);
#endif
            if (target->telemetry && (++target->telemetry->instructions & UINT64_C(0xfffff)) == 0) {
                target->telemetry->loop_steps = target->loop_steps;
                xxds_report_progress(target->telemetry);
            }
            event->address = current_address(target);
            if (target->output_failed) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
            if (status == XXEMUL_STATUS_OK || status == XXEMUL_STATUS_BREAKPOINT) {
                if (target->watch_hit) {
                    event->kind = XXDEBUGSCRIPT_EVENT_WATCHPOINT;
                    event->breakpoint_id = target->watch_id;
                    stop = 1;
                } else if (status == XXEMUL_STATUS_BREAKPOINT && target->step_mode && emul_x86_elf(target)) {
                    /* Deliver the completed instruction before executing the next one. */
                    event->kind = XXDEBUGSCRIPT_EVENT_STEP;
                    stop = 1;
                } else if (status == XXEMUL_STATUS_BREAKPOINT) {
                    /* A guest int3 that reaches here had no guest SEH handler
                     * (the engine delivers EXCEPTION_BREAKPOINT to the stub's
                     * handler first and only returns BREAKPOINT unhandled).
                     * Protector stubs use such int3s as anti-debug/flow
                     * markers (FishPE 1.02+ class); the core already advanced
                     * ip past the trap, so keep running. Real decoder int3s
                     * (PeX/JDPack class) never reach this branch: their SEH
                     * consumes the exception inside the engine step. */
                    continue;
                } else if (target->step_mode) {
                    event->kind = XXDEBUGSCRIPT_EVENT_STEP;
                    stop = 1;
                }
            } else if (status == XXEMUL_STATUS_HALTED) {
                if (!try_exec(target, event)) {
#ifdef XXDEBUGSCRIPT_HAVE_CPM
                    if (target->cpm) target->exit_code = xxemul_cpm_exit_code(target->cpm);
                    else
#endif
                        target->exit_code = xxemul_process_exit_code(target->emulator);
                    event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
                    event->exit_code = target->exit_code;
                }
                stop = 1;
            } else if (status == XXEMUL_STATUS_INPUT_REQUIRED) {
                event->kind = XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED;
                stop = 1;
            } else {
                event->kind = XXDEBUGSCRIPT_EVENT_EXCEPTION;
                event->address = address;
                if (status == XXEMUL_STATUS_UNSUPPORTED_INSTRUCTION) {
                    /* Include the faulting bytes so a batch log alone is
                     * enough to identify the missing opcode. */
                    uint8_t bytes[16];
                    size_t k = 0;
                    int n = snprintf(target->fault_text, sizeof(target->fault_text), "unsupported instruction");
                    for (; k < sizeof(bytes) && n > 0 && (size_t)n + 3u < sizeof(target->fault_text); ++k) {
                        if (xxemul_read_memory(target->emulator, address + k, &bytes[k], 1) != XXEMUL_STATUS_OK) break;
                        n += snprintf(target->fault_text + n, sizeof(target->fault_text) - (size_t)n, " %02x", bytes[k]);
                    }
                    event->text = target->fault_text;
                } else {
                    event->text = xxemul_status_string(status);
                }
                stop = 1;
            }
            if (target->output_size) {
                if (stop) {
                    target->pending = *event;
                    target->has_pending = 1;
                }
                free(target->reported_output);
                target->reported_output = target->output;
                memset(event, 0, sizeof(*event));
                event->kind = XXDEBUGSCRIPT_EVENT_OUTPUT;
                event->address = current_address(target);
                event->text = target->reported_output;
                event->text_size = target->output_size;
                event->stream = target->output_stream;
                target->output = NULL;
                target->output_size = target->output_capacity = 0;
                target->phase = EMUL_READY;
                return XXDEBUGSCRIPT_OK;
            }
            if (stop) break;
        }
    target->phase = event->kind == XXDEBUGSCRIPT_EVENT_EXITED ? EMUL_DONE : EMUL_READY;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_wait_event(void *context, xxdebugscript_event *event)
{
    emul_target *target = context;
    xxds_telemetry *t = target->telemetry;
    if (t) t->loop_limit = emul_loop_limit();
    xxdebugscript_status status = emul_next_event(context, event);
    if (t) {
        t->loop_steps = t->watchdog_tripped ? t->loop_limit : target->loop_steps;
        if (t->loop_steps > t->loop_peak) t->loop_peak = t->loop_steps;
        if (status == XXDEBUGSCRIPT_OK && event->kind == XXDEBUGSCRIPT_EVENT_WATCHPOINT) ++t->watchpoints;
    }
    return status;
}

static xxdebugscript_status emul_read(void *context, uint64_t address, void *buffer, size_t size, size_t *done)
{
    emul_target *target = (emul_target *)context;
    size_t count;
    if (done == NULL || (size && buffer == NULL)) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    *done = 0;
    if (target->emulator == NULL) return XXDEBUGSCRIPT_E_STATE;
    if (size > UINT64_MAX - address) return XXDEBUGSCRIPT_E_ACCESS;
    if (!size || xxemul_read_memory(target->emulator, address, buffer, size) == XXEMUL_STATUS_OK) {
        *done = size;
        return XXDEBUGSCRIPT_OK;
    }
    for (count = 0; count < size; ++count)
        if (xxemul_read_memory(target->emulator, address + count, (unsigned char *)buffer + count, 1) != XXEMUL_STATUS_OK) break;
    *done = count;
    return count ? XXDEBUGSCRIPT_OK : XXDEBUGSCRIPT_E_ACCESS;
}

static xxdebugscript_status emul_write(void *context, uint64_t address, const void *buffer, size_t size, size_t *done)
{
    emul_target *target = (emul_target *)context;
    size_t count;
    if (done == NULL || (size && buffer == NULL)) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    *done = 0;
    if (target->emulator == NULL) return XXDEBUGSCRIPT_E_STATE;
    if (size > UINT64_MAX - address) return XXDEBUGSCRIPT_E_ACCESS;
    if (!size || xxemul_write_memory(target->emulator, address, buffer, size) == XXEMUL_STATUS_OK) {
        *done = size;
        return XXDEBUGSCRIPT_OK;
    }
    for (count = 0; count < size; ++count)
        if (xxemul_write_memory(target->emulator, address + count, (const unsigned char *)buffer + count, 1) != XXEMUL_STATUS_OK) break;
    *done = count;
    return count ? XXDEBUGSCRIPT_OK : XXDEBUGSCRIPT_E_ACCESS;
}

static xxdebugscript_status emul_get_mode(void *context, xxdebugscript_mode *mode)
{
    emul_target *target = (emul_target *)context;
    if (mode == NULL) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (target->emulator == NULL) return XXDEBUGSCRIPT_E_STATE;
    *mode = current_mode(target->emulator);
    return *mode == XXDEBUGSCRIPT_MODE_UNKNOWN ? XXDEBUGSCRIPT_E_UNSUPPORTED : XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_get_registers(void *context, xxdebugscript_registers *registers)
{
    emul_target *target = (emul_target *)context;
    size_t index;
    if (registers == NULL) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (target->emulator == NULL) return XXDEBUGSCRIPT_E_STATE;
    memset(registers, 0, sizeof(*registers));
    registers->mode = current_mode(target->emulator);
#ifdef XXDEBUGSCRIPT_HAVE_CPM
    if (xxdebugscript_mode_is_cpm(registers->mode)) {
        xxemul_z80_state source;
        xxemul_status status = xxemul_get_z80_state(target->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        registers->pc = registers->ip = (uint16_t)source.pc;
        registers->sp = (uint16_t)source.sp;
        registers->flags = source.f;
        registers->gpr[0] = ((uint16_t)source.a << 8) | source.f;
        registers->gpr[1] = (uint16_t)source.bc;
        registers->gpr[2] = (uint16_t)source.de;
        registers->gpr[3] = (uint16_t)source.hl;
        if (registers->mode == XXDEBUGSCRIPT_MODE_Z80) {
            registers->gpr[4] = (uint16_t)source.ix;
            registers->gpr[5] = (uint16_t)source.iy;
        }
        return XXDEBUGSCRIPT_OK;
    }
#endif
#if XXEMUL_ENABLE_MOS65XX
    if (registers->mode == XXDEBUGSCRIPT_MODE_MOS6502) {
        xxemul_mos65xx_state source;
        xxemul_status status = xxemul_get_mos65xx_state(target->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        registers->pc = registers->ip = (uint16_t)source.pc;
        registers->gpr[0] = (uint8_t)source.a;
        registers->gpr[1] = (uint8_t)source.x;
        registers->gpr[2] = (uint8_t)source.sp;
        registers->gpr[3] = (uint8_t)source.y;
        registers->sp = 0x100u | (uint8_t)(registers->gpr[2] + 1u);
        registers->flags = source.p;
        return XXDEBUGSCRIPT_OK;
    }
#endif
#if XXEMUL_ENABLE_M680X
    if (registers->mode == XXDEBUGSCRIPT_MODE_MC6800 || registers->mode == XXDEBUGSCRIPT_MODE_MC6809) {
        xxemul_m680x_state source;
        xxemul_status status = xxemul_get_m680x_state(target->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        registers->pc = registers->ip = (uint16_t)source.pc;
        registers->gpr[0] = (uint8_t)source.a;
        registers->gpr[1] = source.x;
        registers->gpr[2] = source.sp;
        registers->gpr[3] = source.y;
        registers->gpr[4] = source.b;
        registers->gpr[5] = source.u;
        registers->gpr[6] = source.dp;
        registers->sp = (uint16_t)(registers->gpr[2] + (registers->mode == XXDEBUGSCRIPT_MODE_MC6800));
        registers->flags = source.cc;
        return XXDEBUGSCRIPT_OK;
    }
#endif
#ifdef XXEMUL_MODE_IA64
    if (registers->mode == XXDEBUGSCRIPT_MODE_IA64) {
        xxemul_ia64_state source;
        xxemul_status status = xxemul_get_ia64_state(((emul_target *)context)->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        if (source.rse_sof > 96u || source.rse_sol > source.rse_sof || source.rse_base > 96u - source.rse_sof) return XXDEBUGSCRIPT_E_STATE;
        registers->mode = XXDEBUGSCRIPT_MODE_IA64;
        memcpy(registers->gpr, source.gr, sizeof(registers->gpr));
        registers->pc = registers->ip = source.ip;
        registers->sp = source.gr[12];
        registers->flags = source.predicates;
        registers->hi = source.pfs;
        registers->lo = source.rse_sof | ((uint64_t)source.rse_sol << 8);
        return XXDEBUGSCRIPT_OK;
    }
#endif
#if XXEMUL_ENABLE_SPU
    if (registers->mode == XXDEBUGSCRIPT_MODE_SPU) {
        xxemul_spu_state source;
        xxemul_status status = xxemul_get_spu_state(((emul_target *)context)->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        registers->mode = XXDEBUGSCRIPT_MODE_SPU;
        registers->pc = registers->ip = source.pc;
        registers->sp = xxdebugscript_spu_word(source.gpr[1]);
        registers->flags = source.stop_code;
        return XXDEBUGSCRIPT_OK;
    }
#endif
#if XXEMUL_ENABLE_SPARC
    if (xxdebugscript_mode_is_sparc(registers->mode)) {
        xxemul_sparc_state source;
        xxemul_status status = xxemul_get_sparc_state(target->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        int wide = registers->mode == XXDEBUGSCRIPT_MODE_SPARC64;
        uint64_t mask = wide ? UINT64_MAX : UINT32_MAX;
        for (index = 0; index < 32; ++index) registers->gpr[index] = source.r[index] & mask;
        registers->pc = registers->ip = source.pc & mask;
        registers->sp = registers->gpr[14] + (wide ? 2047u : 0u);
        registers->hi = source.npc & mask;
        registers->lo = source.fsr & mask;
        registers->fpsr = (uint32_t)source.y;
        registers->flags = source.ccr & (wide ? 255u : 15u);
        return XXDEBUGSCRIPT_OK;
    }
#endif
#if XXEMUL_ENABLE_PPC
    if (xxdebugscript_mode_is_ppc(registers->mode)) {
        xxemul_ppc_state source;
        xxemul_status status = xxemul_get_ppc_state(target->emulator, &source);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        memcpy(registers->gpr, source.gpr, sizeof(source.gpr));
        registers->pc = registers->ip = source.pc;
        registers->sp = source.gpr[1];
        registers->hi = source.lr;
        registers->lo = source.ctr;
        registers->flags = ((uint64_t)source.xer << 32) | source.cr;
        return XXDEBUGSCRIPT_OK;
    }
#endif
    if (registers->mode == XXDEBUGSCRIPT_MODE_M68K) {
        xxemul_m68k_state m68k;
        xxemul_status status = xxemul_get_m68k_state(target->emulator, &m68k);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 0; index < 8; ++index) registers->gpr[index] = m68k.d[index];
        for (index = 0; index < 8; ++index) registers->gpr[8 + index] = m68k.a[index];
        registers->pc = registers->ip = m68k.pc;
        registers->sp = m68k.a[7];
        registers->flags = m68k.sr;
        return XXDEBUGSCRIPT_OK;
    }
#if XXEMUL_ENABLE_RISCV
    if (registers->mode == XXDEBUGSCRIPT_MODE_RISCV32 || registers->mode == XXDEBUGSCRIPT_MODE_RISCV64) {
        xxemul_riscv_state rv;
        uint64_t mask = registers->mode == XXDEBUGSCRIPT_MODE_RISCV32 ? UINT32_MAX : UINT64_MAX;
        xxemul_status status = xxemul_get_riscv_state(target->emulator, &rv);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 0; index < 32; ++index) registers->gpr[index] = rv.x[index] & mask;
        registers->pc = registers->ip = rv.pc & mask;
        registers->sp = registers->gpr[2];
        registers->flags = rv.fcsr;
        return XXDEBUGSCRIPT_OK;
    }
#endif
    if (registers->mode == XXDEBUGSCRIPT_MODE_MIPS64 || registers->mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        xxemul_mips64_state mips;
        xxemul_status status = xxemul_get_mips64_state(target->emulator, &mips);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 0; index < 32; ++index) registers->gpr[index] = mips.gpr[index];
        registers->pc = registers->ip = mips.pc;
        registers->sp = mips.gpr[29];
        registers->hi = mips.hi;
        registers->lo = mips.lo;
        return XXDEBUGSCRIPT_OK;
    }
    if (registers->mode == XXDEBUGSCRIPT_MODE_MIPS32 || registers->mode == XXDEBUGSCRIPT_MODE_MIPS32_BE) {
        xxemul_mips_state mips;
        xxemul_status status = xxemul_get_mips_state(target->emulator, &mips);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 0; index < 32; ++index) registers->gpr[index] = mips.gpr[index];
        registers->pc = registers->ip = mips.pc;
        registers->sp = mips.gpr[29];
        registers->hi = mips.hi;
        registers->lo = mips.lo;
    } else if (registers->mode == XXDEBUGSCRIPT_MODE_ARM64 || registers->mode == XXDEBUGSCRIPT_MODE_ARM_A32 || registers->mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
        xxemul_arm_state arm;
        xxemul_status status = xxemul_get_arm_state(target->emulator, &arm);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        memcpy(registers->gpr, arm.gpr, sizeof(arm.gpr));
        registers->pc = arm.pc;
        registers->sp = arm.sp;
        registers->flags = arm.pstate;
        registers->fpsr = arm.fpsr;
        registers->fpcr = arm.fpcr;
        registers->ip = arm.pc;
        if (registers->mode != XXDEBUGSCRIPT_MODE_ARM64) {
            for (index = 0; index < 16; ++index) registers->gpr[index] &= UINT32_MAX;
            registers->gpr[13] = arm.sp & UINT32_MAX;
            registers->gpr[15] = arm.pc & UINT32_MAX;
            if (registers->mode == XXDEBUGSCRIPT_MODE_ARM_T32) registers->flags |= 0x20u;
            else registers->flags &= ~UINT64_C(0x20);
        }
    } else {
        xxemul_x86_state x86;
        xxemul_status status = xxemul_get_x86_state(target->emulator, &x86);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 0; index < XXEMUL_X86_GPR_COUNT; ++index) registers->gpr[index] = x86.gpr[index];
        registers->ip = x86.ip;
        registers->pc = current_address(target);
        registers->sp = x86.gpr[XXEMUL_X86_RSP];
        registers->flags = x86.flags;
        for (index = 0; index < 6; ++index) registers->segments[index] = x86.segment[index];
    }
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_set_registers(void *context, const xxdebugscript_registers *registers)
{
    emul_target *target = (emul_target *)context;
    size_t index;
    if (registers == NULL) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (target->emulator == NULL || xxemul_is_halted(target->emulator)) return XXDEBUGSCRIPT_E_STATE;
    xxdebugscript_mode mode = current_mode(target->emulator);
    if (xxdebugscript_registers_read_only(mode)) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    if (mode == XXDEBUGSCRIPT_MODE_M68K) {
        xxemul_m68k_state m68k;
        xxemul_status status = xxemul_get_m68k_state(target->emulator, &m68k);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        if (registers->mode && registers->mode != XXDEBUGSCRIPT_MODE_M68K) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        for (index = 0; index < 8; ++index) m68k.d[index] = (uint32_t)registers->gpr[index];
        for (index = 0; index < 8; ++index) m68k.a[index] = (uint32_t)registers->gpr[8 + index];
        m68k.pc = (uint32_t)registers->pc;
        m68k.sr = (uint16_t)registers->flags;
        m68k.a[7] = (uint32_t)registers->sp;
        return map_status(xxemul_set_m68k_state(target->emulator, &m68k));
    }
#if XXEMUL_ENABLE_RISCV
    if (mode == XXDEBUGSCRIPT_MODE_RISCV32 || mode == XXDEBUGSCRIPT_MODE_RISCV64) {
        xxemul_riscv_state rv;
        uint64_t mask = mode == XXDEBUGSCRIPT_MODE_RISCV32 ? UINT32_MAX : UINT64_MAX;
        if ((registers->mode && registers->mode != mode) || registers->gpr[0] || registers->pc > mask ||
            (registers->pc & 1u) || registers->flags > 255u) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        xxemul_status status = xxemul_get_riscv_state(target->emulator, &rv);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 1; index < 32; ++index) {
            uint64_t value = index == 2 ? registers->sp : registers->gpr[index];
            if (value > mask) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
            rv.x[index] = mode == XXDEBUGSCRIPT_MODE_RISCV32 ? (uint64_t)(int64_t)(int32_t)value : value;
        }
        rv.pc = registers->pc;
        rv.fcsr = (uint32_t)registers->flags;
        return map_status(xxemul_set_riscv_state(target->emulator, &rv));
    }
#endif
    if (mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        xxemul_mips64_state mips;
        if (registers->mode && registers->mode != mode) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        for (index = 0; index < 32; ++index) mips.gpr[index] = registers->gpr[index];
        mips.gpr[29] = registers->sp;
        mips.pc = registers->pc;
        mips.hi = registers->hi;
        mips.lo = registers->lo;
        return map_status(xxemul_set_mips64_state(target->emulator, &mips));
    }
    if (mode == XXDEBUGSCRIPT_MODE_MIPS32 || mode == XXDEBUGSCRIPT_MODE_MIPS32_BE) {
        xxemul_mips_state mips;
        if (registers->mode && registers->mode != mode) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        for (index = 0; index < 32; ++index) mips.gpr[index] = (uint32_t)registers->gpr[index];
        mips.gpr[29] = (uint32_t)registers->sp;
        mips.pc = (uint32_t)registers->pc;
        mips.hi = registers->hi;
        mips.lo = registers->lo;
        return map_status(xxemul_set_mips_state(target->emulator, &mips));
    } else if (mode == XXDEBUGSCRIPT_MODE_ARM64 || mode == XXDEBUGSCRIPT_MODE_ARM_A32 ||
               mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
        xxemul_arm_state arm;
        xxemul_status status = xxemul_get_arm_state(target->emulator, &arm);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        memcpy(arm.gpr, registers->gpr, sizeof(arm.gpr));
        arm.pc = registers->pc;
        arm.sp = registers->sp;
        arm.pstate = (uint32_t)registers->flags;
        arm.fpsr = registers->fpsr;
        arm.fpcr = registers->fpcr;
        if (mode != XXDEBUGSCRIPT_MODE_ARM64) {
            for (index = 0; index < 16; ++index) arm.gpr[index] &= UINT32_MAX;
            arm.pc &= UINT32_MAX;
            arm.sp &= UINT32_MAX;
        }
        return map_status(xxemul_set_arm_state(target->emulator, &arm));
    } else {
        xxemul_x86_state x86;
        xxemul_status status = xxemul_get_x86_state(target->emulator, &x86);
        if (status != XXEMUL_STATUS_OK) return map_status(status);
        for (index = 0; index < XXEMUL_X86_GPR_COUNT; ++index) x86.gpr[index] = registers->gpr[index];
        x86.ip = registers->ip;
        x86.flags = registers->flags;
        if (mode == XXDEBUGSCRIPT_MODE_X86_16)
            for (index = 0; index < 6; ++index) x86.segment[index] = registers->segments[index];
        return map_status(xxemul_set_x86_state(target->emulator, &x86));
    }
}

static xxdebugscript_status emul_set_breakpoint(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id)
{
    emul_target *target = (emul_target *)context;
    emul_breakpoint *entries, *entry;
    size_t capacity;
    if (id == NULL || !size) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (target->phase == EMUL_IDLE || target->phase == EMUL_DONE) return XXDEBUGSCRIPT_E_STATE;
    if (type != XXDEBUGSCRIPT_BP_ENTRY && type != XXDEBUGSCRIPT_BP_SOFTWARE && type != XXDEBUGSCRIPT_BP_HW_EXECUTE && type != XXDEBUGSCRIPT_BP_HW_WRITE && type != XXDEBUGSCRIPT_BP_HW_ACCESS &&
        type != XXDEBUGSCRIPT_BP_EXECUTE_WRITTEN)
        return XXDEBUGSCRIPT_E_UNSUPPORTED;
    if (type == XXDEBUGSCRIPT_BP_EXECUTE_WRITTEN && !target->written_tracking) {
        if (target->written_pages == NULL) {
            target->written_pages = (uint64_t *)calloc(EMUL_WRITTEN_CAPACITY, sizeof(uint64_t));
            if (target->written_pages == NULL) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
            target->written_capacity = EMUL_WRITTEN_CAPACITY;
        }
        emul_written_reset(target);
        target->written_skip_count = 0;
        target->written_tracking = 1;
    }
    if (target->next_id == UINT32_MAX) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
    if (target->breakpoint_count == target->breakpoint_capacity) {
        capacity = target->breakpoint_capacity ? target->breakpoint_capacity * 2 : 8;
        if (capacity < target->breakpoint_capacity || capacity > SIZE_MAX / sizeof(*entries)) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
        entries = (emul_breakpoint *)realloc(target->breakpoints, capacity * sizeof(*entries));
        if (entries == NULL) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
        target->breakpoints = entries;
        target->breakpoint_capacity = capacity;
    }
    entry = &target->breakpoints[target->breakpoint_count++];
    entry->id = ++target->next_id;
    entry->type = type;
    entry->address = address;
    entry->size = size;
    *id = entry->id;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_remove_breakpoint(void *context, uint32_t id)
{
    emul_target *target = (emul_target *)context;
    size_t index;
    for (index = 0; index < target->breakpoint_count; ++index) {
        if (target->breakpoints[index].id != id) continue;
        memmove(&target->breakpoints[index], &target->breakpoints[index + 1], (target->breakpoint_count - index - 1) * sizeof(*target->breakpoints));
        --target->breakpoint_count;
        return XXDEBUGSCRIPT_OK;
    }
    return XXDEBUGSCRIPT_E_NOT_FOUND;
}

static const char *emul_symbol_name(void *context, uint64_t address)
{
    emul_target *target = (emul_target *)context;
    const char *name;
    unsigned char dos[64], optional[144], directory[40], bytes[4];
    uint64_t base, rva;
    uint32_t nt, export_rva, export_size, name_count, functions, names, ordinals, index;
    if (target->emulator == NULL) return NULL;
#if XXEMUL_ENABLE_ELF
    name = xxemul_elf_describe_symbol(target->emulator, address, target->symbol_detail, sizeof(target->symbol_detail));
    if (name) return name;
#endif
#if XXEMUL_ENABLE_MSDOS
    name = xxemul_dos_timer_label(target->emulator, address, target->symbol_detail, sizeof(target->symbol_detail));
    if (name) return name;
#endif
    name = xxemul_symbol_qualified_name(target->emulator, address);
    if (name != NULL) return name;
    base = xxemul_get_region_address(target->emulator);
    if (address < base || address - base > UINT32_MAX || xxemul_read_memory(target->emulator, base, dos, sizeof(dos)) != XXEMUL_STATUS_OK || memcmp(dos, "MZ", 2))
        return NULL;
    nt = read32(dos + 60);
    if (nt > 0x100000u || base > UINT64_MAX - nt - sizeof(optional) || xxemul_read_memory(target->emulator, base + nt, optional, sizeof(optional)) != XXEMUL_STATUS_OK ||
        memcmp(optional, "PE\0\0", 4))
        return NULL;
    index = read16(optional + 24) == 0x20b ? 136u : read16(optional + 24) == 0x10b ? 120u : 0u;
    if (!index) return NULL;
    export_rva = read32(optional + index);
    export_size = read32(optional + index + 4);
    if (!export_rva || xxemul_read_memory(target->emulator, base + export_rva, directory, sizeof(directory)) != XXEMUL_STATUS_OK) return NULL;
    rva = address - base;
    if (rva >= export_rva && rva - export_rva < export_size) return NULL;
    name_count = read32(directory + 24);
    functions = read32(directory + 28);
    names = read32(directory + 32);
    ordinals = read32(directory + 36);
    if (name_count > 65536u) return NULL;
    for (index = 0; index < name_count; ++index) {
        uint16_t ordinal;
        uint32_t name_rva, function_rva;
        size_t length;
        if (xxemul_read_memory(target->emulator, base + ordinals + (uint64_t)index * 2, bytes, 2) != XXEMUL_STATUS_OK) return NULL;
        ordinal = read16(bytes);
        if (ordinal >= read32(directory + 20)) continue;
        if (xxemul_read_memory(target->emulator, base + functions + (uint64_t)ordinal * 4, bytes, 4) != XXEMUL_STATUS_OK) return NULL;
        function_rva = read32(bytes);
        if (function_rva != rva) continue;
        if (xxemul_read_memory(target->emulator, base + names + (uint64_t)index * 4, bytes, 4) != XXEMUL_STATUS_OK) return NULL;
        name_rva = read32(bytes);
        for (length = 0; length < sizeof(target->symbol) - 1; ++length) {
            if (xxemul_read_memory(target->emulator, base + name_rva + length, target->symbol + length, 1) != XXEMUL_STATUS_OK) return NULL;
            if (!target->symbol[length]) return target->symbol;
        }
        return NULL;
    }
    return NULL;
}

static xxdebugscript_status emul_resolve_symbol(void *context, const char *module, const char *name, uint64_t *address)
{
    emul_target *target = (emul_target *)context;
    uint64_t teb = 0u;
    unsigned width, segment;
    xxemul_status status;
    if (address) *address = 0u;
    if (!target || !target->emulator || !address) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (xxemul_get_mode(target->emulator) == XXEMUL_MODE_X86_32) {
        width = 4u;
        segment = XXEMUL_X86_FS;
        status = xxemul_x86_get_segment_base(target->emulator, segment, &teb);
    } else if (xxemul_get_mode(target->emulator) == XXEMUL_MODE_X86_64) {
        width = 8u;
        segment = XXEMUL_X86_GS;
        status = xxemul_x86_get_segment_base(target->emulator, segment, &teb);
    } else if (xxemul_get_mode(target->emulator) == XXEMUL_MODE_ARM_A32 || xxemul_get_mode(target->emulator) == XXEMUL_MODE_ARM_T32) {
        width = 4u;
        status = xxemul_get_windows_teb(target->emulator, &teb);
    } else if (xxemul_get_mode(target->emulator) == XXEMUL_MODE_ARM_A64) {
        width = 8u;
        status = xxemul_get_windows_teb(target->emulator, &teb);
    } else return XXDEBUGSCRIPT_E_UNSUPPORTED;
    if (status != XXEMUL_STATUS_OK) return map_status(status);
    return xxdebugscript_pe_resolve(emul_read, context, teb, width, module, name, address);
}

static xxdebugscript_status emul_set_execute_written_skip(void *context, uint64_t start, uint64_t end)
{
    emul_target *target = (emul_target *)context;
    if (target == NULL) return XXDEBUGSCRIPT_E_STATE;
    if (end <= start) return XXDEBUGSCRIPT_OK;
    if (target->written_skip_count >= EMUL_WRITTEN_SKIP_MAX) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    target->written_skip_start[target->written_skip_count] = start;
    target->written_skip_end[target->written_skip_count] = end;
    ++target->written_skip_count;
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_reset_written_pages(void *context)
{
    emul_target *target = (emul_target *)context;
    if (target == NULL) return XXDEBUGSCRIPT_E_STATE;
    emul_written_reset(target);
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status emul_set_poll(void *context, xxdebugscript_poll_fn poll, void *poll_context)
{
    emul_target *target = (emul_target *)context;
    if (target == NULL) return XXDEBUGSCRIPT_E_STATE;
    target->poll = poll;
    target->poll_context = poll_context;
    target->poll_steps = 0;
    /* The first call comes as soon as the guest runs, so that even a short
     * run shows progress and can be cancelled. */
    target->poll_last_ms = emul_clock_ms() - XXDEBUGSCRIPT_POLL_MS;
    return XXDEBUGSCRIPT_OK;
}

#if XXEMUL_ENABLE_SPU
static xxdebugscript_status emul_get_vector128(void *context, unsigned index, uint8_t bytes[16])
{
    if (!context || !bytes || index >= 128) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    xxemul_spu_state source;
    xxemul_status status = xxemul_get_spu_state(((emul_target *)context)->emulator, &source);
    if (status != XXEMUL_STATUS_OK) return map_status(status);
    memcpy(bytes, source.gpr[index], 16);
    return XXDEBUGSCRIPT_OK;
}
#endif

#ifdef XXEMUL_MODE_IA64
static xxdebugscript_status emul_get_scalar(void *context, char bank, unsigned index, uint64_t *value)
{
    if (!context || !value) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    xxemul_ia64_state source;
    xxemul_status status = xxemul_get_ia64_state(((emul_target *)context)->emulator, &source);
    if (status != XXEMUL_STATUS_OK) return map_status(status);
    if (source.rse_sof > 96u || source.rse_sol > source.rse_sof || source.rse_base > 96u - source.rse_sof) return XXDEBUGSCRIPT_E_STATE;
    if (bank == 'B' && index < 8) *value = source.br[index];
    else if (bank == 'R' && index >= 32 && index < 32u + source.rse_sof) *value = source.gr[index + source.rse_base];
    else return XXDEBUGSCRIPT_E_NOT_FOUND;
    return XXDEBUGSCRIPT_OK;
}
#endif

static xxdebugscript_status emul_set_instruction_limit(void *context, uint64_t limit)
{
    emul_target *target = (emul_target *)context;
    if (target == NULL) return XXDEBUGSCRIPT_E_STATE;
    if (target->phase != EMUL_IDLE) return XXDEBUGSCRIPT_E_STATE;
    target->instruction_limit = limit;
    target->instruction_count = 0u;
    return XXDEBUGSCRIPT_OK;
}

static const xxdebugscript_target_ops emul_ops = {XXDEBUGSCRIPT_TARGET_ABI,
                                                  emul_destroy,
                                                  emul_launch,
                                                  emul_wait_event,
                                                  emul_resume,
                                                  emul_terminate,
                                                  emul_read,
                                                  emul_write,
                                                  emul_get_registers,
                                                  emul_set_registers,
                                                  emul_get_mode,
                                                  emul_set_breakpoint,
                                                  emul_remove_breakpoint,
                                                  emul_symbol_name,
                                                  NULL,
                                                  NULL,
                                                  emul_resolve_symbol,
                                                  emul_set_execute_written_skip,
                                                  emul_reset_written_pages,
                                                  emul_set_poll,
#if XXEMUL_ENABLE_SPU
    emul_get_vector128,
#else
    NULL,
#endif
#ifdef XXEMUL_MODE_IA64
    emul_get_scalar
#else
    NULL
#endif
    , NULL, NULL, emul_set_instruction_limit
};

xxdebugscript_status xxdebugscript_target_from_xxemul(xxdebugscript_target *target, xxemul *emulator)
{
    emul_target *context;
    if (target == NULL) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memset(target, 0, sizeof(*target));
    context = (emul_target *)calloc(1, sizeof(*context));
    if (context) context->trace_enabled = getenv("XXEMUL_WIN_TRACE") != NULL;
    if (context == NULL) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
    context->emulator = emulator;
    target->ops = &emul_ops;
    target->context = context;
    target->adapter_name = "direct xxemul";
    return XXDEBUGSCRIPT_OK;
}

xxds_telemetry *xxds_emul_telemetry(const xxdebugscript_target *target)
{
    if (!target || target->ops != &emul_ops || !target->context) return NULL;
    return ((emul_target *)target->context)->telemetry;
}

xxdebugscript_status xxdebugscript_target_set_emul_telemetry(xxdebugscript_target *target, FILE *stream)
{
    if (!target || target->ops != &emul_ops || !target->context || !stream) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    emul_target *context = target->context;
    if (context->phase != EMUL_IDLE || context->telemetry) return XXDEBUGSCRIPT_E_STATE;
    context->telemetry = calloc(1, sizeof(*context->telemetry));
    if (!context->telemetry) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
    context->telemetry->stream = stream;
    return XXDEBUGSCRIPT_OK;
}

static JSVal emul_script_key(JSCtx *js, JSVal self, int argc, JSVal *argv, void *user)
{
    emul_target *target = user;
    (void)self;
    const char *usage = "DEBUGGER.key expects an ASCII byte and an optional DOS scan byte";
    if (argc < 1 || argc > 2 || argv[0].tag != JT_NUM || (argc == 2 && argv[1].tag != JT_NUM)) return js_throw(js, "%s", usage);
    double ascii = js_to_number(js, argv[0]);
    double scan = argc == 2 ? js_to_number(js, argv[1]) : 0;
    if (!(ascii >= 0 && ascii <= 255 && scan >= 0 && scan <= 255) || ascii != (uint8_t)ascii || scan != (uint8_t)scan)
        return js_throw(js, "%s", usage);
    if (!target->emulator) return js_bool(0);
    if (target->format == XXDEBUGSCRIPT_FORMAT_PE32 || target->format == XXDEBUGSCRIPT_FORMAT_PE64)
        return js_bool(xxemul_windows_push_console_key(target->emulator, (uint8_t)ascii, (uint8_t)scan) == XXEMUL_STATUS_OK);
    if (target->format != XXDEBUGSCRIPT_FORMAT_COM && target->format != XXDEBUGSCRIPT_FORMAT_MZ) return js_bool(0);
    return js_bool(xxemul_dos_push_key(target->emulator, (uint8_t)ascii, (uint8_t)scan) == XXEMUL_STATUS_OK);
}

static JSVal emul_script_scratch_enable(JSCtx *js, JSVal self, int argc, JSVal *argv, void *user)
{
    emul_target *target = user;
    xxemul_windows_scratch_config config;
    xxemul_status status;
    (void)self;
    memset(&config, 0, sizeof(config));
    if (!target->emulator || argc < 0 || argc > 4 || (argc >= 1 && argv[0].tag != JT_STR && argv[0].tag != JT_NULL))
        return js_throw(js, "scratchEnable expects optional parent, byte, file and operation limits");
    if (argc >= 1 && argv[0].tag == JT_STR) {
        if (!js_str_len(argv[0]) || js_str_len(argv[0]) != strlen(js_str_data(argv[0]))) return js_bool(0);
        config.parent_directory = js_str_data(argv[0]);
    }
    for (int i = 1; i < argc; ++i) {
        double value;
        if (argv[i].tag != JT_NUM) return js_throw(js, "scratchEnable limits must be nonnegative integers");
        value = js_to_number(js, argv[i]);
        if (!(value >= 0.0 && value <= 9007199254740991.0) || value != (uint64_t)value)
            return js_throw(js, "scratchEnable limits must be nonnegative integers");
        if (i == 1) config.max_bytes = (uint64_t)value;
        else if (i == 2) config.max_files = (uint64_t)value;
        else config.max_operations = (uint64_t)value;
    }
    status = xxemul_windows_scratch_enable(target->emulator, &config);
    return js_bool(status == XXEMUL_STATUS_OK);
}

static JSVal emul_script_scratch_commit(JSCtx *js, JSVal self, int argc, JSVal *argv, void *user)
{
    emul_target *target = user;
    (void)self;
    if (!target->emulator || argc != 1 || argv[0].tag != JT_STR || !js_str_len(argv[0]) || js_str_len(argv[0]) != strlen(js_str_data(argv[0])))
        return js_throw(js, "scratchCommit expects a fresh destination path");
    return js_bool(xxemul_windows_scratch_commit(target->emulator, js_str_data(argv[0])) == XXEMUL_STATUS_OK);
}

static JSVal emul_script_scratch_discard(JSCtx *js, JSVal self, int argc, JSVal *argv, void *user)
{
    emul_target *target = user;
    (void)self;
    (void)argv;
    if (!target->emulator || argc != 0) return js_throw(js, "scratchDiscard expects no arguments");
    return js_bool(xxemul_windows_scratch_discard(target->emulator) == XXEMUL_STATUS_OK);
}

static JSVal emul_script_hex(JSCtx *js, const uint8_t bytes[32])
{
    static const char digits[] = "0123456789abcdef";
    char text[64];
    for (size_t i = 0; i < 32u; ++i) {
        text[i * 2u] = digits[bytes[i] >> 4u];
        text[i * 2u + 1u] = digits[bytes[i] & 15u];
    }
    return js_strn(js, text, sizeof(text));
}

static int emul_script_scratch_entry(void *user, const xxemul_windows_scratch_entry *entry)
{
    JSCtx *js = ((void **)user)[0];
    JSVal list = *(JSVal *)((void **)user)[1];
    JSVal item = js_new_object(js);
    static const char *const names[] = {"", "create", "write", "delete", "rename", "metadata", "mkdir", "rmdir"};
    unsigned operation = (unsigned)entry->operation;
    js_set(js, item, "path", js_str(js, entry->path));
    js_set(js, item, "relatedPath", entry->related_path ? js_str(js, entry->related_path) : js_null());
    js_set(js, item, "operation", js_num(operation));
    js_set(js, item, "operationName", js_str(js, operation < sizeof(names) / sizeof(names[0]) ? names[operation] : "unknown"));
    js_set(js, item, "originalSha256", emul_script_hex(js, entry->original_sha256));
    js_set(js, item, "newSha256", emul_script_hex(js, entry->new_sha256));
    js_set(js, item, "originalSize", js_num((double)entry->original_size));
    js_set(js, item, "newSize", js_num((double)entry->new_size));
    js_set(js, item, "originalMetadata", js_num(entry->original_metadata));
    js_set(js, item, "newMetadata", js_num(entry->new_metadata));
    js_set(js, item, "originalExists", js_bool(entry->original_exists));
    js_set(js, item, "newExists", js_bool(entry->new_exists));
    js_array_push(js, list, item);
    return 0;
}

static JSVal emul_script_scratch_manifest(JSCtx *js, JSVal self, int argc, JSVal *argv, void *user)
{
    emul_target *target = user;
    JSVal list;
    void *context[2];
    (void)self;
    (void)argv;
    if (!target->emulator || argc != 0) return js_throw(js, "scratchManifest expects no arguments");
    list = js_new_array(js);
    context[0] = js;
    context[1] = &list;
    if (xxemul_windows_scratch_visit(target->emulator, emul_script_scratch_entry, context) != XXEMUL_STATUS_OK) {
        js_release(js, list);
        return js_null();
    }
    return list;
}

static xxdebug_script *new_script_for_emulator(xxdebugscript_target *target, const char *target_path)
{
    xxdebug_script *script = xxdebug_script_new_target(target, target_path);
    if (!script) {
        xxdebugscript_target_dispose(target);
        return NULL;
    }
    JSCtx *js = xxdebug_script_context(script);
    JSVal global = js_global(js);
    JSVal debugger = js_get(js, global, "DEBUGGER");
    js_def_method(js, debugger, "key", emul_script_key, 1, target->context);
    js_def_method(js, debugger, "scratchEnable", emul_script_scratch_enable, 0, target->context);
    js_def_method(js, debugger, "scratchManifest", emul_script_scratch_manifest, 0, target->context);
    js_def_method(js, debugger, "scratchCommit", emul_script_scratch_commit, 1, target->context);
    js_def_method(js, debugger, "scratchDiscard", emul_script_scratch_discard, 0, target->context);
    js_release(js, debugger);
    js_release(js, global);
    return script;
}

xxdebug_script *xxdebug_script_new_emul(xxemul *emulator, const char *target_path)
{
    xxdebugscript_target target;
    if (xxdebugscript_target_from_xxemul(&target, emulator) != XXDEBUGSCRIPT_OK) return NULL;
    return new_script_for_emulator(&target, target_path);
}

xxdebug_script *xxdebug_script_new_emul_limited(const char *target_path, uint64_t instruction_limit)
{
    xxdebugscript_target target;
    if (xxdebugscript_target_from_xxemul(&target, NULL) != XXDEBUGSCRIPT_OK) return NULL;
    ((emul_target *)target.context)->instruction_limit = instruction_limit;
    return new_script_for_emulator(&target, target_path);
}

xxdebug_script *xxdebug_script_new_emul_process(xxemul *emulator, const char *target_path,
                                                xxdebugscript_format format, uint64_t pe_entry, uint64_t instruction_limit)
{
    xxdebugscript_target target;
    if (!emulator || !image_format(format) ||
        xxdebugscript_target_from_xxemul(&target, emulator) != XXDEBUGSCRIPT_OK) return NULL;
    emul_target *context = target.context;
    context->process_prepared = 1;
    context->format = format;
    context->image_entry = pe_entry;
    context->instruction_limit = instruction_limit;
    return new_script_for_emulator(&target, target_path);
}
