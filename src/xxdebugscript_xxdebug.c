/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include "xxdebugscript/xxdebugscript_xxdebug.h"
#include "xxdebugscript_pe_exports.h"

#include <string.h>

static xxdebugscript_status script_status(xxdebug_status status)
{
    switch (status) {
        case XXDEBUG_OK: return XXDEBUGSCRIPT_OK;
        case XXDEBUG_E_INVALID_ARGUMENT: return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        case XXDEBUG_E_UNSUPPORTED: return XXDEBUGSCRIPT_E_UNSUPPORTED;
        case XXDEBUG_E_NOT_FOUND: return XXDEBUGSCRIPT_E_NOT_FOUND;
        case XXDEBUG_E_OUT_OF_MEMORY: return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;
        case XXDEBUG_E_IO: return XXDEBUGSCRIPT_E_IO;
        case XXDEBUG_E_STATE: return XXDEBUGSCRIPT_E_STATE;
        case XXDEBUG_E_TIMEOUT: return XXDEBUGSCRIPT_E_TIMEOUT;
        case XXDEBUG_E_ACCESS: return XXDEBUGSCRIPT_E_ACCESS;
        case XXDEBUG_E_OS: return XXDEBUGSCRIPT_E_OS;
        case XXDEBUG_E_EXISTS: return XXDEBUGSCRIPT_E_EXISTS;
        case XXDEBUG_E_NO_RESOURCES: return XXDEBUGSCRIPT_E_NO_RESOURCES;
        case XXDEBUG_E_BAD_IMAGE: return XXDEBUGSCRIPT_E_BAD_IMAGE;
        default: return XXDEBUGSCRIPT_E_IO;
    }
}

static xxdebugscript_mode script_mode(xxdebug_mode mode)
{
    switch (mode) {
        case XXDEBUG_MODE_X86_16: return XXDEBUGSCRIPT_MODE_X86_16;
        case XXDEBUG_MODE_X86_32: return XXDEBUGSCRIPT_MODE_X86_32;
        case XXDEBUG_MODE_X86_64: return XXDEBUGSCRIPT_MODE_X86_64;
        case XXDEBUG_MODE_ARM_A32: return XXDEBUGSCRIPT_MODE_ARM_A32;
        case XXDEBUG_MODE_ARM_T32: return XXDEBUGSCRIPT_MODE_ARM_T32;
        case XXDEBUG_MODE_ARM64: return XXDEBUGSCRIPT_MODE_ARM64;
        case XXDEBUG_MODE_ARM64E: return XXDEBUGSCRIPT_MODE_ARM64E;
#ifdef XXDEBUG_MODE_RISCV32
        case XXDEBUG_MODE_RISCV32: return XXDEBUGSCRIPT_MODE_RISCV32;
        case XXDEBUG_MODE_RISCV64: return XXDEBUGSCRIPT_MODE_RISCV64;
#endif
#ifdef XXDEBUG_MODE_SPARC32
        case XXDEBUG_MODE_SPARC32: return XXDEBUGSCRIPT_MODE_SPARC32;
        case XXDEBUG_MODE_SPARC64: return XXDEBUGSCRIPT_MODE_SPARC64;
#endif
#ifdef XXDEBUG_MODE_PPC32_BE
        case XXDEBUG_MODE_PPC32_BE: return XXDEBUGSCRIPT_MODE_PPC32_BE;
        case XXDEBUG_MODE_PPC32_LE: return XXDEBUGSCRIPT_MODE_PPC32_LE;
        case XXDEBUG_MODE_PPC64_BE: return XXDEBUGSCRIPT_MODE_PPC64_BE;
        case XXDEBUG_MODE_PPC64_LE: return XXDEBUGSCRIPT_MODE_PPC64_LE;
#endif
#ifdef XXDEBUG_MODE_M68K
        case XXDEBUG_MODE_M68K: return XXDEBUGSCRIPT_MODE_M68K;
#endif
        case XXDEBUG_MODE_MIPS32: return XXDEBUGSCRIPT_MODE_MIPS32;
        case XXDEBUG_MODE_MIPS32_BE: return XXDEBUGSCRIPT_MODE_MIPS32_BE;
        case XXDEBUG_MODE_MIPS64: return XXDEBUGSCRIPT_MODE_MIPS64;
        case XXDEBUG_MODE_MIPS64_BE: return XXDEBUGSCRIPT_MODE_MIPS64_BE;
        default: return XXDEBUGSCRIPT_MODE_UNKNOWN;
    }
}

static xxdebugscript_status debugger_launch(void *context, const xxdebugscript_launch_options *options)
{
    xxdebug_launch_options launch;
    if (!context || !options) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memset(&launch, 0, sizeof(launch));
    launch.path = options->path;
    launch.argc = options->argc;
    launch.argv = options->argv;
    launch.working_directory = options->working_directory;
    launch.image_base = options->image_base;
    switch (options->format) {
        case XXDEBUGSCRIPT_FORMAT_AUTO: launch.format = XXDEBUG_FORMAT_AUTO; break;
        case XXDEBUGSCRIPT_FORMAT_COM: launch.format = XXDEBUG_FORMAT_COM; break;
        case XXDEBUGSCRIPT_FORMAT_MZ: launch.format = XXDEBUG_FORMAT_MZ; break;
        case XXDEBUGSCRIPT_FORMAT_PE32: launch.format = XXDEBUG_FORMAT_PE32; break;
        case XXDEBUGSCRIPT_FORMAT_PE64: launch.format = XXDEBUG_FORMAT_PE64; break;
        case XXDEBUGSCRIPT_FORMAT_ELF32: launch.format = XXDEBUG_FORMAT_ELF32; break;
        case XXDEBUGSCRIPT_FORMAT_ELF64: launch.format = XXDEBUG_FORMAT_ELF64; break;
#ifdef XXDEBUG_FORMAT_OS2_LX
        case XXDEBUGSCRIPT_FORMAT_LX: launch.format = XXDEBUG_FORMAT_OS2_LX; break;
#endif
#ifdef XXDEBUG_FORMAT_WINDOWS_NE
        case XXDEBUGSCRIPT_FORMAT_WINDOWS_NE: launch.format = XXDEBUG_FORMAT_WINDOWS_NE; break;
#endif
#ifdef XXDEBUG_FORMAT_DOS_EXE
        case XXDEBUGSCRIPT_FORMAT_DOS_EXE: launch.format = XXDEBUG_FORMAT_DOS_EXE; break;
#endif
#ifdef XXDEBUG_FORMAT_AMIGA_HUNK
        case XXDEBUGSCRIPT_FORMAT_AMIGA_HUNK: launch.format = XXDEBUG_FORMAT_AMIGA_HUNK; break;
#endif
#ifdef XXDEBUG_FORMAT_ATARI_PRG
        case XXDEBUGSCRIPT_FORMAT_ATARI_PRG: launch.format = XXDEBUG_FORMAT_ATARI_PRG; break;
#endif
        case XXDEBUGSCRIPT_FORMAT_MACHO32: launch.format = XXDEBUG_FORMAT_MACHO32; break;
        case XXDEBUGSCRIPT_FORMAT_MACHO64: launch.format = XXDEBUG_FORMAT_MACHO64; break;
        default: return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    }
    if (options->flags & ~(XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY | XXDEBUGSCRIPT_LAUNCH_NEW_CONSOLE | XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT))
        return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (options->flags & XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY) launch.flags |= XXDEBUG_LAUNCH_BREAK_ON_ENTRY;
    if (options->flags & XXDEBUGSCRIPT_LAUNCH_NEW_CONSOLE) launch.flags |= XXDEBUG_LAUNCH_NEW_CONSOLE;
    if (options->flags & XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT) launch.flags |= XXDEBUG_LAUNCH_CAPTURE_OUTPUT;
    return script_status(xxdebug_launch((xxdebug *)context, &launch));
}

static xxdebugscript_status debugger_wait(void *context, xxdebugscript_event *event)
{
    xxdebug_event source;
    xxdebug_status status;
    if (!context || !event) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memset(event, 0, sizeof(*event));
    status = xxdebug_wait_event((xxdebug *)context, &source, XXDEBUG_INFINITE);
    if (status != XXDEBUG_OK) return script_status(status);
    event->address = source.address;
    switch (source.kind) {
        case XXDEBUG_EVENT_PROCESS_CREATED:
            event->kind = XXDEBUGSCRIPT_EVENT_CREATED;
            event->image_base = source.u.module.base;
            event->image_size = source.u.module.size;
            event->entry = source.u.module.entry;
            event->mode = script_mode(source.u.module.mode);
            break;
        case XXDEBUG_EVENT_PROCESS_EXITED:
            event->kind = XXDEBUGSCRIPT_EVENT_EXITED;
            event->exit_code = source.u.exit.exit_code;
            break;
        case XXDEBUG_EVENT_ENTRY_POINT:
        case XXDEBUG_EVENT_BREAKPOINT:
            event->kind = XXDEBUGSCRIPT_EVENT_BREAKPOINT;
            event->breakpoint_id = source.u.breakpoint.id;
            break;
        case XXDEBUG_EVENT_WATCHPOINT:
            event->kind = XXDEBUGSCRIPT_EVENT_WATCHPOINT;
            event->breakpoint_id = source.u.breakpoint.id;
            break;
        case XXDEBUG_EVENT_SINGLE_STEP: event->kind = XXDEBUGSCRIPT_EVENT_STEP; break;
        case XXDEBUG_EVENT_OUTPUT:
            event->kind = XXDEBUGSCRIPT_EVENT_OUTPUT;
            event->text = source.u.output.text;
            event->text_size = source.u.output.size;
            event->stream = source.u.output.stream;
            break;
        case XXDEBUG_EVENT_EXCEPTION:
            event->kind = XXDEBUGSCRIPT_EVENT_EXCEPTION;
            event->text = xxdebug_exception_name(source.u.exception.code);
            if (event->text) event->text_size = strlen(event->text);
            break;
        case XXDEBUG_EVENT_INPUT_REQUIRED: event->kind = XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED; break;
        default: break;
    }
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status debugger_resume(void *context, int step)
{
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    return script_status(step ? xxdebug_step((xxdebug *)context, 0) : xxdebug_continue((xxdebug *)context, 0));
}

static xxdebugscript_status debugger_terminate(void *context, int exit_code)
{
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    return script_status(xxdebug_terminate((xxdebug *)context, exit_code));
}

static xxdebugscript_status debugger_read(void *context, uint64_t address, void *buffer, size_t size, size_t *read)
{
    if (read) *read = 0;
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    return script_status(xxdebug_read_memory((xxdebug *)context, address, buffer, size, read));
}

static xxdebugscript_status debugger_write(void *context, uint64_t address, const void *buffer, size_t size, size_t *written)
{
    if (written) *written = 0;
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    return script_status(xxdebug_write_memory((xxdebug *)context, address, buffer, size, written));
}

static xxdebugscript_status debugger_get_mode(void *context, xxdebugscript_mode *mode)
{
    xxdebug_mode source = XXDEBUG_MODE_UNKNOWN;
    xxdebug_status status;
    if (mode) *mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    if (!context || !mode) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    status = xxdebug_get_mode((xxdebug *)context, 0, &source);
    if (status == XXDEBUG_OK) *mode = script_mode(source);
    return script_status(status);
}

static xxdebugscript_status debugger_get_registers(void *context, xxdebugscript_registers *registers)
{
    xxdebugscript_mode mode;
    xxdebugscript_status result;
    size_t i;
    if (!registers) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memset(registers, 0, sizeof(*registers));
    result = debugger_get_mode(context, &mode);
    if (result != XXDEBUGSCRIPT_OK) return result;
#ifdef XXDEBUG_MODE_M68K
    if (mode == XXDEBUGSCRIPT_MODE_M68K) {
        xxdebug_m68k_regs source;
        xxdebug_status status = xxdebug_get_m68k_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = mode;
        for (i = 0; i < 8; ++i) {
            registers->gpr[i] = source.d[i];
            registers->gpr[8 + i] = source.a[i];
        }
        registers->pc = registers->ip = source.pc;
        registers->sp = source.a[7];
        registers->flags = source.sr;
        return XXDEBUGSCRIPT_OK;
    }
#endif
#ifdef XXDEBUG_MODE_SPARC32
    if (xxdebugscript_mode_is_sparc(mode)) {
        xxdebug_sparc_regs source;
        xxdebug_status status = xxdebug_get_sparc_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = mode;
        memcpy(registers->gpr, source.r, sizeof(source.r));
        registers->pc = registers->ip = source.pc;
        registers->sp = source.sp;
        registers->hi = source.npc;
        registers->lo = source.fsr;
        registers->fpsr = (uint32_t)source.y;
        registers->flags = source.ccr;
        return XXDEBUGSCRIPT_OK;
    }
#endif
#ifdef XXDEBUG_MODE_PPC32_BE
    if (xxdebugscript_mode_is_ppc(mode)) {
        xxdebug_ppc_regs source;
        xxdebug_status status = xxdebug_get_ppc_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = mode;
        memcpy(registers->gpr, source.gpr, sizeof(source.gpr));
        registers->pc = registers->ip = source.pc;
        registers->sp = source.gpr[1];
        registers->hi = source.lr;
        registers->lo = source.ctr;
        registers->flags = ((uint64_t)source.xer << 32) | source.cr;
        return XXDEBUGSCRIPT_OK;
    }
#endif
#ifdef XXDEBUG_MODE_RISCV32
    if (mode == XXDEBUGSCRIPT_MODE_RISCV32 || mode == XXDEBUGSCRIPT_MODE_RISCV64) {
        xxdebug_riscv_regs source;
        xxdebug_status status = xxdebug_get_riscv_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = mode;
        memcpy(registers->gpr, source.x, sizeof(source.x));
        registers->pc = registers->ip = source.pc;
        registers->sp = source.x[2];
        registers->flags = source.fcsr;
        return XXDEBUGSCRIPT_OK;
    }
#endif
    if (mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        xxdebug_mips64_regs source;
        xxdebug_status status = xxdebug_get_mips64_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = script_mode(source.mode);
        for (i = 0; i < 32; ++i) registers->gpr[i] = source.gpr[i];
        registers->pc = registers->ip = source.pc;
        registers->sp = source.gpr[29];
        registers->hi = source.hi;
        registers->lo = source.lo;
    } else if (mode == XXDEBUGSCRIPT_MODE_MIPS32 || mode == XXDEBUGSCRIPT_MODE_MIPS32_BE) {
        xxdebug_mips_regs source;
        xxdebug_status status = xxdebug_get_mips_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = script_mode(source.mode);
        for (i = 0; i < 32; ++i) registers->gpr[i] = source.gpr[i];
        registers->pc = registers->ip = source.pc;
        registers->sp = source.gpr[29];
        registers->hi = source.hi;
        registers->lo = source.lo;
    } else if (mode == XXDEBUGSCRIPT_MODE_ARM_A32 || mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
        xxdebug_arm32_regs source;
        xxdebug_status status = xxdebug_get_arm32_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = script_mode(source.mode);
        for (i = 0; i < 16; ++i) registers->gpr[i] = source.r[i];
        registers->pc = registers->ip = source.r[15];
        registers->sp = source.r[13];
        registers->flags = source.cpsr;
    } else if (mode == XXDEBUGSCRIPT_MODE_ARM64 || mode == XXDEBUGSCRIPT_MODE_ARM64E) {
        xxdebug_arm64_regs source;
        xxdebug_status status = xxdebug_get_arm64_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = script_mode(source.mode);
        for (i = 0; i < 31; ++i) registers->gpr[i] = source.x[i];
        registers->pc = source.pc;
        registers->sp = source.sp;
        registers->flags = source.cpsr;
        registers->fpsr = source.fpsr;
        registers->fpcr = source.fpcr;
    } else {
        xxdebug_x86_regs source;
        xxdebug_status status = xxdebug_get_regs((xxdebug *)context, 0, &source);
        if (status != XXDEBUG_OK) return script_status(status);
        registers->mode = script_mode(source.mode);
        for (i = 0; i < XXDEBUG_X86_GPR_COUNT; ++i) registers->gpr[i] = source.gpr[i];
        registers->ip = source.ip;
        registers->pc = source.pc;
        registers->sp = source.gpr[XXDEBUG_X86_RSP];
        registers->flags = source.flags;
        for (i = 0; i < 6; ++i) registers->segments[i] = source.seg[i];
    }
    return XXDEBUGSCRIPT_OK;
}

static xxdebugscript_status debugger_set_registers(void *context, const xxdebugscript_registers *registers)
{
    xxdebugscript_mode mode;
    xxdebugscript_status result;
    size_t i;
    if (!registers) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    result = debugger_get_mode(context, &mode);
    if (result != XXDEBUGSCRIPT_OK) return result;
    if (xxdebugscript_mode_is_ppc(mode) || xxdebugscript_mode_is_sparc(mode)) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    if (registers->mode != XXDEBUGSCRIPT_MODE_UNKNOWN && registers->mode != mode) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
#ifdef XXDEBUG_MODE_M68K
    if (mode == XXDEBUGSCRIPT_MODE_M68K) {
        xxdebug_m68k_regs destination;
        xxdebug_status status = xxdebug_get_m68k_regs((xxdebug *)context, 0, &destination);
        if (status != XXDEBUG_OK) return script_status(status);
        for (i = 0; i < 8; ++i) {
            destination.d[i] = (uint32_t)registers->gpr[i];
            destination.a[i] = (uint32_t)registers->gpr[8 + i];
        }
        destination.a[7] = (uint32_t)registers->sp;
        destination.pc = (uint32_t)registers->pc;
        destination.sr = (uint16_t)registers->flags;
        return script_status(xxdebug_set_m68k_regs((xxdebug *)context, 0, &destination));
    }
#endif
#ifdef XXDEBUG_MODE_RISCV32
    if (mode == XXDEBUGSCRIPT_MODE_RISCV32 || mode == XXDEBUGSCRIPT_MODE_RISCV64) {
        xxdebug_riscv_regs destination;
        if (registers->flags > 255u) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
        xxdebug_status status = xxdebug_get_riscv_regs((xxdebug *)context, 0, &destination);
        if (status != XXDEBUG_OK) return script_status(status);
        memcpy(destination.x, registers->gpr, sizeof(destination.x));
        destination.x[2] = registers->sp;
        destination.pc = registers->pc;
        destination.fcsr = (uint32_t)registers->flags;
        return script_status(xxdebug_set_riscv_regs((xxdebug *)context, 0, &destination));
    }
#endif
    if (mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        xxdebug_mips64_regs destination;
        memset(&destination, 0, sizeof(destination));
        destination.mode = mode == XXDEBUGSCRIPT_MODE_MIPS64 ? XXDEBUG_MODE_MIPS64 : XXDEBUG_MODE_MIPS64_BE;
        for (i = 0; i < 32; ++i) destination.gpr[i] = registers->gpr[i];
        destination.gpr[29] = registers->sp;
        destination.pc = registers->pc;
        destination.hi = registers->hi;
        destination.lo = registers->lo;
        return script_status(xxdebug_set_mips64_regs((xxdebug *)context, 0, &destination));
    } else if (mode == XXDEBUGSCRIPT_MODE_MIPS32 || mode == XXDEBUGSCRIPT_MODE_MIPS32_BE) {
        xxdebug_mips_regs destination;
        memset(&destination, 0, sizeof(destination));
        destination.mode = mode == XXDEBUGSCRIPT_MODE_MIPS32 ? XXDEBUG_MODE_MIPS32 : XXDEBUG_MODE_MIPS32_BE;
        for (i = 0; i < 32; ++i) destination.gpr[i] = (uint32_t)registers->gpr[i];
        destination.gpr[29] = (uint32_t)registers->sp;
        destination.pc = (uint32_t)registers->pc;
        destination.hi = registers->hi;
        destination.lo = registers->lo;
        return script_status(xxdebug_set_mips_regs((xxdebug *)context, 0, &destination));
    } else if (mode == XXDEBUGSCRIPT_MODE_ARM_A32 || mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
        xxdebug_arm32_regs destination;
        xxdebug_status status = xxdebug_get_arm32_regs((xxdebug *)context, 0, &destination);
        if (status != XXDEBUG_OK) return script_status(status);
        for (i = 0; i < 16; ++i) destination.r[i] = (uint32_t)registers->gpr[i];
        destination.r[13] = (uint32_t)registers->sp;
        destination.r[15] = (uint32_t)registers->pc;
        destination.cpsr = (uint32_t)registers->flags;
        return script_status(xxdebug_set_arm32_regs((xxdebug *)context, 0, &destination));
    } else if (mode == XXDEBUGSCRIPT_MODE_ARM64 || mode == XXDEBUGSCRIPT_MODE_ARM64E) {
        xxdebug_arm64_regs destination;
        xxdebug_status status = xxdebug_get_arm64_regs((xxdebug *)context, 0, &destination);
        if (status != XXDEBUG_OK) return script_status(status);
        for (i = 0; i < 31; ++i) destination.x[i] = registers->gpr[i];
        destination.pc = registers->pc;
        destination.sp = registers->sp;
        destination.cpsr = (uint32_t)registers->flags;
        destination.fpsr = registers->fpsr;
        destination.fpcr = registers->fpcr;
        return script_status(xxdebug_set_arm64_regs((xxdebug *)context, 0, &destination));
    } else {
        xxdebug_x86_regs destination;
        xxdebug_status status = xxdebug_get_regs((xxdebug *)context, 0, &destination);
        if (status != XXDEBUG_OK) return script_status(status);
        for (i = 0; i < XXDEBUG_X86_GPR_COUNT; ++i) destination.gpr[i] = registers->gpr[i];
        destination.ip = registers->ip;
        destination.flags = registers->flags;
        if (mode == XXDEBUGSCRIPT_MODE_X86_16)
            for (i = 0; i < 6; ++i) destination.seg[i] = registers->segments[i];
        return script_status(xxdebug_set_regs((xxdebug *)context, 0, &destination));
    }
}

static xxdebugscript_status debugger_set_breakpoint(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id)
{
    xxdebug_bp_type translated;
    if (id) *id = 0;
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    switch (type) {
        case XXDEBUGSCRIPT_BP_SOFTWARE: translated = XXDEBUG_BP_SOFTWARE; break;
        case XXDEBUGSCRIPT_BP_HW_EXECUTE: translated = XXDEBUG_BP_HW_EXECUTE; break;
        case XXDEBUGSCRIPT_BP_HW_WRITE: translated = XXDEBUG_BP_HW_WRITE; break;
        case XXDEBUGSCRIPT_BP_HW_ACCESS: translated = XXDEBUG_BP_HW_ACCESS; break;
        default: return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    }
    return script_status(xxdebug_set_breakpoint((xxdebug *)context, translated, address, size, 0, id));
}

static xxdebugscript_status debugger_remove_breakpoint(void *context, uint32_t id)
{
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    return script_status(xxdebug_remove_breakpoint((xxdebug *)context, id));
}

static const char *debugger_symbol_name(void *context, uint64_t address)
{
    return context ? xxdebug_symbol_qualified_name((xxdebug *)context, address) : NULL;
}

static xxdebugscript_status debugger_resolve_symbol(void *context, const char *module, const char *name, uint64_t *address)
{
    xxdebug_x86_regs registers;
    xxdebug_status status;
    unsigned width, segment;
    if (address) *address = 0u;
    if (!context || !address) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    status = xxdebug_get_regs((xxdebug *)context, 0u, &registers);
    if (status != XXDEBUG_OK) return script_status(status);
    if (registers.mode == XXDEBUG_MODE_X86_32) {
        width = 4u;
        segment = XXDEBUG_X86_FS;
    } else if (registers.mode == XXDEBUG_MODE_X86_64) {
        width = 8u;
        segment = XXDEBUG_X86_GS;
    } else return XXDEBUGSCRIPT_E_UNSUPPORTED;
    return xxdebugscript_pe_resolve(debugger_read, context, registers.seg_base[segment], width, module, name, address);
}

static xxdebugscript_status debugger_find_signature(void *context, uint64_t start, uint64_t size, const char *signature, uint64_t *found)
{
    if (found) *found = 0;
    if (!context) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    return script_status(xxdebug_find_signature((xxdebug *)context, start, size, signature, found));
}

static const char *debugger_status_string(xxdebugscript_status status)
{
    switch (status) {
        case XXDEBUGSCRIPT_OK: return xxdebug_status_string(XXDEBUG_OK);
        case XXDEBUGSCRIPT_E_INVALID_ARGUMENT: return xxdebug_status_string(XXDEBUG_E_INVALID_ARGUMENT);
        case XXDEBUGSCRIPT_E_UNSUPPORTED: return xxdebug_status_string(XXDEBUG_E_UNSUPPORTED);
        case XXDEBUGSCRIPT_E_NOT_FOUND: return xxdebug_status_string(XXDEBUG_E_NOT_FOUND);
        case XXDEBUGSCRIPT_E_OUT_OF_MEMORY: return xxdebug_status_string(XXDEBUG_E_OUT_OF_MEMORY);
        case XXDEBUGSCRIPT_E_IO: return xxdebug_status_string(XXDEBUG_E_IO);
        case XXDEBUGSCRIPT_E_STATE: return xxdebug_status_string(XXDEBUG_E_STATE);
        case XXDEBUGSCRIPT_E_TIMEOUT: return xxdebug_status_string(XXDEBUG_E_TIMEOUT);
        case XXDEBUGSCRIPT_E_ACCESS: return xxdebug_status_string(XXDEBUG_E_ACCESS);
        case XXDEBUGSCRIPT_E_OS: return xxdebug_status_string(XXDEBUG_E_OS);
        case XXDEBUGSCRIPT_E_EXISTS: return xxdebug_status_string(XXDEBUG_E_EXISTS);
        case XXDEBUGSCRIPT_E_NO_RESOURCES: return xxdebug_status_string(XXDEBUG_E_NO_RESOURCES);
        case XXDEBUGSCRIPT_E_BAD_IMAGE: return xxdebug_status_string(XXDEBUG_E_BAD_IMAGE);
        default: return "unknown debugger error";
    }
}

static const xxdebugscript_target_ops debugger_ops = {XXDEBUGSCRIPT_TARGET_ABI,
                                                      NULL,
                                                      debugger_launch,
                                                      debugger_wait,
                                                      debugger_resume,
                                                      debugger_terminate,
                                                      debugger_read,
                                                      debugger_write,
                                                      debugger_get_registers,
                                                      debugger_set_registers,
                                                      debugger_get_mode,
                                                      debugger_set_breakpoint,
                                                      debugger_remove_breakpoint,
                                                      debugger_symbol_name,
                                                      debugger_find_signature,
                                                      debugger_status_string,
                                                      debugger_resolve_symbol,
                                                      NULL,
                                                      NULL,
                                                      NULL /* no set_poll yet: waits are not sliced */};

xxdebugscript_status xxdebugscript_target_from_xxdebug(xxdebugscript_target *target, xxdebug *debugger)
{
    if (!target) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memset(target, 0, sizeof(*target));
    if (!debugger) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    target->ops = &debugger_ops;
    target->context = debugger;
    return XXDEBUGSCRIPT_OK;
}

xxdebug_script *xxdebug_script_new(xxdebug *debugger, const char *target_path)
{
    xxdebugscript_target target;
    if (xxdebugscript_target_from_xxdebug(&target, debugger) != XXDEBUGSCRIPT_OK) return NULL;
    return xxdebug_script_new_target(&target, target_path);
}
