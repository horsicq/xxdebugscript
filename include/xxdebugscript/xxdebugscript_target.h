/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_TARGET_H
#define XXDEBUGSCRIPT_TARGET_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(XXDEBUGSCRIPT_STATIC)
#define XXDEBUGSCRIPT_API
#elif defined(XXDEBUGSCRIPT_BUILDING_LIBRARY)
#define XXDEBUGSCRIPT_API __declspec(dllexport)
#else
#define XXDEBUGSCRIPT_API __declspec(dllimport)
#endif
#else
#define XXDEBUGSCRIPT_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t xxdebugscript_status;
#define XXDEBUGSCRIPT_OK 0
#define XXDEBUGSCRIPT_E_INVALID_ARGUMENT (-1)
#define XXDEBUGSCRIPT_E_UNSUPPORTED (-2)
#define XXDEBUGSCRIPT_E_NOT_FOUND (-3)
#define XXDEBUGSCRIPT_E_OUT_OF_MEMORY (-4)
#define XXDEBUGSCRIPT_E_IO (-5)
#define XXDEBUGSCRIPT_E_STATE (-6)
#define XXDEBUGSCRIPT_E_TIMEOUT (-7)
#define XXDEBUGSCRIPT_E_ACCESS (-8)
#define XXDEBUGSCRIPT_E_OS (-9)
#define XXDEBUGSCRIPT_E_EXISTS (-10)
#define XXDEBUGSCRIPT_E_NO_RESOURCES (-11)
#define XXDEBUGSCRIPT_E_BAD_IMAGE (-12)
#define XXDEBUGSCRIPT_E_NO_COMMAND_LINE (-13)

typedef uint32_t xxdebugscript_mode;
#define XXDEBUGSCRIPT_MODE_UNKNOWN UINT32_C(0)
#define XXDEBUGSCRIPT_MODE_X86_16 UINT32_C(16)
#define XXDEBUGSCRIPT_MODE_X86_32 UINT32_C(32)
#define XXDEBUGSCRIPT_MODE_X86_64 UINT32_C(64)
#define XXDEBUGSCRIPT_MODE_ARM_A32 UINT32_C(0x101)
#define XXDEBUGSCRIPT_MODE_ARM_T32 UINT32_C(0x102)
#define XXDEBUGSCRIPT_MODE_ARM64 UINT32_C(0x1040)
#define XXDEBUGSCRIPT_MODE_ARM64E UINT32_C(0x2040)
/* RV32 and RV64 use gpr[0..31], pc, sp (x2), and flags (FCSR). */
#define XXDEBUGSCRIPT_MODE_RISCV32 UINT32_C(0xb01)
#define XXDEBUGSCRIPT_MODE_RISCV64 UINT32_C(0xb02)
#define XXDEBUGSCRIPT_MODE_MIPS32 UINT32_C(0x201)
#define XXDEBUGSCRIPT_MODE_MIPS32_BE UINT32_C(0x202)
#define XXDEBUGSCRIPT_MODE_MIPS64 UINT32_C(0x203)
#define XXDEBUGSCRIPT_MODE_MIPS64_LE XXDEBUGSCRIPT_MODE_MIPS64
#define XXDEBUGSCRIPT_MODE_MIPS64_BE UINT32_C(0x204)
#define XXDEBUGSCRIPT_MODE_M68K UINT32_C(0x301)
#define XXDEBUGSCRIPT_MODE_PPC32_BE UINT32_C(0x501)
#define XXDEBUGSCRIPT_MODE_PPC32_LE UINT32_C(0x502)
#define XXDEBUGSCRIPT_MODE_PPC64_BE UINT32_C(0x503)
#define XXDEBUGSCRIPT_MODE_PPC64_LE UINT32_C(0x504)

#define XXDEBUGSCRIPT_MODE_DALVIK UINT32_C(0xa01)
#define XXDEBUGSCRIPT_MODE_CIL32 UINT32_C(0xa02)
#define XXDEBUGSCRIPT_MODE_CIL64 UINT32_C(0xa03)
#define XXDEBUGSCRIPT_MODE_Z80 UINT32_C(0x401)
#define XXDEBUGSCRIPT_MODE_8080 UINT32_C(0x402)
#define XXDEBUGSCRIPT_MODE_MOS6502 UINT32_C(0x801)
#define XXDEBUGSCRIPT_MODE_MC6800 UINT32_C(0x901)
#define XXDEBUGSCRIPT_MODE_MC6809 UINT32_C(0x902)
#define XXDEBUGSCRIPT_MODE_IA64 UINT32_C(0x601)
#define XXDEBUGSCRIPT_MODE_SPU UINT32_C(0x701)
#define XXDEBUGSCRIPT_MODE_SPARC32 UINT32_C(0xc01)
#define XXDEBUGSCRIPT_MODE_SPARC64 UINT32_C(0xc02)

static inline int xxdebugscript_mode_is_sparc(xxdebugscript_mode mode)
{
    return mode == XXDEBUGSCRIPT_MODE_SPARC32 || mode == XXDEBUGSCRIPT_MODE_SPARC64;
}

static inline int xxdebugscript_mode_is_ppc(xxdebugscript_mode mode)
{
    return mode >= XXDEBUGSCRIPT_MODE_PPC32_BE && mode <= XXDEBUGSCRIPT_MODE_PPC64_LE;
}

static inline int xxdebugscript_mode_is_cpm(xxdebugscript_mode mode)
{
    return mode == XXDEBUGSCRIPT_MODE_Z80 || mode == XXDEBUGSCRIPT_MODE_8080;
}

static inline int xxdebugscript_mode_is_8bit(xxdebugscript_mode mode)
{
    return xxdebugscript_mode_is_cpm(mode) || mode == XXDEBUGSCRIPT_MODE_MOS6502 || mode == XXDEBUGSCRIPT_MODE_MC6800 || mode == XXDEBUGSCRIPT_MODE_MC6809;
}

static inline int xxdebugscript_mode_is_managed(xxdebugscript_mode mode)
{
    return mode == XXDEBUGSCRIPT_MODE_DALVIK || mode == XXDEBUGSCRIPT_MODE_CIL32 || mode == XXDEBUGSCRIPT_MODE_CIL64;
}

static inline int xxdebugscript_registers_read_only(xxdebugscript_mode mode)
{
    return xxdebugscript_mode_is_managed(mode) || xxdebugscript_mode_is_8bit(mode) || mode == XXDEBUGSCRIPT_MODE_IA64 || mode == XXDEBUGSCRIPT_MODE_SPU ||
           xxdebugscript_mode_is_ppc(mode) || xxdebugscript_mode_is_sparc(mode);
}

typedef uint32_t xxdebugscript_format;
#define XXDEBUGSCRIPT_FORMAT_AUTO UINT32_C(0)
#define XXDEBUGSCRIPT_FORMAT_COM UINT32_C(1)
#define XXDEBUGSCRIPT_FORMAT_MZ UINT32_C(2)
#define XXDEBUGSCRIPT_FORMAT_PE32 UINT32_C(3)
#define XXDEBUGSCRIPT_FORMAT_PE64 UINT32_C(4)
#define XXDEBUGSCRIPT_FORMAT_ELF32 UINT32_C(5)
#define XXDEBUGSCRIPT_FORMAT_ELF64 UINT32_C(6)
#define XXDEBUGSCRIPT_FORMAT_MACHO32 UINT32_C(7)
#define XXDEBUGSCRIPT_FORMAT_MACHO64 UINT32_C(8)
#define XXDEBUGSCRIPT_FORMAT_AMIGA_HUNK UINT32_C(9)
#define XXDEBUGSCRIPT_FORMAT_LX UINT32_C(10)
#define XXDEBUGSCRIPT_FORMAT_WINDOWS_NE UINT32_C(11)
#define XXDEBUGSCRIPT_FORMAT_DOS_EXE UINT32_C(12)
#define XXDEBUGSCRIPT_FORMAT_ATARI_PRG UINT32_C(13)
#define XXDEBUGSCRIPT_FORMAT_MACHO_I386 UINT32_C(14)
#define XXDEBUGSCRIPT_FORMAT_MACHO_ARM UINT32_C(15)
#define XXDEBUGSCRIPT_FORMAT_MACHO_X64 UINT32_C(16)
#define XXDEBUGSCRIPT_FORMAT_MACHO_ARM64 UINT32_C(17)
#define XXDEBUGSCRIPT_FORMAT_MACHO_ARM64E UINT32_C(18)
#define XXDEBUGSCRIPT_FORMAT_CBM_PRG UINT32_C(19)
#define XXDEBUGSCRIPT_FORMAT_S19_6800 UINT32_C(20)
#define XXDEBUGSCRIPT_FORMAT_S19_6809 UINT32_C(21)
#define XXDEBUGSCRIPT_FORMAT_CPM_Z80 UINT32_C(22)
#define XXDEBUGSCRIPT_FORMAT_CPM_8080 UINT32_C(23)
#define XXDEBUGSCRIPT_FORMAT_DEX UINT32_C(24)
#define XXDEBUGSCRIPT_FORMAT_APK UINT32_C(25)
#define XXDEBUGSCRIPT_FORMAT_CIL UINT32_C(26)

static inline int xxdebugscript_format_is_managed(xxdebugscript_format format)
{
    return format == XXDEBUGSCRIPT_FORMAT_DEX || format == XXDEBUGSCRIPT_FORMAT_APK || format == XXDEBUGSCRIPT_FORMAT_CIL;
}

typedef uint32_t xxdebugscript_launch_flags;
#define XXDEBUGSCRIPT_LAUNCH_BREAK_ON_ENTRY UINT32_C(1)
#define XXDEBUGSCRIPT_LAUNCH_NEW_CONSOLE UINT32_C(2)
#define XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT UINT32_C(4)
/* Emulated Windows programs: data pages always or never run code. Neither flag:
 * as Windows decides. A real process ignores both. DEBUGGER.setWindowsDep()
 * sets them from a script. */
#define XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF UINT32_C(8)
#define XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON UINT32_C(16)

typedef struct xxdebugscript_launch_options {
    const char *path;
    xxdebugscript_format format;
    xxdebugscript_launch_flags flags;
    int argc;
    const char *const *argv;
    const char *working_directory;
    /* 0: PE preferred base / DOS default 0x8240. Emulator overrides select
     * a PE load base or COM program/MZ module byte zero (PSP:0100), with
     * paragraph alignment and DOS conventional-RAM bounds. */
    uint64_t image_base;
} xxdebugscript_launch_options;

/* Only the scalar registers used by scripts. Adapters preserve all other
 * engine state on writes. x86 gpr indices follow AX,CX,DX,BX,SP,BP,SI,DI,R8...
 * ARM32 indices follow R0..R15, and ARM64 indices follow X0..X30.
 * ip is x86 CS-relative; pc is always linear. ARM32 mirrors R13/R15 in
 * sp/pc and stores CPSR in flags, including its Thumb state bit.
 * ARM64 uses pc, sp, flags (PSTATE/CPSR), fpsr and fpcr. MIPS uses all 32
 * GPRs, pc, sp (GPR29), hi and lo; mode includes its byte order. ABI 5 widens
 * HI/LO for MIPS64; ABI 4 added x86 segments. Recompile custom targets/clients. */
/* PowerPC uses hi/lo for LR/CTR and flags for XER:CR (32 bits each). */
/* SPARC uses gpr for raw G/O/L/I, sp for the effective stack address,
 * hi/lo for NPC/FSR, fpsr for Y and flags for CCR. Read-only. */
/* SPU exposes PC, SP and STOP (flags). V0..V127 use get_vector128. */
static inline uint32_t xxdebugscript_spu_word(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* IA-64 maps R0..R31 to gpr, encoded IP to pc/ip, PR to flags,
 * PFS to hi and SOF/SOL to the low two bytes of lo. */
/* 6502 and 680x use gpr[0..6] for A, X, S, Y, B, U, DP where present.
 * sp addresses the first stack byte. flags contains P or CC. */
/* CP/M uses gpr[0..5] for AF, BC, DE, HL, IX and IY. flags contains F. */
/* Managed gpr[0] = method, gpr[1..4] = CIL token/args/locals/depth
 * or gpr[1..2] = Dalvik register count/input word count. */
typedef struct xxdebugscript_registers {
    xxdebugscript_mode mode;
    uint64_t gpr[32];
    uint64_t ip;
    uint64_t pc;
    uint64_t sp;
    uint64_t flags;
    uint32_t fpsr;
    uint32_t fpcr;
    uint64_t hi, lo;      /* MIPS scalar multiply/divide registers */
    uint16_t segments[6]; /* x86 ES, CS, SS, DS, FS, GS selectors */
} xxdebugscript_registers;

typedef uint32_t xxdebugscript_bp_type;
#define XXDEBUGSCRIPT_BP_SOFTWARE UINT32_C(1)
#define XXDEBUGSCRIPT_BP_HW_EXECUTE UINT32_C(2)
#define XXDEBUGSCRIPT_BP_HW_WRITE UINT32_C(3)
#define XXDEBUGSCRIPT_BP_HW_ACCESS UINT32_C(4)
/* Execute on any page the guest wrote since the breakpoint was armed. */
#define XXDEBUGSCRIPT_BP_EXECUTE_WRITTEN UINT32_C(5)
/* Like software, but ignore calls from ELF constructors before export dispatch. */
#define XXDEBUGSCRIPT_BP_ENTRY UINT32_C(6)

typedef uint32_t xxdebugscript_event_kind;
#define XXDEBUGSCRIPT_EVENT_NONE UINT32_C(0)
#define XXDEBUGSCRIPT_EVENT_CREATED UINT32_C(1)
#define XXDEBUGSCRIPT_EVENT_EXITED UINT32_C(2)
#define XXDEBUGSCRIPT_EVENT_BREAKPOINT UINT32_C(3)
#define XXDEBUGSCRIPT_EVENT_STEP UINT32_C(4)
#define XXDEBUGSCRIPT_EVENT_WATCHPOINT UINT32_C(5)
#define XXDEBUGSCRIPT_EVENT_OUTPUT UINT32_C(6)
#define XXDEBUGSCRIPT_EVENT_EXCEPTION UINT32_C(7)
#define XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED UINT32_C(8)

/* Strings/bytes belong to the adapter and remain valid until the next target
 * operation. CREATED describes the main image; breakpoint_id 0 denotes a
 * guest trap not installed through this interface. Unused fields are zero. */
typedef struct xxdebugscript_event {
    xxdebugscript_event_kind kind;
    uint64_t address;
    uint64_t image_base; /* DOS remains zero: flat physical-memory region */
    uint64_t image_size;
    uint64_t entry;
    xxdebugscript_mode mode;
    uint32_t breakpoint_id;
    int64_t exit_code;
    const char *text;
    size_t text_size;
    int stream;
} xxdebugscript_event;

#define XXDEBUGSCRIPT_TARGET_ABI UINT32_C(13)

/* Optional region query for sparse native-image capture. Values match the
 * corresponding Windows VirtualQuery constants. */
#define XXDEBUGSCRIPT_MEMORY_COMMIT UINT32_C(0x1000)
#define XXDEBUGSCRIPT_MEMORY_RESERVE UINT32_C(0x2000)
#define XXDEBUGSCRIPT_MEMORY_FREE UINT32_C(0x10000)
#define XXDEBUGSCRIPT_MEMORY_PAGE_NOACCESS UINT32_C(0x01)
#define XXDEBUGSCRIPT_MEMORY_PAGE_READONLY UINT32_C(0x02)
#define XXDEBUGSCRIPT_MEMORY_PAGE_READWRITE UINT32_C(0x04)
#define XXDEBUGSCRIPT_MEMORY_PAGE_WRITECOPY UINT32_C(0x08)
#define XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE UINT32_C(0x10)
#define XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE_READ UINT32_C(0x20)
#define XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE_READWRITE UINT32_C(0x40)
#define XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE_WRITECOPY UINT32_C(0x80)
#define XXDEBUGSCRIPT_MEMORY_PAGE_GUARD UINT32_C(0x100)
typedef struct xxdebugscript_memory_info {
    uint64_t base, size;
    uint32_t state, protection;
} xxdebugscript_memory_info;

/* Progress/cancel poll (ABI 8). A target calls it on the thread running
 * wait_event, about every XXDEBUGSCRIPT_POLL_MS of wall-clock time while it
 * runs the guest, with the guest instructions executed so far by this target
 * (0 when the target cannot count them). A nonzero return cancels: wait_event
 * then returns an EXCEPTION event whose text is XXDEBUGSCRIPT_CANCELLED. One
 * very slow guest instruction (a long emulated API call) can delay a call. */
typedef int (*xxdebugscript_poll_fn)(void *context, uint64_t instructions);
#define XXDEBUGSCRIPT_POLL_MS 200u
#define XXDEBUGSCRIPT_CANCELLED "cancelled"

/* Synchronous operations on a stopped target. wait_event waits for the next
 * event after launch/resume; resume(step!=0) executes one instruction. Memory
 * counts must describe actual bytes transferred, including partial reads.
 * All operations are required except destroy, symbol_name, find_signature
 * status_string, resolve_symbol, set_execute_written_skip, reset_written_pages,
 * set_poll, get_vector128, get_scalar and detach. A missing signature operation uses the common scanner.
 * destroy releases adapter state; borrowed engines remain caller-owned.
 * ABI 13 adds an optional hard instruction limit. */
typedef struct xxdebugscript_target_ops {
    uint32_t abi_version;
    void (*destroy)(void *context);
    xxdebugscript_status (*launch)(void *context, const xxdebugscript_launch_options *options);
    xxdebugscript_status (*wait_event)(void *context, xxdebugscript_event *event);
    xxdebugscript_status (*resume)(void *context, int step);
    xxdebugscript_status (*terminate)(void *context, int exit_code);
    xxdebugscript_status (*read_memory)(void *context, uint64_t address, void *buffer, size_t size, size_t *read);
    xxdebugscript_status (*write_memory)(void *context, uint64_t address, const void *buffer, size_t size, size_t *written);
    xxdebugscript_status (*get_registers)(void *context, xxdebugscript_registers *registers);
    xxdebugscript_status (*set_registers)(void *context, const xxdebugscript_registers *registers);
    xxdebugscript_status (*get_mode)(void *context, xxdebugscript_mode *mode);
    xxdebugscript_status (*set_breakpoint)(void *context, xxdebugscript_bp_type type, uint64_t address, uint32_t size, uint32_t *id);
    xxdebugscript_status (*remove_breakpoint)(void *context, uint32_t id);
    const char *(*symbol_name)(void *context, uint64_t address);
    xxdebugscript_status (*find_signature)(void *context, uint64_t start, uint64_t size, const char *signature, uint64_t *found);
    const char *(*status_string)(xxdebugscript_status status);
    /* Optional lookup in currently loaded guest modules, without loading code.
     * DLL matching is case insensitive; export names are case sensitive.
     * ABI 6 appends this operation; custom targets must be recompiled. */
    xxdebugscript_status (*resolve_symbol)(void *context, const char *module, const char *name, uint64_t *address);
    /* ABI 7 appends C-side written-page filtering. When the guest executes an
     * address inside [start,end) the EXECUTE_WRITTEN breakpoint is suppressed
     * without crossing into the script engine (self-modifying packer stubs
     * execute in their own section thousands of times per second). */
    xxdebugscript_status (*set_execute_written_skip)(void *context, uint64_t start, uint64_t end);
    /* Clear the recorded written-page set (multi-stage stubs), keeping the
     * breakpoint armed. */
    xxdebugscript_status (*reset_written_pages)(void *context);
    /* ABI 8 appends the optional poll; NULL poll removes it. */
    xxdebugscript_status (*set_poll)(void *context, xxdebugscript_poll_fn poll, void *poll_context);
    /* ABI 9, optional. Architectural byte order, most significant byte first for SPU. */
    xxdebugscript_status (*get_vector128)(void *context, unsigned index, uint8_t bytes[16]);
    /* ABI 10, optional. Indexed registers outside the fixed snapshot.
     * IA-64 uses 'R' for logical stacked registers and 'B' for branch registers.
     * Dalvik uses V. CIL uses A/L/S, with lowercase a/l/s for slot kinds
     * (0=NA, 1=I4, 2=I8, 3=F64, 4=OBJ, 5=NAT, 6=REF). */
    xxdebugscript_status (*get_scalar)(void *context, char bank, unsigned index, uint64_t *value);
    /* ABI 11, optional. Detach a stopped native target, restoring debugger-owned
     * breakpoints and leaving every target thread runnable. Success transfers
     * execution back to the target; failure leaves termination safe and required. */
    xxdebugscript_status (*detach)(void *context);
    /* ABI 12, optional. Describe the mapped region containing address. */
    xxdebugscript_status (*query_memory)(void *context, uint64_t address, xxdebugscript_memory_info *info);
    /* ABI 13, optional. Set a hard guest-instruction budget before launch.
     * Zero disables the limit. Native targets may report unsupported. */
    xxdebugscript_status (*set_instruction_limit)(void *context, uint64_t limit);
} xxdebugscript_target_ops;

/* Common abstract target: no xxdebug or xxemul types in this interface.
 * On successful script construction the descriptor is copied and ownership
 * of context (when destroy is set) transfers to the script. Do not dispose
 * or reuse the original descriptor after that transfer. ops must remain
 * valid for the script lifetime, normally by using a static const table. */
typedef struct xxdebugscript_target {
    const xxdebugscript_target_ops *ops;
    void *context;
    /* Optional static diagnostic name, for example "direct xxemul" or
     * "xxdebug". NULL reports "custom target". Does not affect the ops ABI. */
    const char *adapter_name;
} xxdebugscript_target;

/* Release an initialized target before binding it, or after binding fails. */
XXDEBUGSCRIPT_API void xxdebugscript_target_dispose(xxdebugscript_target *target);

#ifdef __cplusplus
}
#endif
#endif
