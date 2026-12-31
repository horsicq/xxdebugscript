/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_XXDEBUGSCRIPT_H
#define XXDEBUGSCRIPT_XXDEBUGSCRIPT_H

/*
 * A JavaScript-like scripting layer for an abstract execution target.
 *
 * die_engine (in xxfclib) drives a signature scan through a script's
 * detect() function; this drives a debug session through a script's init()
 * function, using the same embedded interpreter (xxfclib's xx_js). The file
 * under debug is exposed as PE / Binary (the handful of inspection predicates
 * a debugger script needs), and three debugger classes are added:
 *
 *   DEBUGGER   process control: create the process, set breakpoints (one
 *              shot, a fixed count, or unlimited), read/write memory and
 *              registers, single-step, dump, rebuild PE or static ELF.
 *   DUMPER     a dumped region or rebuilt ELF (size/read/save/isPE/isELF).
 *   DUMPER_PE  a dump rebuilt into a loadable PE file.
 *
 *   function init() {
 *       if (PE.isSectionNamePresent("UPX0")) { ... }
 *       DEBUGGER.create(onCreate);          // fires once the process exists
 *   }
 *   function onCreate() {
 *       DEBUGGER.setEntryPointBreakpoint(onEntry);   // one shot by default
 *   }
 *   function onEntry() {
 *       var pe = DEBUGGER.dumpAndRebuildAsPE(DEBUGGER.ip());
 *       pe.save("unpacked.exe");
 *       DEBUGGER.stop();
 *   }
 *
 * The session runs against a common target interface. Adapters support
 * xxdebug (native or emulated) and direct xxemul execution.
 * Register names follow the target architecture. ARM32 supports r0-r15,
 * sp, lr, pc, ip (r12), fp, sl, sb and cpsr/flags; pointerSize() reports 4.
 * ARM64 supports x0-x30,
 * w0-w30, fp, lr, sp/wsp, pc, cpsr/flags, fpsr, fpcr, and xzr/wzr;
 * pointerSize() reports 8 for ARM64 and ARM64e. MIPS32 supports r0-r31,
 * numeric/$ aliases, zero/at/v0-v1/a0-a3/t0-t9/s0-s8/k0-k1/gp/sp/fp/ra,
 * pc/ip, hi and lo; pointerSize() reports 4. Typed memory accessors use the target
 * byte order; raw DUMPER.read remains little endian. PE-specific inspection and
 * dumpAndRebuildAsPE remain PE-only; raw dumps work for any target.
 * x86 exposes ES/CS/SS/DS/FS/GS and ip_offset (CS-relative); ip/pc remain
 * linear. Segment writes require 16-bit real mode.
 * dumpAndRebuildAsMZ(loadSegment,imageSize,minAlloc,maxAlloc) rebuilds DOS
 * MZ from stopped real-mode registers and a complete SEG16 (type 16)
 * relocation collection, including an explicitly complete empty collection.
 * It preserves optional ADD_OVERLAY bytes and normalizes the MZ header.
 * dumpAndRebuildAsELF([headerAddress[,expectedOep]]) rebuilds static i386,
 * AMD64, ARM32 and ARM64 little-endian or MIPS32 o32 LE/BE ET_EXEC load
 * segments, preserving BSS and omitting the
 * unmapped section table. Defaults: main image base and current PC. The
 * expected OEP must match the restored ELF entry. PIE, PT_INTERP and
 * PT_DYNAMIC are rejected. DUMPER.save writes an ordinary file; set host
 * executable permissions separately before native execution.
 * DEBUGGER.onExit(callback) observes a natural guest exit (no arguments);
 * exceptions from it fail the script. Explicit DEBUGGER.stop does not call it.
 * By default stop terminates the target. Native hosts can opt into detach on
 * successful stop with xxdebug_script_set_detach_on_success(); script errors,
 * cancellation and detach failure always terminate instead. Direct xxemul keeps
 * its terminate-only behavior and rejects the native detach policy before launch.
 * DEBUGGER.onOutput(callback) observes captured output before exit. The callback
 * receives a text chunk and its stream number (1 for stdout, 2 for stderr).
 * Windows x86/x64 and emulated ARM32/AArch64: resolveApi("module!Export"),
 * setApiBreakpoint(name,cb[,shots]) and hookApi(name,argumentCount,cb[,abi])
 * resolve loaded guest exports. x86 accepts "winapi" or "cdecl"; ARM uses
 * AAPCS without an ABI selector. A hook callback receives
 * {name,address,returnAddress,args}; undefined executes the original function
 * and a numeric return explicitly skips it through the native return policy.
 * removeApiHook/removeApiBreakpoint/removeBreakpoint accept the returned ID.
 * See samples/README_API_HOOKS.md for ABI, integer and module-loading limits.
 */

#include "xxdebugscript/xxdebugscript_target.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xxdebug_script xxdebug_script;
typedef struct JSCtx JSCtx;

/*
 * Bind a target and its file-inspection view. The target must be ready for
 * launch; the script's init() and DEBUGGER.create() drive execution.
 * Success transfers the target context to the script (see target.h).
 * Failure leaves the target owned by the caller. Returns NULL on failure.
 */
XXDEBUGSCRIPT_API xxdebug_script *xxdebug_script_new_target(const xxdebugscript_target *target, const char *target_path);
/*
 * Create a host automation script without an execution target. The optional
 * file path supplies read-only PE/Binary inspection data when readable.
 * DEBUGGER.getOption() works as usual. DEBUGGER.create() raises an exception.
 */
XXDEBUGSCRIPT_API xxdebug_script *xxdebug_script_new_automation(const char *target_path);

/*
 * Borrow the script's interpreter for registering globals and native methods
 * through xxfclib's xx_js API. Use it on the script's own thread. The context
 * belongs to the script and is valid until xxdebug_script_free().
 */
XXDEBUGSCRIPT_API JSCtx *xxdebug_script_context(xxdebug_script *script);


/*
 * Choose the engine used when the script launches the target, and the launch
 * arguments. Optional; defaults are the file's auto-detected format, output
 * to the host console, and argv = { target_path }. Must be called before run.
 */
XXDEBUGSCRIPT_API void xxdebug_script_set_launch(xxdebug_script *script, xxdebugscript_format format, xxdebugscript_launch_flags flags, int argc, const char *const *argv,
                                                 const char *working_directory);

/* Request an emulator load address: PE base, or the first COM program/MZ
 * module byte (PSP:0100). DOS addresses require paragraph alignment and
 * safe conventional-RAM bounds. Zero selects the PE preferred address or
 * DOS default 0x8240 (PSP segment 0x814). DEBUGGER.imageBase() remains zero
 * for DOS flat physical memory. Native adapters reject an explicit address.
 * Call before run(). */
XXDEBUGSCRIPT_API void xxdebug_script_set_image_base(xxdebug_script *script, uint64_t image_base);

/* Replace caller options before run(). Semicolon-separated NAME=value pairs
 * override getDefaultOptions() from the script. true/false are booleans,
 * finite decimal/hex values are numbers, and other/quoted values are strings.
 * Quoted strings support \\, \', \", \n, \r and \t escapes. Keys are ASCII
 * identifiers and case-sensitive; duplicate keys use the last assignment.
 * NULL/empty clears overrides. Parse failure preserves prior overrides;
 * returns 0 with a script-owned error, or 1 on success. Cannot run mid-session.
 * Each string is limited to 1 MiB and 1024 distinct keys.
 * Scripts call DEBUGGER.getOption(name); an absent option is undefined.
 * Defaults are evaluated after top-level code and before init(). A script
 * without getDefaultOptions() has no defaults, preserving older scripts.
 * PE rebuilding preserves an intentional all-zero OptionalHeader.CheckSum.
 * A nonzero packed checksum is not retained as authoritative: the rebuilt
 * value is recomputed after all header, section and optional overlay writes.
 * Retained debug records have their payload file offsets repaired after
 * section serialization. A directory with malformed or unserialized payloads
 * is stripped rather than exposing stale offsets; CodeView bytes are preserved.
 * Fresh ordinary imports invalidate packed BOUND_IMPORT and standalone IAT
 * directories rather than retaining bindings for the packed import layout.
 * DUMPER.save(path) stages and flushes a temporary file in the destination
 * directory before atomically publishing it. Existing outputs, symbolic links
 * and the packed input are never overwritten by default. OVERWRITE=true enables
 * explicit replacement while retaining existing POSIX permissions; Windows
 * replacement uses ReplaceFile and no cross-device copy fallback is attempted.
 * Temporary files are removed after write, flush, close or publication failure.
 *
 * PE rebuilding accepts RESTORE_SECTION_TABLE (boolean, default false).
 * True restores cached original section rows into the private dump snapshot
 * only for uniformly zero/0xFF-erased live rows with matching input/snapshot
 * geometry and OEP coverage. An intact live table must match the input exactly.
 * This explicit path requires the original input at its declared base;
 * rebasing/cross-image restoration and mixed or plausible corrupt tables are
 * rejected. Set XXDEBUGSCRIPT_DUMP_TRACE for the selected-table provenance.
 * Guest memory and original section permissions are never modified. */
XXDEBUGSCRIPT_API int xxdebug_script_set_options(xxdebug_script *script, const char *options, const char **error);

/*
 * Evaluate a script (source text or precompiled xx_js bytecode), call its
 * init(), and, if it asked to debug, drive the session to completion.
 * size counts bytes. In-memory text may include a final NUL in size but
 * does not need a terminator. Embedded NULs and empty input are rejected.
 * Returns 1 on success, 0 on error with a message in *error (owned by the
 * script object).
 */
XXDEBUGSCRIPT_API int xxdebug_script_run(xxdebug_script *script, const char *source, size_t size, const char *name, const char **error);

/* Parse a .ds file without evaluating it or creating a debug target.
 * Returns 1 on success. The optional error buffer receives a diagnostic. */
XXDEBUGSCRIPT_API int xxdebug_script_check_file(const char *script_path, char *error, size_t capacity);

/* Convenience: read the script file from disk and run it. */
XXDEBUGSCRIPT_API int xxdebug_script_run_file(xxdebug_script *script, const char *script_path, const char **error);

/* Progress and cancellation. poll runs on the thread that called
 * xxdebug_script_run/run_file, about every XXDEBUGSCRIPT_POLL_MS (200 ms)
 * while the guest runs, with the guest instructions executed so far. Return
 * nonzero to cancel: the run then fails with the error XXDEBUGSCRIPT_CANCELLED
 * ("cancelled") and the target is terminated. Set it before running; NULL
 * removes it. Direct xxemul reports executed guest instructions; xxdebug
 * routes report zero because their generic wait interface has no instruction
 * count. Returns 1, or 0 when a custom script target cannot poll. */
typedef int (*xxdebug_script_poll_fn)(void *context, uint64_t instructions);
XXDEBUGSCRIPT_API int xxdebug_script_set_poll(xxdebug_script *script, xxdebug_script_poll_fn poll, void *context);

/* Optional target operations, queryable before init() or launch. Presence of
 * an operation does not guarantee support in every current target mode; the
 * operation still returns its specific status when invoked. */
#define XXDEBUGSCRIPT_CAP_SYMBOL_NAME (UINT64_C(1) << 0)
#define XXDEBUGSCRIPT_CAP_RESOLVE_SYMBOL (UINT64_C(1) << 1)
#define XXDEBUGSCRIPT_CAP_EXECUTE_WRITTEN_SKIP (UINT64_C(1) << 2)
#define XXDEBUGSCRIPT_CAP_RESET_WRITTEN_PAGES (UINT64_C(1) << 3)
#define XXDEBUGSCRIPT_CAP_POLL (UINT64_C(1) << 4)
#define XXDEBUGSCRIPT_CAP_GET_VECTOR128 (UINT64_C(1) << 5)
#define XXDEBUGSCRIPT_CAP_GET_SCALAR (UINT64_C(1) << 6)
#define XXDEBUGSCRIPT_CAP_STATUS_STRING (UINT64_C(1) << 7)
#define XXDEBUGSCRIPT_CAP_INSTRUCTION_LIMIT (UINT64_C(1) << 8)
XXDEBUGSCRIPT_API uint64_t xxdebug_script_capabilities(const xxdebug_script *script);
XXDEBUGSCRIPT_API const char *xxdebug_script_adapter_name(const xxdebug_script *script);
XXDEBUGSCRIPT_API xxdebugscript_status xxdebug_script_require_capabilities(xxdebug_script *script, uint64_t required, const char **error);
/* DEBUGGER.capabilities() returns adapter, abi, mask and named booleans.
 * DEBUGGER.requireCapabilities("poll,reset_written_pages") throws on the first
 * missing name. getDefaultOptions may return REQUIRE_CAPABILITIES with the same
 * comma-separated names; validation runs before init() and target mutation.
 * Matrix: direct xxemul provides symbol, resolution, written-page, polling
 * and status operations, plus mode-specific vector/scalar access as compiled;
 * xxdebug provides symbol_name, resolve_symbol, status_string and get_scalar,
 * with get_vector128 on SPU. The built-in xxdebug emulator also provides
 * written-page skip/reset operations and a hard instruction limit; native
 * xxdebug reports those operations absent. Direct xxemul provides the same
 * hard instruction limit. Both xxdebug routes provide bounded polling with zero instruction counts.
 * Custom targets report their non-NULL ops. */

/* Optional stopped-instruction decoder. Return the number of bytes and
 * NUL-terminated disassembly, or zero when no instruction is available.
 * The context is borrowed. The xxdebug adapter installs its own decoder. */
typedef uint32_t (*xxdebug_script_decode_fn)(void *context, uint64_t pc, char *text, size_t capacity);
XXDEBUGSCRIPT_API void xxdebug_script_set_decoder(xxdebug_script *script, xxdebug_script_decode_fn decoder, void *context);

/* Select what a successful explicit DEBUGGER.stop() does. The default (0)
 * terminates the target. Enabled (nonzero) detaches a stopped native target,
 * restoring debugger-owned breakpoints and leaving its threads running.
 * Natural exit needs no detach. Script failure, cancellation and detach failure
 * always terminate. Unsupported targets return XXDEBUGSCRIPT_E_UNSUPPORTED;
 * changing policy during a run returns XXDEBUGSCRIPT_E_STATE. */
XXDEBUGSCRIPT_API xxdebugscript_status xxdebug_script_set_detach_on_success(xxdebug_script *script, int enabled);

/* True if DEBUGGER.stop() terminated the target before its normal exit. */
XXDEBUGSCRIPT_API int xxdebug_script_stopped(const xxdebug_script *script);

/* True if the last explicit stop successfully detached the native target.
 * Detached targets have no exit event and xxdebug_script_exit_code() returns -1. */
XXDEBUGSCRIPT_API int xxdebug_script_detached(const xxdebug_script *script);

/* Raw backend exit status, or -1 without an exit event. After a terminating
 * script stop this is the termination status, not a program return value. */
XXDEBUGSCRIPT_API int xxdebug_script_exit_code(const xxdebug_script *script);

/*
 * What a script says about itself, without running it: its top level is
 * evaluated in a fresh automation context (no target, no file), then
 * getScriptInfo() (name, version), getDescription() and getDefaultOptions()
 * are called when present; init() is not. Missing functions leave "". Each
 * string is malloc'd; release them with xxdebug_script_info_free. On failure
 * returns 0, error (when given) holds a message, and info is all NULL.
 */
typedef struct xxdebug_script_info {
    char *name, *version, *description, *default_options;
} xxdebug_script_info;
XXDEBUGSCRIPT_API int xxdebug_script_describe(const char *script_path, xxdebug_script_info *info, char *error, size_t error_capacity);
XXDEBUGSCRIPT_API void xxdebug_script_info_free(xxdebug_script_info *info);

XXDEBUGSCRIPT_API void xxdebug_script_free(xxdebug_script *script);

#ifdef __cplusplus
}
#endif

#endif
