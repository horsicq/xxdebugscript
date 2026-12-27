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
 * DEBUGGER.onOutput(callback) observes captured output before exit. The callback
 * receives a text chunk and its stream number (1 for stdout, 2 for stderr).
 * Windows x86/x64: resolveApi("module!Export"), setApiBreakpoint(name,cb[,shots])
 * and hookApi(name,argumentCount,cb[,"winapi"|"cdecl"]) resolve loaded guest
 * exports. A hook callback receives {name,address,returnAddress,args}; undefined
 * executes the original function and a numeric return explicitly skips it.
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
 * PE rebuilding accepts RESTORE_SECTION_TABLE (boolean, default false).
 * True restores cached original section rows into the private dump snapshot
 * only when every live row is erased and input/snapshot geometry matches.
 * This explicit path requires the original input at its declared base;
 * rebasing/cross-image restoration and partially erased tables are rejected.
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
 * removes it. Returns 1, or 0 when the script's target cannot poll (only the
 * xxemul target can at present; xxdebug targets cannot). */
typedef int (*xxdebug_script_poll_fn)(void *context, uint64_t instructions);
XXDEBUGSCRIPT_API int xxdebug_script_set_poll(xxdebug_script *script, xxdebug_script_poll_fn poll, void *context);

/* Optional stopped-instruction decoder. Return the number of bytes and
 * NUL-terminated disassembly, or zero when no instruction is available.
 * The context is borrowed. The xxdebug adapter installs its own decoder. */
typedef uint32_t (*xxdebug_script_decode_fn)(void *context, uint64_t pc, char *text, size_t capacity);
XXDEBUGSCRIPT_API void xxdebug_script_set_decoder(xxdebug_script *script, xxdebug_script_decode_fn decoder, void *context);

/* True if DEBUGGER.stop() terminated the target before its normal exit. */
XXDEBUGSCRIPT_API int xxdebug_script_stopped(const xxdebug_script *script);

/* Raw backend exit status, or -1 without an exit event. After a script stop
 * this is the termination status, not a program return value. */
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
