/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_XXEMUL_H
#define XXDEBUGSCRIPT_XXEMUL_H

#include "xxdebugscript/xxdebugscript.h"
#include <xxemul/xxemul.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A non-NULL emulator must contain the target image, stopped at its entry,
 * before xxemul_start_process. It remains caller-owned. NULL asks the
 * adapter to load and own an emulator when DEBUGGER.create launches it.
 * The adapter temporarily owns the output/memory hooks and enables debug
 * traps; it clears these on destruction. Do not use the engine concurrently.
 * Guest exec successors are adapter-owned; a borrowed original stays valid. */
XXDEBUGSCRIPT_API xxdebugscript_status xxdebugscript_target_from_xxemul(xxdebugscript_target *target, xxemul *emulator);
/* Opt in before binding the direct target to a script. The caller owns the
 * JSON Lines stream and keeps it open until the target is destroyed. */
XXDEBUGSCRIPT_API xxdebugscript_status xxdebugscript_target_set_emul_telemetry(xxdebugscript_target *target, FILE *stream);
XXDEBUGSCRIPT_API xxdebug_script *xxdebug_script_new_emul(xxemul *emulator, const char *target_path);
/* Load the image on first launch, with a guest instruction budget. */
XXDEBUGSCRIPT_API xxdebug_script *xxdebug_script_new_emul_limited(const char *target_path, uint64_t instruction_limit);

/* Borrow an emulator whose guest process has been initialized and has not
 * executed guest instructions. The caller retains its launch configuration
 * and must free the script before destroying the emulator. Supply the mapped
 * PE entry captured before process initialization, or zero for other formats.
 * A zero instruction limit selects unlimited execution. */
XXDEBUGSCRIPT_API xxdebug_script *xxdebug_script_new_emul_process(xxemul *emulator, const char *target_path,
                                                                  xxdebugscript_format format, uint64_t pe_entry,
                                                                  uint64_t instruction_limit);

#ifdef __cplusplus
}
#endif
#endif
