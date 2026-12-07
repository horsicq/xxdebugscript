/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_XXDEBUG_H
#define XXDEBUGSCRIPT_XXDEBUG_H

#include "xxdebugscript/xxdebugscript.h"
#include <xxdebug/xxdebug.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize a common target backed by a borrowed xxdebug object. The object
 * must be ready for launch and remain alive for the entire script session.
 * Disposing the target or freeing its script never destroys the debugger. */
XXDEBUGSCRIPT_API xxdebugscript_status xxdebugscript_target_from_xxdebug(xxdebugscript_target *target, xxdebug *debugger);

/* Compatibility constructor for an xxdebug-backed scripting session. */
XXDEBUGSCRIPT_API xxdebug_script *xxdebug_script_new(xxdebug *debugger, const char *target_path);

#ifdef __cplusplus
}
#endif

#endif
