#ifndef XXDEBUGSCRIPT_DIE_H
#define XXDEBUGSCRIPT_DIE_H

#include "xxdebugscript/xxdebugscript_target.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum xxdebugscript_die_variant {
    XXDEBUGSCRIPT_DIE_DEFAULT,
    XXDEBUGSCRIPT_DIE_FREEBSD,
    XXDEBUGSCRIPT_DIE_ELF_SHARED
} xxdebugscript_die_variant;

typedef enum xxdebugscript_die_runner {
    XXDEBUGSCRIPT_DIE_DEBUGGER,
    XXDEBUGSCRIPT_DIE_DOS_SFX,
    XXDEBUGSCRIPT_DIE_DOS_SCRIPT,
    XXDEBUGSCRIPT_DIE_WINDOWS_UI,
    XXDEBUGSCRIPT_DIE_WINDOWS_SCRIPT,
    XXDEBUGSCRIPT_DIE_WIN16_SCRIPT,
    XXDEBUGSCRIPT_DIE_DOS_FILE
} xxdebugscript_die_runner;

typedef struct xxdebugscript_die_route {
    const char *script;
    const char *output_name;
    xxdebugscript_die_runner runner;
    const char *argument;
    const char *options;
    const char *output_directory; /* Relative OUTDIR. A relative output_name includes this prefix if the primary file goes there. */
    int priority; /* A specific profile can take precedence over a generic detection. */
} xxdebugscript_die_route;

/* The route contains static paths relative to debugscripts. Format names
 * accept DiE's bitness suffixes. Category can be NULL for untyped text. */
XXDEBUGSCRIPT_API const xxdebugscript_die_route *xxdebugscript_die_lookup(
    const char *format, const char *category, const char *name, xxdebugscript_die_variant variant);

/* Version and info may be NULL. Routes for a specific variant may require them. */
XXDEBUGSCRIPT_API const xxdebugscript_die_route *xxdebugscript_die_lookup_result(
    const char *format, const char *category, const char *name, const char *version,
    const char *info, xxdebugscript_die_variant variant);

/* Accepts "PE: UPX (4.22) [NRV]" and "PE: Packer: UPX (4.22) [NRV]". */
XXDEBUGSCRIPT_API const xxdebugscript_die_route *xxdebugscript_die_lookup_text(
    const char *detection, xxdebugscript_die_variant variant);

#ifdef __cplusplus
}
#endif
#endif
