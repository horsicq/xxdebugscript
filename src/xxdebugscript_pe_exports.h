/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_PE_EXPORTS_H
#define XXDEBUGSCRIPT_PE_EXPORTS_H

#include "xxdebugscript/xxdebugscript_target.h"

typedef xxdebugscript_status (*xxdebugscript_pe_reader)(void *context, uint64_t address, void *bytes, size_t size, size_t *read);

/* Resolve from the stopped target's actual TEB/PEB loader list. No host symbol
 * lookup or module loading. width is 4 or 8; module basename comparison is
 * ASCII case-insensitive and accepts an omitted .dll suffix. */
xxdebugscript_status xxdebugscript_pe_resolve(xxdebugscript_pe_reader reader, void *context, uint64_t teb, unsigned width, const char *module, const char *name,
                                              uint64_t *address);

#endif
