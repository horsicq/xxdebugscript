/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_DOTNET_H
#define XXDEBUGSCRIPT_DOTNET_H
#include <xxfclib/js/xx_js.h>
#include <stddef.h>
#include <stdint.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_reader.h>

typedef struct xxdebugscript_dotnet xxdebugscript_dotnet;
/* The callback takes ownership of data on every path. */
typedef JSVal (*xxdebugscript_dotnet_dumper_fn)(void *user, uint8_t *data, size_t size);
xxdebugscript_dotnet *xxdebugscript_dotnet_create(JSCtx *js);
void xxdebugscript_dotnet_set_dumper(xxdebugscript_dotnet *state, xxdebugscript_dotnet_dumper_fn fn, void *user);
void xxdebugscript_dotnet_bind(xxdebugscript_dotnet *state, const uint8_t *file, size_t size);
void xxdebugscript_dotnet_install(xxdebugscript_dotnet *state);
void xxdebugscript_dotnet_free(xxdebugscript_dotnet *state);
/* Copy a DUMPER's bytes before parsing; subsequent buffer mutation is isolated. */
JSVal xxdebugscript_dotnet_open_copy(xxdebugscript_dotnet *state, const uint8_t *bytes, size_t size, int argc, JSVal *argv, int metadata_only);
int xxdebugscript_dotnet_method_rva(const xxdebugscript_dotnet *state, uint32_t rid, uint32_t *rva);
int xxdebugscript_dotnet_native_body(xxdebugscript_dotnet *state, uint32_t rid, xx_dotnet_method_body *body);

/* Internal helpers shared by the native metadata/CIL bindings. */
const uint8_t *xxdebugscript_dotnet_data(const xxdebugscript_dotnet *state);
size_t xxdebugscript_dotnet_size(const xxdebugscript_dotnet *state);
int xxdebugscript_dotnet_ready(const xxdebugscript_dotnet *state);
int xxdebugscript_dotnet_rva(const xxdebugscript_dotnet *state, uint32_t address, uint32_t count, size_t *offset);
int xxdebugscript_dotnet_uint(JSVal value, uint64_t maximum, uint64_t *number);

#endif
