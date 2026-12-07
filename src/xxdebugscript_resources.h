/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Shared static resource inspection; never instantiates CLR resource objects. */
#ifndef XXDEBUGSCRIPT_RESOURCES_H
#define XXDEBUGSCRIPT_RESOURCES_H
#include <xxfclib/js/xx_js.h>
#include <stddef.h>
#include <stdint.h>
JSVal xxdebugscript_manifest_resources(JSCtx *js, const uint8_t *data, size_t size);
JSVal xxdebugscript_assembly_info(JSCtx *js, const uint8_t *data, size_t size);
JSVal xxdebugscript_resource_entries(JSCtx *js, const uint8_t *data, size_t size);
JSVal xxdebugscript_net_type_present(JSCtx *js, const uint8_t *data, size_t size, const char *ns, const char *name);
int xxdebugscript_save_relative(const uint8_t *data, size_t size, const char *root, const char *relative);
#endif
