/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#ifndef XXDEBUGSCRIPT_DOTNET_CIL_H
#define XXDEBUGSCRIPT_DOTNET_CIL_H
#include "xxdebugscript_dotnet.h"

/* Shared native CIL and string-heap operations. No target code is executed. */
void xxdebugscript_dotnet_install_cil(xxdebugscript_dotnet *state, JSCtx *js, JSVal api);
JSVal xxdebugscript_dotnet_body(JSCtx *js, JSVal self, int argc, JSVal *args, void *user);

#endif
