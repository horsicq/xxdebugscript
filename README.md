# xxdebugscript

`xxdebugscript` runs small JavaScript-style C11 scripts against either
`xxdebug` or `xxemul`. Scripts can inspect a target, control execution, and
write raw or rebuilt files.

## Build

Keep the build outside the source checkout:

```sh
cmake -S . -B /path/to/xxdebugscript-build
cmake --build /path/to/xxdebugscript-build --parallel
```

The standalone build enables the command-line tool. It also enables tests
when the local test sources are available. These options default to off when
this project is added to another CMake build.

Useful options are:

- `XXDEBUGSCRIPT_WITH_XXDEBUG` and `XXDEBUGSCRIPT_WITH_XXEMUL` select adapters.
- `XXDEBUGSCRIPT_BUILD_TOOLS` builds `xxdebug-script`.
- `XXDEBUGSCRIPT_BUILD_TESTS` enables the test suite.
- `XXDEBUGSCRIPT_INSTALL` enables install rules.
- `XXDEBUGSCRIPT_*_SOURCE_DIR` options point to sibling `xxdebug`, `xxemul`,
  and `xxfclib` checkouts.

## CMake and C API

Link `xxdebugscript::xxdebugscript` and include the common target header.
Use the adapter header when constructing a script from `xxdebug` or `xxemul`.

```cmake
target_link_libraries(my_app PRIVATE xxdebugscript::xxdebugscript)
```

```c
#include <xxdebugscript/xxdebugscript_xxemul.h>

xxdebug_script *script = xxdebug_script_new_emul(NULL, target_path);
if (script) {
    const char *error = NULL;
    int ok = xxdebug_script_run_file(script, script_path, &error);
    xxdebug_script_free(script);
}
```

The generic entry points are `xxdebug_script_new_target`,
`xxdebug_script_run`, and `xxdebug_script_run_file`. A borrowed debugger or
emulator must remain alive until its script is freed. Do not use an engine
concurrently with its script.

## Checking syntax

Use `xxdebug_script_check_file(path, error, sizeof(error))` with a caller-owned
character buffer. It returns 1 for parseable source or decodable xx_js
bytecode. It requires no target and executes no script code. It does not
verify entry points, callbacks or option values. Use `xxdebug_script_describe`
only when evaluating the file to read its metadata is intended.

## Scripts

In the creation callback and at subsequent stops, `DEBUGGER.byteOrder()`
returns `"little"` or `"big"` for a known target mode, and `"unknown"` if
the mode is unavailable. Use `DEBUGGER.pointerSize()` for the pointer
width in bytes. Typed integer reads and writes follow the target order.

For Windows NE and OS/2 LX applications, both adapters accept automatic
detection or the explicit formats `XXDEBUGSCRIPT_FORMAT_WINDOWS_NE` and
`XXDEBUGSCRIPT_FORMAT_LX`. A standalone LX file also works without an MZ
header. Request `XXDEBUGSCRIPT_FORMAT_DOS_EXE` to run a DOS stub in an
extended MZ file. With automatic detection, a Borland DOS extender with
NE target type 5 starts in the DOS stub.

Both adapters support Motorola 68000 programs in Amiga Hunk and Atari
ST PRG, TOS and TTP files. The C launch options accept
`XXDEBUGSCRIPT_FORMAT_AMIGA_HUNK` or `XXDEBUGSCRIPT_FORMAT_ATARI_PRG`
as well as automatic detection. Use `DEBUGGER.reg()` and `setReg()` with
D0–D7, A0–A7, SP (A7), PC, SR (flags) and CCR. Typed reads use big-endian
order and `pointerSize()` returns 4.

For static big-endian SPARC Linux ELF files, both adapters expose read-only
PC/IP, NPC, SP, FP, Y, FSR, CCR/FLAGS and the current register window.
R0–R31 correspond to G0–G7, O0–O7, L0–L7 and I0–I7. FP aliases raw I6.
SP is the effective address (O6 plus 2047 on SPARC64). Use ICC or
individual bits such as ICC_N, ICC_Z, ICC_V and ICC_C. SPARC64 also
provides XCC and its four bits. NPC shows the pending destination while
PC points to the delay slot.

For static PowerPC Linux ELF programs, both adapters expose read-only
`DEBUGGER.reg()` values for R0–R31, SP (R1), TOC (R2), IP/PC, LR, CTR,
CR, CR0–CR7 and XER. CR0 is the high nibble of CR. Register names are
case insensitive. Script numbers are doubles, so a 64-bit integer can
lose precision. Use `DEBUGGER.regHex("R4")` or `DEBUGGER.readU64Hex(address)`
to get all 64 bits as a string such as `"0xFEDCBA9876543211"`. Smaller
scalar values are padded to 16 hex digits. These methods return `null`
for unavailable registers, invalid arguments or incomplete reads. The
memory read uses the target byte order. Pass an integer address from
0 through 2^53−1 or a string with a `0x` prefix and 1–16 hex digits.
For example, `DEBUGGER.readU64Hex(DEBUGGER.regHex("pc"))` keeps the
address exact even above the JavaScript safe integer range.

`DEBUGGER.readU8Hex(address)`, `readU16Hex`, `readU32Hex` and `readU64Hex`
return a `0x` prefix followed by 2, 4, 8 or 16 uppercase hex digits in
target byte order. A failed or partial read returns `null`.
`DEBUGGER.readPointerHex(address)` uses `DEBUGGER.pointerSize()` bytes.
For example, after checking that `p = DEBUGGER.readPointerHex(slot)`
is non-null, use `DEBUGGER.readU8Hex(p)` to read the first byte at that
address without converting it to a JavaScript number. For 16-bit x86,
`pointerSize()` remains 4 for compatibility. Read a near offset with
`readU16Hex`. A packed segment and offset still need conversion to a
linear address.

`DEBUGGER.symbolName(address, true)` accepts the result of `regHex` or
`readPointerHex` directly. This preserves all 64 address bits. Decimal
address strings also work. Numeric arguments must be nonnegative safe
integers up to 2^53−1. Invalid addresses and missing symbols return
`null`. Omit the second argument for the short name.

The numeric reads `DEBUGGER.readU8`, `readU16`, `readU32` and `readU64`
accept the same address forms as `symbolName`. For example,
`DEBUGGER.readU8(DEBUGGER.regHex("pc"))` reads the first instruction
byte even when the PC exceeds 2^53. Numeric reads return zero on failure.
Use the corresponding Hex method to distinguish a failed read from a
zero value or to preserve every bit of a 64-bit result.

Scripts normally define `getScriptInfo`, `getDescription`,
`getDefaultOptions`, and `init`. `init` configures the target and starts the
workflow. `DEBUGGER.getOption(name)` reads a typed option supplied by the
caller. `DEBUGGER.create(callback)` resumes execution through the callback.

On RISC-V, `DEBUGGER.reg("a0")` and `DEBUGGER.reg("x10")` read the same
integer register. Names are case-insensitive. Use `DEBUGGER.reg("frm")`
for the rounding mode and `DEBUGGER.reg("fflags")` for exception flags.
`DEBUGGER.setReg("nx", 0)` clears the inexact flag while preserving other
FCSR bits. The other single-bit names are `NV`, `DZ`, `OF` and `UF`.
A value outside the field width is rejected without changing FCSR.

Run a script with:

```text
xxdebug-script --emul --script FILE TARGET [args]
xxdebug-script --emul --options 'NAME=value; OTHER=false;' --script FILE TARGET
```

The [debugscripts](debugscripts/) directory groups scripts by executable format.
