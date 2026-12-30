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

For a standalone ELF shared library, pass `--export=NAME` as the first
argument after the library path. The loader removes that selector from
the guest argument list and calls the chosen function after constructors.
Choose a function compatible with the loader's argc, argv, envp convention.
`DEBUGGER.setEntryPointBreakpoint` waits for this call even when the
constructor uses the same address. An explicit address breakpoint still
observes the earlier call. If initialization exits, the entry callback
does not run.

For a universal Mach-O file, automatic selection uses the same enabled
CPU preference as the debugger. To select a specific slice, use
`--format macho-i386`, `macho-arm`, `macho-x64`, `macho-arm64` or
`macho-arm64e`. A missing or disabled CPU produces a launch error.
The i386, x86-64 and ARM32 profiles support standalone CPU stepping.
Darwin services require ARM64 or ARM64e.

Use explicit `--format cil`, `dex` or `apk` for managed scripts through the
xxdebug emulator adapter. The creation callback observes the first frame,
which may be a type initializer. PC, SP and METHOD are read-only.
Dalvik exposes VCOUNT, INPUTS, V0… and incoming words P0… at the end of
the register file. CIL exposes TOKEN, ARGS, LOCALS, DEPTH, arguments A0…,
locals L0… and evaluation slots S0… from the bottom. A suffix such as
`A0.I4` checks the slot type. `regHex` returns null for an unavailable
value, a mismatched suffix, a managed reference or an uninitialized slot.
Use `DEBUGGER.cilSlotType("A0")` to distinguish `REF` (managed reference),
`NA` (uninitialized) and numeric slots (`I4`, `I8`, `F64`, `OBJ` or `NAT`).
It returns null outside CIL, for absent slots and for mismatched suffixes.
Indices refer to the current frame and can change after a step.

CIL debug sessions support `System.Console.Write` and `WriteLine` and
the `Out` and `Error` writers. Use `DEBUGGER.onOutput(function(text, stream) { ... })`
for stdout (1) and stderr (2). The caller can receive several chunks per
line. Supported single arguments include strings, integers, booleans and
characters. Composite formatting and floating-point formatting are outside
this subset. The default BCL output budget is 4 MiB per session.

Managed scripts currently have no image rebasing, instruction limit,
timeout or progress polling.

For CP/M transient programs, select `--format cpm-z80` or `cpm-8080`
when the CP/M runtime is built. Plain `com` selects DOS. Both CP/M modes
expose PC, SP, AF, BC, DE, HL, individual bytes and flag names from the
register view. Z80 adds IX, IY and the PV alias for P/V. Reads are
little-endian with two-byte pointers. Registers are read-only.

For 8-bit scripts, use `--format cbm-prg` (MOS 6502), `s19-6800` or
`s19-6809`. Select the S-record CPU explicitly. The existing `prg` option
selects Atari ST. Automatic detection treats a PRG starting with 60 1A
as Atari ST. Select cbm-prg for a Commodore file loaded at 0x1A60.
Registers and flags are read-only. S is the CPU stack
register, SP points at the first stack byte. `pointerSize()` is 2. Memory
reads use little-endian order for 6502 and big-endian order for 680x.

## PE rebuilding

`DEBUGGER.dumpAndRebuildAsPE` preserves AMD64 runtime-function and version-1
unwind records only after validating their bounds, unique final-section
ownership, executable function extents and handlers, ordering, non-overlap and
chained records. PE32 safe-exception-handler tables are checked through the
load-config policy. Existing section RVAs are retained when the rebuilder grows
the final section, so valid RVA-based exception metadata remains unchanged.

Malformed or unsupported machine-specific directories fail the rebuild without
a partial output. Dynamically registered in-memory function tables that are not
represented by the image directories are not claimed to be serializable.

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

For IA-64 PE32+, IP and PC include the instruction slot. BUNDLE returns
the aligned address and SLOT the slot number. Both adapters read SP (R12),
GP (R1), PR, P0 through P63, PFS, SOF, SOL, B0 through B7 and the current
logical frame R0 through R(31+SOF). Inactive registers return null from
regHex. Target ABI 10 adds optional get_scalar for extended banks. Targets
with ABI 8 or 9 remain supported.

For Cell SPU ELF32, both adapters expose read-only PC, SP, LR, STOP and
V0 through V127 (aliases R0 through R127). Use V5.0 through V5.3 for
the four big-endian 32-bit words. V5 alone returns the preferred word V5.0.
Target ABI 9 adds the optional get_vector128 callback. The script engine
continues to accept ABI 8 targets without this callback.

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

## Windows extraction manifests

The native Windows installer and SFX workflows can optionally publish a JSON
inventory and the validated extraction as two separate host artifacts. Set all
four options to enable reporting:

- `REPORT_PATH`: fresh host path for the JSON report.
- `REPORT_OUTPUT_DIR`: fresh host directory for extracted content.
- `MANIFEST_GUEST_DIR`: expected fresh, non-root absolute `C:` extraction
  directory. It must match the installer's observed destination; for scripts
  with `OUTPUT_DIR` or `IMAGE_PATH`, configure that option to the same path.
- `REQUIRED_PAYLOADS`: JavaScript array of required relative guest paths, for
  example `["app.exe", "data/main.dat"]`.

For example, add these values to the semicolon-separated options of a script
that supports `OUTPUT_DIR`:

```text
OUTPUT_DIR=C:/extracted; REPORT_PATH=/safe/results/run.json; REPORT_OUTPUT_DIR=/safe/results/files; MANIFEST_GUEST_DIR=C:/extracted; REQUIRED_PAYLOADS=["app.exe"]
```

Both host paths must have existing parent directories and must not already
exist. They are rejected when they are inside mounted input roots. The report
must also be outside `REPORT_OUTPUT_DIR`. Scripts validate the requested guest
destination and required payloads before publishing output. A rejected
password/license path, a nonzero guest exit, a missing required payload, or an
unsafe/colliding path produces no successful report.

The output directory uses the normal Windows snapshot layout (`C/`, `D/`, and
so on). The JSON report contains final file hashes and sizes, raw journal
before/after changes, registry changes, selected components, required payload
results, and script/producer identity. It deliberately has no timestamps or
host output path, so equivalent runs can be compared directly. A zero guest
exit alone is not treated as payload verification.

The versioned format is defined by
[extraction-manifest.schema.json](schemas/extraction-manifest.schema.json).
