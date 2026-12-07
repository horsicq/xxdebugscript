# xxdebugscript reference

Commands and inline paths are relative to the project root.

A C11 library that exposes JavaScript-like scripting through a common
execution-target interface, using the embedded `xx_js` interpreter from
[xxfclib](../../xxfclib/README.md). The supplied adapters connect directly to
[xxdebug](../../xxdebug/README.md) or [xxemul](../../xxemul/README.md). Scripts inspect
a target file, control execution and save raw or rebuilt PE/ELF/MZ dumps.

## Layout

```text
include/xxdebugscript/xxdebugscript.h         script lifecycle and execution
include/xxdebugscript/xxdebugscript_target.h  common target structs and operations
include/xxdebugscript/xxdebugscript_xxdebug.h xxdebug adapter
include/xxdebugscript/xxdebugscript_xxemul.h  direct xxemul adapter
src/xxdebugscript.c                          interpreter bindings and driver
src/xxdebugscript_xxdebug.c                  xxdebug adapter implementation
src/xxdebugscript_xxemul.c                   direct xxemul implementation
tools/xxdebugscript_cli.c                    xxdebug-script console
tests/test_target.c                         common contract and adapter parity
tests/test_script.c                         scripting integration tests
debugscripts/                              debugger scripts and unpack examples
debugscripts/PE/packer_UPX_win.ds                           common i386/AMD64/ARM32/ARM64 Windows UPX sample
debugscripts/ELF/packer_UPX_linux.ds                         static x86/ARM/MIPS Linux UPX sample
debugscripts/ELF/packer_UPX_linux_so.ds                      x86/ARM/ARM64/MIPS Linux shared-library UPX sample
debugscripts/ELF/packer_UPX_freebsd.ds                       native FreeBSD i386 ELF UPX sample
debugscripts/MSDOS/packer_UPX_msdos.ds                         MS-DOS MZ UPX with segment relocation recovery
debugscripts/COM/packer_UPX_com.ds                           MS-DOS COM UPX with exact raw output
samples/make_upx_dos_fixtures.py              owned 16-bit DOS fixture generator
samples/make_upx_linux_arch_fixtures.py       owned ARM/MIPS ELF fixture generator
tests/upx_linux_arch_roundtrip.py            ARM/MIPS ELF reconstruction proof
../xxdebug/tests/fixtures/bin/               shared target fixtures
../xxdebug/ ../xxemul/ ../xxfclib/            sibling dependencies
```

## Build and test

From this library's source directory, keep the build outside the synced
source tree:

```sh
cmake -S . -B /home/hors/ownCloud_build/xxdebugscript/build
cmake --build /home/hors/ownCloud_build/xxdebugscript/build --parallel
ctest --test-dir /home/hors/ownCloud_build/xxdebugscript/build --output-on-failure
```

CMake options:

- `XXDEBUGSCRIPT_WITH_XXDEBUG`: include the xxdebug adapter; default ON.
- `XXDEBUGSCRIPT_WITH_XXEMUL`: include the direct xxemul adapter; default ON.
- `XXDEBUGSCRIPT_BUILD_TOOLS`: build the `xxdebug-script` console.
- `XXDEBUGSCRIPT_BUILD_TESTS`: build and register the scripting tests.
- `XXDEBUGSCRIPT_INSTALL`: enable installation rules for this library.
- `BUILD_SHARED_LIBS`: build a shared library instead of the default static
  library. Dependencies added by this project remain static.
- `XXDEBUGSCRIPT_XXDEBUG_SOURCE_DIR`, `XXDEBUGSCRIPT_XXEMUL_SOURCE_DIR`, and
  `XXDEBUGSCRIPT_XXFCLIB_SOURCE_DIR`: override the sibling dependency checkouts.
- `XXDEBUGSCRIPT_FIXTURE_DIR`: override the shared test fixtures, which default
  to `../xxdebug/tests/fixtures/bin`.
- `XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE`: UPX 5.2.1 or newer for the combined
  Windows ARM32/ARM64 test. Older UPX versions cannot pack Windows ARM64.
- `XXDEBUGSCRIPT_FREEBSD_UPX_EXECUTABLE`: optional native FreeBSD fixture
  producer. UPX 3.94 is validated; tested newer releases fail in their BSD
  packer. Set this path to enable the FreeBSD roundtrip test.

Existing dependency targets are reused in a parent CMake project. Otherwise
the required checkouts are added. Disable `XXDEBUGSCRIPT_WITH_XXDEBUG` for a
direct emulator build without xxdebug. Disable both adapters and
`XXDEBUGSCRIPT_BUILD_TOOLS` for a library used only with custom targets; the
common interface has no xxdebug or xxemul types.

The tools, tests and installation rules default to enabled for a standalone
build and disabled when added by a parent project. Tests also require
`BUILD_TESTING`. The target-contract suite runs with whichever adapters are
enabled. The full integration suite additionally uses the xxdebug emulator
backend (`XXDEBUG_WITH_EMUL`) as an independent verifier; when both adapters
are enabled, the scripts run once through each adapter. Generated dumps use
test working directories in the build tree. Installation includes this
library, its headers and optional console; install enabled dependencies
separately when using the installed files.

## C interface and ownership

Link the canonical CMake target `xxdebugscript::xxdebugscript`. The core
headers are `<xxdebugscript/xxdebugscript.h>` and
`<xxdebugscript/xxdebugscript_target.h>`. Include the appropriate adapter
header to use its convenience constructor or descriptor initializer.
The `xxdebug_script_*` C API prefix and `xxdebug-script` executable name
are retained.

```cmake
target_link_libraries(my_application PRIVATE xxdebugscript::xxdebugscript)
```

| Target | Adapter header | Constructor | Engine ownership |
| --- | --- | --- | --- |
| Custom engine | `xxdebugscript.h` | `xxdebug_script_new_target(&target, path)` | Script owns the target context if `destroy` is supplied. |
| xxdebug | `xxdebugscript_xxdebug.h` | `xxdebug_script_new(debugger, path)` | Caller owns the debugger. |
| New direct emulator | `xxdebugscript_xxemul.h` | `xxdebug_script_new_emul(NULL, path)` | Adapter loads and owns the emulator. |
| Loaded direct emulator | `xxdebugscript_xxemul.h` | `xxdebug_script_new_emul(emulator, path)` | Caller owns the emulator. |

For direct emulator execution:

```c
#include <xxdebugscript/xxdebugscript_xxemul.h>

xxdebug_script *script = xxdebug_script_new_emul(NULL, target_path);
if (script) {
    const char *error = NULL;
    int ok = xxdebug_script_run_file(script, script_path, &error);
    /* Inspect ok, error and xxdebug_script_exit_code(script) here. */
    xxdebug_script_free(script);
}
```

A caller-provided xxdebug object must be ready for launch and remain alive
until its script is freed. A caller-provided emulator must already contain
the target image, stopped at its entry before `xxemul_start_process`.
The direct adapter starts the guest process services and temporarily takes
over the emulator's output/memory hooks and debug-trap handling. It clears
those hooks and traps on destruction, preserves unrelated registers on
scalar writes, and leaves a borrowed emulator alive. Do not use an engine
concurrently with its script. Exec successors created during emulation are
owned by the adapter even when the original emulator is borrowed.

Both adapters also initialize the same `xxdebugscript_target` descriptor:

```c
xxdebugscript_target target = {0};
if (xxdebugscript_target_from_xxemul(&target, NULL) == XXDEBUGSCRIPT_OK) {
    xxdebug_script *script = xxdebug_script_new_target(&target, target_path);
    if (script) {
        /* Run the script here; construction transferred the target context. */
        xxdebug_script_free(script);
    } else {
        xxdebugscript_target_dispose(&target);
    }
}
```

`xxdebugscript_target_from_xxdebug(&target, debugger)` wraps a borrowed
debugger. `xxdebugscript_target_from_xxemul(&target, emulator)` wraps a borrowed
emulator, or prepares an owned emulator when passed NULL. Successful generic
construction copies the descriptor and transfers ownership of its context;
do not dispose or reuse the original descriptor afterward. Failed
construction leaves ownership with the caller, who can call
`xxdebugscript_target_dispose`. A custom adapter supplies a static operation
table and a context. Its `destroy` operation is optional; all required
operations and the ABI version are documented in `xxdebugscript_target.h`.

Call `xxdebug_script_set_launch` before execution to choose the common
`XXDEBUGSCRIPT_FORMAT_*` format and `XXDEBUGSCRIPT_LAUNCH_*` flags, arguments
and working directory. `xxdebug_script_run` accepts source text or precompiled
`xx_js` bytecode; `xxdebug_script_run_file` reads a script from disk. Both call
`init()` and drive the target if it requests `DEBUGGER.create`.

`xxdebug_script_set_image_base(script, address)` requests a PE load address
or the first COM program/MZ module byte for either emulator adapter. DOS
addresses are paragraph aligned in conventional RAM; the PSP segment is
`(address >> 4) - 0x10`. Zero selects the PE preferred address or DOS default
`0x8240` (PSP `0x0814`). DOS `DEBUGGER.imageBase()` remains zero because its
mapped region is flat physical memory. This supports testing restored
relocations; native debugger adapters reject overrides.
The common target ABI is 6 and the xxdebug backend ABI is 6. Target ABI 6
adds optional loaded-guest export lookup for API breakpoints/hooks. Target ABI 5
widens HI/LO to 64 bits for MIPS64; ABI 4 added DOS x86 segments. Backend
ABI 6 adds separate MIPS64 register callbacks. Recompile
applications and custom backends against these updated operation tables and
register structures. MIPS32 targets expose 32 general registers, PC, HI and
LO; modes distinguish little endian (`0x201`) from big endian (`0x202`).
The adapters use `xxdebug_get_mips_regs` / `xxdebug_set_mips_regs` or
`xxemul_get_mips_state` / `xxemul_set_mips_state` to transfer this state.
MIPS64 n64 LE (`0x203`) and BE (`0x204`) use separate 64-bit emulator/debugger
register APIs. Script register aliases follow n64 (`a0..a7`, `t0..t3` at
R12..R15); numeric R0..R31 aliases remain available. `pointerSize()` returns
8. Script numbers retain the existing JavaScript integer precision limit.


## Script metadata

The supplied scripts expose two no-argument metadata functions:

```js
function getScriptInfo() {
    return {name: "Example PE unpacker", version: "1.0.0"};
}
function getDescription() {
    return "Executes a supported Windows unpacking stub and saves a rebuilt PE.";
}
```

`getScriptInfo()` returns an object with string fields `name` and `version`;
the supplied scripts use version `"1.0.0"` to identify the script implementation.
`getDescription()` returns a
human-readable description string. These are regular functions callable
within the script's JavaScript environment, intended for future host catalogs.
The execution driver calls `getDefaultOptions()` and `init()` as described below.

## Script options

A script's `getDefaultOptions()` returns one semicolon-separated string. The
runtime calls `getDefaultOptions()` after evaluating the script's top-level
code and before `init()`. Caller options override defaults by name:

```js
function getDefaultOptions() {
    return 'OUTFILE="unpacked.exe"; ADD_RELOCS=true;';
}
function init() {
    var output = DEBUGGER.getOption("OUTFILE");       // string
    var addRelocs = DEBUGGER.getOption("ADD_RELOCS"); // boolean
    DEBUGGER.log(output + ": relocations=" + addRelocs);
}
```

`DEBUGGER.getOption(name)` returns a boolean, number or string; absent names
return `undefined`. Names are case-sensitive ASCII identifiers. Unquoted
`true`/`false` are booleans; decimal, exponent and hexadecimal values are
numbers; other values are strings. Numbers must be finite and within
`±9007199254740991`. Quote a numeric-looking value to keep it a string.
Single- or double-quoted strings can contain semicolons and support `\\`,
`\'`, `\"`, `\n`, `\r` and `\t` escapes. Duplicate names use their last
assignment. Empty assignments produce empty strings. Invalid syntax or
numbers fail parsing.

Before execution, call
`xxdebug_script_set_options(script, "ADD_RELOCS=false;OUTFILE=custom.exe", &error)`.
The setter returns 1 on success, replaces the caller's previous option
string, and accepts NULL/empty to clear overrides. Failure returns 0 with a
script-owned error and preserves the previous overrides. It cannot run
during a session. Each defaults/override string is limited to 1 MiB and
1024 distinct names. Scripts without `getDefaultOptions()` remain supported.

The console accepts the same string through `--options`; this requires
`--script`. If repeated, the last `--options` string replaces the earlier
one. The [sample guide](samples/README.md) lists the options each supplied
script consumes.

## Primary DLL targets

Both emulator adapters accept PE32/x86 and PE32+/x64 DLLs as the main target.
No extra DLL launch flag or host executable is required: the PE header selects
DLL initialization, including TLS callbacks and the three DllMain arguments.
A successful load completes with code zero and leaves the image mapped for
analysis; initialization failure reports code 1114.

Use a DLL output name explicitly when unpacking:

```sh
xxdebug-script --emul --capture --script debugscripts/PE/packer_UPX_win.ds \
  --options 'OUTFILE="unpacked.dll";ADD_RELOCS=true;' packed.dll
```

Replace `--emul` with `--debug-emul` to use the xxdebug emulator backend.
Supported UPX DLL layouts restore the original TLS directory and capture the
image before application TLS callbacks modify its globals. Rebuilt output
retains the DLL flag, exports, TLS data and available complete relocations.

DLLs with no entrypoint expose entry address zero. For an image whose DLL flag
and current header both indicate no entrypoint, `dumpAndRebuildAsPE(0)` preserves
that state. Ordinary entrypoint bounds checks still apply to other images.
Reconstruction preserves initialized section bytes through the larger of
VirtualSize and SizeOfRawData, including export/TLS data in raw tails.

## Scripting (DEBUGGER / DUMPER)

A JavaScript-like scripting layer drives a debug session, mirroring how
xxfclib's `die_engine` drives a signature scan: `die_engine` starts from a
script's `detect()`, this starts from a script's `init()`. It reuses
xxfclib's embedded interpreter (`xx_js`) and lives in this separate library
(`src/xxdebugscript.c`, header `include/xxdebugscript/xxdebugscript.h`).
The script driver uses the common target operations; optional adapters
connect the engine. The debugger core remains in the sibling `xxdebug`
library, and xxfclib stays free of debugger concepts.

The file under debug is exposed as `PE` / `Binary` (the inspection
predicates a debugger script needs), and three classes are added:

- **DEBUGGER** — `create(cb)`, `setEntryPointBreakpoint(cb[,count])`,
  `setBreakpoint(addr,cb[,count])`, `setBreakpointOnce`, `setHardwareBreakpoint`,
  `setWriteWatch(addr,size,cb[,count])`, `setAccessWatch`, `removeBreakpoint`,
  `read/readU8/16/32/64`, `writeU8/16/32/64`, `reg/setReg`, `ip`, `imageBase`,
  `symbolName(address[,qualified])`, `findSignature(sig[,start,size])`, `dump([base,size])`,
  `dumpAndRebuildAsPE([oep[, storageBase[, outputImageBase]]])`,
  `dumpAndRebuildAsELF([headerAddress[,expectedOep]])`,
  `dumpAndRebuildAsMZ(loadSegment,imageSize,minAlloc,maxAlloc)`, `step`,
  `cont`, `stop`, `onStep`, `onExit`, `getOption`, `log`,
  `resolveApi`, `setApiBreakpoint`, `hookApi`, `removeApiBreakpoint`, `removeApiHook`.
  See [API hooks](samples/README_API_HOOKS.md) for removable, optional
  Windows x86/x64 hooks, including a FindWindow anti-debug example.
  A breakpoint's count is one shot,
  a fixed number of shots, or unlimited (0/omitted).
  `symbolName(address)` and `symbolName(address,false)` return the legacy bare
  name; `symbolName(address,true)` preserves the target's qualified name
  (for example `kernel32.dll!GetProcAddress`). The optional flag must be a
  boolean. Unknown addresses return `null` in either mode. Qualification does
  not change the target's symbol lookup policy or classify code versus data;
  a caller can use `resolveApi(name) == address` to verify export ownership.
- **DUMPER** — a dumped region as raw binary: `size()`, `read(off,width)`,
  `write(off,value,width=1)`, `resize(size)`,
  `copyFrom(source,sourceOffset,destinationOffset,size)`, `peChecksum()`,
  `save(path)`, `isPE()`, `isELF()`,
  `isMZ()`. Returned by `Binary.copy()`, `DEBUGGER.dump` /
  `DEBUGGER.read` and the ELF/MZ rebuild helpers.
- **DUMPER_PE** — a dump rebuilt into a loadable PE, returned by
  `DEBUGGER.dumpAndRebuildAsPE`; `save(path)` writes the executable.

`Binary.copy()` creates an independent owned buffer for static transformations.
`DUMPER.write` writes a little-endian integer with width 1–8; `resize` preserves
existing bytes and zero-fills growth. Both return false for invalid arguments
or allocation failure. File buffers are bounded to `0x10000000` bytes; numeric
arguments must be finite, exact nonnegative JavaScript integers and write
values must fit the requested width. Write arbitrary 64-bit patterns as two
32-bit words. `copyFrom` copies between existing buffer ranges, including
overlapping ranges in the same buffer, and returns false for invalid ranges.
`peChecksum()` computes the Windows PE checksum with the stored checksum
field excluded and returns null for unsupported headers.
An `init()` function can transform/save a buffer without calling
`DEBUGGER.create`, so no target process is started.

`DUMPER.decompressLzma(maxOutput)` decodes a known-size LZMA-Alone buffer
into a new owned buffer or returns null. The declared output must be nonzero
and within the caller's bound, at most `0x10000000`; dictionaries are capped
at `0x1000000`. A stream with a known size may omit its end marker and retain
encoder padding. Unknown sizes are rejected. The input buffer is preserved.
The [GitHub .NET guide](samples/README_DOTNET_GITHUB.md) lists the tested
producer profiles and the source catalogue, with untested entries marked.
The [native DotNet API](samples/README_DOTNET_API.md) supplies shared metadata,
table/heap, CIL and user-string rebuilding operations to all eight .NET scripts.
The [historical-version guide](samples/README_DOTNET_VERSIONS.md) lists additional
producer versions and explains the opt-in tests over retained private fixtures.

The [Obfuscar .NET sample](samples/README_DOTNET.md) uses these generic APIs to
reverse the tested Obfuscar string-hiding profiles in a `.ds` script, retaining
2.2.50 as the fixture generator's default version.
The script parses metadata, decodes strings and restores CIL `ldstr` instructions;
it does not invoke a CLR deobfuscation helper or execute the input assembly.
The current Windows DebugAPI backend operates on native machine code; managed
CLR debugging through `ICorDebug` is a separate backend capability.

`PE.getMachine()` returns the file's COFF machine field. The common Windows
UPX sample uses it to select the matching architecture's stub logic.

`DEBUGGER.onExit(callback)` installs a no-argument callback for a natural
guest exit. `DEBUGGER.exitCode()` returns the guest exit status once it is
available and `undefined` before then. The callback can throw when a required
result was not produced. An explicit `DEBUGGER.stop()` or adapter termination
does not dispatch this callback.

`DEBUGGER.key(ascii)` queues one BIOS keyboard byte for a running DOS guest
through the direct xxemul adapter. It returns whether the key was queued.

For complete relocation recovery, call `clearRelocations()`, collect each
`addRelocation(rva, type)`, then call `setRelocationsComplete()`.

`relocationCount()` reports the collected count. Supported PE types are
HIGH (1), LOW (2), HIGHLOW (3), and DIR64 (10). Rebuilding serializes the
explicit list into fresh, aligned PE relocation blocks, replacing the
packer stub's table. Incomplete collections cause rebuilding to fail.
`ADD_RELOCS=false` disables relocation-table emission, so an explicit
collection is not required in that mode.

When the unpacker exposes an independently validated original import table,
use `clearImports()`, collect `addImport(iatRva, module, symbol)`, and finish
with `setImportsComplete()`. The last call returns the selected slot count.
`module` is an ASCII DLL basename, matched without case; `symbol` is the exact
case-sensitive name or a decimal `#ordinal` from `#0` to `#65535`. The list is
limited to `0x400` entries. It belongs to this script instance and uses RVAs
relative to the image selected by `dumpAndRebuildAsPE`.

Reconstruction validates each selected slot against its final live pointer
and the exact requested export, including supported bounded x86 jump thunks
and legitimate export forwarding. Slots must be four-byte aligned, fit their
pointer width, have unique serialized section ownership and avoid headers
and overlaps. Invalid/incomplete lists and unresolved or mismatched selectors
fail reconstruction; no pointer-scan fallback occurs after `clearImports()`.
A completed empty list emits an empty import directory. A new `clearImports()`
starts collection again; additions after completion are rejected.

If an independently validated original table supplies the selectors while a
protector has redirected the live IAT to custom code, explicitly opt in per
slot with `addImportFromMetadata(iatRva, module, symbol)`. It shares the same
`clearImports`/`setImportsComplete` lifecycle, selector validation, limits and
section/header/padding bounds. The requested export must exist and its exact
canonical qualified identity must resolve back to that address; legitimate
export forwarders are supported. The current slot may be unbound or point to
a different function. This method does not establish that function's
equivalence to the original API. The library cannot prove provenance or
completeness of the supplied original metadata; that remains the script's
responsibility. Ordinary `addImport` keeps its live-export checks unchanged.
The two collection methods may be mixed, with each slot retaining its own
validation mode. Both leave the guest and serialized reached IAT bytes
untouched; the rebuilt INT lets a fresh PE loader bind the original selectors.

Only the supplied slots become imports. Other pointer-shaped code, data and
resource constants retain their reached bytes. No guest IAT or header is
written. Scripts remain responsible for establishing the completeness and
provenance of the original table. Without these calls the existing pointer
discovery behavior remains available.
DOS MZ uses SEG16 (16) entries, with an RVA relative to the load module's
first byte. Its helper requires an explicitly complete collection, including
an empty collection for a program without relocations. `reg("cs")`,
`reg("ss")`, `reg("ds")`, `reg("es")`, `reg("fs")` and `reg("gs")` expose x86
segment registers. `reg("ip_offset")` is the CS-relative offset; `ip()` and
the existing `reg("ip")` return the linear instruction address. Segment
writes are supported only in real mode.

`findSignature` scans target memory for a hex byte pattern with nibble
wildcards ("48 8B ?? C3", "488B??C3", "4?"). The driver uses the adapter's
optional signature-search operation, or the common scanner when the adapter
does not supply one. The xxdebug adapter delegates to
`xxdebug_find_signature`, also exposed by the `sig ADDR LEN BYTES...` command
in `xxdebug`.

```js
function init() {
    DEBUGGER.create(onCreate);           // fires once the process exists
}
function onCreate() { DEBUGGER.setEntryPointBreakpoint(onEntry); }
function onEntry() {
    var pe = DEBUGGER.dumpAndRebuildAsPE(DEBUGGER.ip());
    pe.save("unpacked.exe");
    DEBUGGER.stop();
}
```

`dumpAndRebuildAsPE(oep[, storageBase[, outputImageBase]])` reads the stopped
image at `storageBase` (zero/omitted selects the main image). Its `oep` argument
is a memory address and defaults to the current instruction address when omitted;
the output entry RVA is `oep` minus the selected memory base. A zero or omitted
`outputImageBase` uses that same base in the output header; a nonzero value sets
the declared ImageBase. It does not automatically relocate arbitrary payload
bytes. This permits rebuilding a child
PE stored in a parent's heap while retaining the base for which its absolute
pointers were prepared. The [Windows packer guide](samples/README_WINDOWS_PACKERS.md)
describes mPACK's child capture and the other family-specific scripts.

The helper takes section bytes from memory (so packed sections come out
unpacked) and reconstructs the import table — a dumped packer image has a
bound IAT with no matching descriptors, so it scans the image for runs of
pointers the debugger can name, then writes fresh import descriptors, INT and
hint/name tables into a grown final section. The result loads and runs under
the emulator for the supported import patterns. Without an explicit
relocation list, rebuilding preserves the relocation table available in
memory; that table may belong to the packer stub. Use the complete
[Windows UPX sample](samples/README.md) to recover original UPX fixups.

The PE helper consumes boolean `ADD_RELOCS` (default true) and `ADD_OVERLAY`
(default false). Disabling relocations clears the relocation directory,
marks `RELOCS_STRIPPED` and clears `DYNAMIC_BASE`/`HIGH_ENTROPY_VA`; test that
output at its declared image base. Enabling overlays appends the exact
packed-input bytes after its final section raw range to the rebuilt file.
It validates input raw ranges and limits the total output to 512 MiB.
Rebuilding always clears the security directory: rewriting a PE invalidates
its Authenticode signature and certificate file offset, even when its
certificate bytes are retained as part of the overlay.

`dumpAndRebuildAsELF([headerAddress[, expectedOep]])` rebuilds mapped static
`ET_EXEC` images: i386, AMD64, ARM32 EABI/A32 and ARM64 in little endian,
and MIPS32 o32 in either byte order. FreeBSD i386 uses the same helper with
an explicit restored-header address; OSABI and ABI version are preserved.
Its defaults are the main image
header and current instruction address. It requires matching restored and
stopped entry points, preserves file-backed `PT_LOAD` ranges and BSS through
the original program headers, preserves `e_flags` and ELF data encoding, and
clears section-table references whose bytes may be unmapped. Reserved ELF
identification padding at bytes 9–15 is
zeroed; OSABI and ABI version at bytes 7–8 are preserved.

For entryless i386/AMD64, ARM/Thumb, ARM64, MIPS32 o32 and MIPS64 n64 `ET_DYN` libraries, use
`dumpAndRebuildAsELF(runtimeHeader, 0)` before original constructors execute.
This bounded profile preserves link-time program addresses and dynamic/export
metadata, infers the actual load bias, and reverses supported relative
relocations so a fresh load at another address remains valid. It requires a
SysV dynamic hash and symbol-zero NONE/RELATIVE fixups, and rejects dependencies,
imports, TLS, IFUNC, PIE and interpreter-based programs. MIPS supports both
byte orders, R_MIPS_REL32 and bounded implicit GOT rollback. The n64 profile
handles 8-byte GOT entries, R_MIPS_64 and the REL32+64 relocation chain; the other
shared-image profiles use little endian. See the
[shared-library guide](samples/README_LINUX_SO.md).
The result is a `DUMPER` whose `isELF()` returns true. New files saved through
`save` need `chmod +x` before native Linux execution. The
[Linux sample](samples/README_LINUX.md) shows the complete workflow.

`dumpAndRebuildAsMZ(loadSegment,imageSize,minAlloc,maxAlloc)` rebuilds a DOS
MZ at its stopped original entry. It reads the complete load module,
subtracts the load segment from each SEG16 word, emits a fresh normalized
relocation table, and restores relative CS:IP and SS:SP from the real-mode
registers. It validates entry, stack, allocation and relocation bounds.
Boolean `ADD_OVERLAY` (default false) appends the exact input tail after its
declared MZ size. `ADD_RELOCS` does not disable MZ relocations. Header padding
and relocation aliases can change; the original module bytes and relocation
sites are preserved. See the [DOS guide](samples/README_DOS.md).

## Console: xxdebug-script

```
xxdebug-script [--emul|--debug-emul|--native] [--format F] [--capture] [--image-base ADDRESS] [--options 'NAME=value; ...'] --script FILE TARGET [args]
xxdebug-script [--emul|--debug-emul|--native] [--format F] [--image-base ADDRESS] TARGET [args]
```

`--emul` uses the direct xxemul adapter when enabled (MS-DOS/PE/ELF on any
host), with the xxdebug emulator backend as a fallback in builds without the
direct adapter. `--debug-emul` uses xxdebug with its emulator backend.
`--native` uses the host debugger through the xxdebug adapter. With `--script` the session is driven by
the script's `init()`; without it the target runs to exit with its events
printed.

Without a script, an input wait is printed as `[input required] address=0x...`
and the CLI returns status 2. This is a stopped observation, not a guest exit;
the CLI does not call the guest's exit service. A Windows emulator host can
post ordinary window input while stopped through
`xxdebug_windows_post_message` or `xxemul_post_window_message`. These APIs
require a window owned by the current guest thread and preserve caller CPU
state while retaining the queued-message effect.

### Windows UPX sample

Use [debugscripts/PE/packer_UPX_win.ds](../debugscripts/PE/packer_UPX_win.ds) for retained UPX relocation
recovery across i386, AMD64, ARM32 WinCE and ARM64 Windows. One script
dispatches from the PE machine field. It breaks before the matching UPX
relocation stream is consumed, records the original HIGHLOW/DIR64 (and
optional HIGH/LOW) sites, then runs to the original entry point and writes
a fresh relocation table. Unsupported layouts fail before saving.
The older `debugscripts/PE32` and `PE64` examples exercise basic unpacking;
they do not collect the original relocation stream.

```sh
# Run from an external scratch directory; output is unpacked.exe there.
xxdebug-script --debug-emul --script /path/to/xxdebugscript/debugscripts/PE/packer_UPX_win.ds packed.exe
# Override the output path and retain the packed input's overlay.
xxdebug-script --debug-emul --options 'OUTFILE="with overlay.exe";ADD_OVERLAY=true' --script /path/to/xxdebugscript/debugscripts/PE/packer_UPX_win.ds packed.exe
# Second step: load the rebuilt file in a fresh debugger session.
xxdebug-script --debug-emul unpacked.exe
# Force a PE load address to exercise restored relocations.
xxdebug-script --debug-emul --image-base 0x500000 unpacked.exe
```

[Sample documentation](samples/README.md) describes all four architecture
families, supported UPX versions and import reconstruction limits. The two
roundtrip test drivers use this same script for sixteen unpack cases across
four architectures, both adapters and two load addresses. They compare
every original relocation with the rebuilt table, then execute rebuilt
images in fresh xxdebug sessions at three addresses. Negative controls
remove consumed fixups and must fail rebased execution.

The [ARM guide](samples/README_ARM.md) describes the WinCE ARM32 and Windows
ARM64 fixtures. The emulator bridge supports AAPCS32/AAPCS64 Windows calls,
and the debugger exposes ARM32 registers through `xxdebug_get_arm32_regs`
and `xxdebug_set_arm32_regs`. Complete Thumb-stub unpacking remains
unsupported; native ARM Windows host execution is not validated.

### Linux UPX sample

For i386/AMD64, ARM/Thumb, ARM64 and little/big-endian MIPS32 Linux shared libraries, use
[debugscripts/ELF/packer_UPX_linux_so.ds](../debugscripts/ELF/packer_UPX_linux_so.ds) and the
[shared-library guide](samples/README_LINUX_SO.md). Both emulator adapters
accept supported `.so` files as the main image, schedule their initializers,
and retain their exports after initialization.

Use [debugscripts/ELF/packer_UPX_linux.ds](../debugscripts/ELF/packer_UPX_linux.ds) for static ELF32 i386,
ARM32 EABI/A32 and MIPS32 o32, or ELF64 AMD64 and ARM64. MIPS32 supports
little and big endian; the other architectures use little endian. The
script reads metadata in the file's byte order, watches UPX restore
`e_entry`, then waits for execution to reach the original entry before
rebuilding the ELF.

```sh
# Run from an external scratch directory; output is unpacked.elf there.
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/ELF/packer_UPX_linux.ds packed.elf
xxdebug-script --debug-emul unpacked.elf
# On a compatible Linux host:
chmod +x unpacked.elf
./unpacked.elf
```

The [Linux guide](samples/README_LINUX.md) describes the supported UPX
layouts and ELF limits. The x86 runner covers eight unpack cases. The
ARM/MIPS runner adds sixteen: four architecture/byte-order combinations,
NRV2E/LZMA and both execution adapters. Both compare restored entries,
program headers and file-backed bytes, then verify registers, zero BSS,
a guest BSS write, stdout and exit status in fresh debugger sessions.
Native Linux host execution is verified separately for the generated x86
fixtures. ARM/MIPS qemu-user execution is optional and reported as skipped
when those tools are unavailable; no native ARM/MIPS host result is claimed.

### FreeBSD UPX sample

Use [debugscripts/ELF/packer_UPX_freebsd.ds](../debugscripts/ELF/packer_UPX_freebsd.ds) for native FreeBSD i386
static ELF with OSABI 9. It follows UPX's unfolded BSD loader, discovers the
original header and entry from its restored state, and saves `unpacked.elf`
at the original entry. This layout can restore the image at a different
address from the packed image.

```sh
# Run from an external scratch directory.
xxdebug-script --debug-emul --script /path/to/xxdebugscript/debugscripts/ELF/packer_UPX_freebsd.ds packed.elf
xxdebug-script --debug-emul unpacked.elf
```

The [FreeBSD guide](samples/README_FREEBSD.md) covers the native syscall ABI,
the UPX 3.94 producer required for the tested fixtures, options and fresh
debugger validation. FreeBSD AMD64, dynamic executables and legacy ELF
branding are outside this sample's scope.

### MS-DOS UPX samples

Use [debugscripts/MSDOS/packer_UPX_msdos.ds](../debugscripts/MSDOS/packer_UPX_msdos.ds) for MZ EXE and
[debugscripts/COM/packer_UPX_com.ds](../debugscripts/COM/packer_UPX_com.ds) for COM. Both execute UPX's real
decoder and stop at the original entry. The MZ script captures its complete
segment relocation stream before the loader changes the words; the COM
script lets the real call/jump filter finish and saves exactly the original
program length, excluding the PSP.

```sh
# Run from an external scratch directory.
xxdebug-script --debug-emul --script /path/to/xxdebugscript/debugscripts/MSDOS/packer_UPX_msdos.ds packed.exe
xxdebug-script --debug-emul unpacked.exe
xxdebug-script --debug-emul --image-base 0x18000 unpacked.exe
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/COM/packer_UPX_com.ds packed.com
xxdebug-script --debug-emul unpacked.com
```

The [DOS guide](samples/README_DOS.md) describes the supported UPX layouts,
options, fixture generation and tests. The DOS roundtrip runner compares the
complete original bytes and relocation sites, executes rebuilt files in
fresh debugger sessions at multiple load addresses, and removes consumed
MZ fixups as negative controls.

### UPX signatures for the DOS and ELF formats

UPX also packs MS-DOS and ELF programs, and the emulator runs those packed
images directly - it tolerates the page-rounded first `PT_LOAD` a UPX ELF
names past end-of-file, executes the stub's `mmap`/decompress dance, and
reaches the original entry point. Each format's stub is recognised by the
byte pattern at its entry point:

| Format | UPX format   | Entry-point signature |
|--------|--------------|-----------------------|
| COM    | `dos/com`    | `81 FC ?? ?? 77 02 CD 20` (`cmp sp,imm; ja; int 0x20`) |
| MZ     | `dos/exe`    | `B9 ?? ?? BE ?? ?? 89 F7 1E A9 ?? ?? 8C C8` |
| ELF32  | `linux/i386` | `50 E8 ?? ?? ?? ?? 60 8B 74 24 24 8B 7C 24 2C 83 CD FF` |
| ELF64  | `linux/amd64`| `50 52 E8 ?? ?? ?? ?? 55 53 51 52 48 01 FE 56` |

The `test_UPX_*.ds` scripts in `debugscripts/COM`, `debugscripts/MSDOS`,
and `debugscripts/ELF` confirm the
signature with `findSignature` at the entry point, then let the in-memory
decompressor run to the original program. These older examples observe
execution without reconstructing a file; the scripts in `debugscripts/` add file
rebuilding for these formats. `tests/test_script.c` checks,
for each format, that the signature is present in the packed fixture, that a
bogus signature is not, and that the unpack script runs the packed image
through to `hello from <fmt>` / exit 7.
`../xxdebug/tests/fixtures/build_fixtures.sh` builds the DOS samples large
enough to pack and produces the `test_com_upx.com`,
`test_mz_upx.exe`, `test_elf32_upx` and `test_elf64_upx` fixtures.
