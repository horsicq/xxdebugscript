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
- `XXDEBUGSCRIPT_BUILD_FUZZERS` enables the Clang ASan/UBSan libFuzzer targets;
  see [fuzz/README.md](fuzz/README.md) for campaigns, limits, and reproducers.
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

`DEBUGGER.setWindowsDep("off")` in `init()` lets an emulated Windows program
run code from its data pages, `"on"` forbids it, and `"auto"` keeps the
`--windows-dep` option, by default what Windows does for that program. A real
process ignores the setting.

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

Family-specific unpackers keep `ADD_OVERLAY=false` by default, so their outputs
remain compact; generic capture helpers that request complete trailing data use
`ADD_OVERLAY=true`. `OVERLAY_SKIP` and `OVERLAY_LIMIT` select a required range
relative to the first byte after all valid input raw sections. Both are exact
integers bounded by 512 MiB. Skip defaults to zero. Limit defaults to `-1` for
all remaining bytes, accepts zero for an empty selection, and otherwise retains
exactly the requested count. A nondefault range requires `ADD_OVERLAY=true`.
A skip or skip-plus-limit beyond the available tail fails without output.
Explicit ranges also fail when input raw ranges are malformed or absent;
complete-overlay capture retains its optional behavior and drops such a tail.
The reconstructed image plus selected range must fit the 512 MiB output ceiling.

Import slots, descriptor/module runs and thunk chains use checked dynamic storage.
`IMPORT_SLOT_LIMIT` defaults to 65,536 slots (maximum 131,072),
`IMPORT_MODULE_LIMIT` defaults to 4,096 runs (maximum 16,384), and
`IMPORT_THUNK_HOP_LIMIT` defaults to 32 transfers (maximum 64). The limits apply
to explicit imports, restored ordinary and delay-load directories, and pointer
discovery. Exhausting one
fails the rebuild without output and reports the module and IAT/descriptor RVA;
malformed restored entries retain their existing fallback behavior. Thunk
following remains cycle-bounded and architecture-specific. In addition to the
existing transfer forms, AMD64 accepts `movabs rax,imm64; jmp rax` only when the
terminal resolves to the same exact qualified export.

Rebuilding always clears the Authenticode directory. Retained certificate bytes
are only payload data, not a valid signature for the rewritten file. Public
Kkrunchy overlay tests append a synthetic payload and exercise selection and the
compact default through both `--emul` and `--debug-emul`; they do not establish
runtime overlay dependencies for unavailable private family corpora.

Malformed or unsupported machine-specific directories fail the rebuild without
a partial output. Dynamically registered in-memory function tables that are not
represented by the image directories are not claimed to be serializable.

VMProtect has no validated automatic DIE route. The explicit
`external-evidence-v1` script is a bounded outer-unpack profile only; preserved
virtualized code is not devirtualized and every candidate still needs fresh-load
behavioral validation. See [VMProtect bounded dump research](docs/vmprotect-research.md)
for the current support status and evidence requirements.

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

`DEBUGGER.setInstructionLimit(limit)` sets a hard guest-instruction budget
before launch. `limit` must be a nonnegative safe integer; zero disables the
budget. Both emulated adapters stop before executing another instruction when
the count reaches the limit and report `guest instruction limit reached`.
Native debugger backends return unsupported. Scripts can check the
`instruction_limit` capability before selecting a route that requires this
bound. The C debugger API provides the corresponding
`xxdebug_set_instruction_limit` operation.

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

## Packer corpus runner

`tools/pack_corpus_runner.py` runs unpacker scripts over an external corpus,
keeps an append-only JSON Lines result history, and writes a machine-readable
summary. It contains no host-specific paths.

```sh
python tools/pack_corpus_runner.py \
  --corpus /path/to/corpus --database /path/to/corpus.csv \
  --emulator /path/to/xxdebug-script \
  --results out/results.jsonl --logs out/logs --summary out/summary.json \
  --timeout 180 --family-timeout kkrunchy=600
```

Without `--database`, `--script` selects one script (relative to
`--script-dir`, default `../debugscripts/PE` from the tool) and `--pattern`
selects corpus files recursively. CSV, TSV and JSON databases are accepted.
Rows need an input path (`input`, `path`, `file`, `rel`, or `relative_path`)
and a script (`script`, or the `--script` default), plus optional `family`,
`options`, `adapter` (`--emul` or `--debug-emul`) and `reference` columns.
Database input paths are relative to `--corpus`; script paths are relative to
`--script-dir`. The optional `reference` names an unpacked PE for exact
comparison of machine, image base, entry RVA, subsystem and the first 16 entry
bytes.

For each unique payload SHA-256, script contents, options, adapter and
reference, one representative is run. Its output must pass independent PE
checks before the result is accepted: `headers`, `sections`, `directories`,
`imports` (descriptor/ILT/IAT/hint-name bounds and termination), `exports`
(address/name tables, ordinal-only exports and forwarders), `delay_imports`
(descriptors, INT/IAT targets and four-byte-aligned AMD64 IAT starts),
`relocations` (block/entry bounds plus DIR64 completeness and alternate-base
metadata), `tls` (directory, raw range and callback array), `debug` (entry and
data ranges), `synthetic` (raw extents beyond virtual size and nonzero raw
padding), optional `reference` comparison and behavior checks.
Each record stores `checks[category]` with `checked`, `ok` and `errors`; the
summary adds `check_summary` counters per category so one passing check cannot
mask another failing check. Duplicate rows then receive a `duplicate` record
with the verified output hash/size; they are never executed independently. If
the representative fails, duplicates are marked `duplicate_unverified` instead
of success. `--verify-command` receives `PACK_CORPUS_INPUT`,
`PACK_CORPUS_OUTPUT`, `PACK_CORPUS_SCRIPT`, `PACK_CORPUS_FAMILY` and
`PACK_CORPUS_REFERENCE`, and supports those placeholders (including
`{reference}`) in the command text.

Every attempt gets its own `--logs/<payload>_<script>_<config>/attempt-N/`
directory containing `stdout.log`, `stderr.log`, `input.*` and `out.exe`.
Interrupted attempts are not overwritten. Resuming reuses verified records
and terminal failed/rejected records unless `--retry-failed` is given; an
input, script or reference content change invalidates the old verified record.
The corpus input and its per-attempt copy are hashed before and after the run
to detect mutation. `--timeout` and repeatable `--family-timeout FAMILY=SECONDS`
limit emulator time; timed-out process trees are terminated.

The summary reports `rows`, `unique_groups`, `exact_matches` (verified plus
verified duplicates), `unique_verified`, `duplicates`, `failures`, `timeouts`,
`check_summary`, per-family counts and each row's latest record. `--limit` leaves unprocessed
rows as `pending`. The exit status is nonzero when any latest row is not
verified or a verified duplicate. The external 8,910-file corpus and its
database are not part of the source checkout; provide them explicitly to
reproduce that report.

## Native PE route and fixture matrix

`native-pe-routes.json` classifies every `debugscripts/PE/*.ds` file as a
native route or an explicit managed, test-utility, or example exclusion. Each
native route records its producer, script and producer-version scope, options,
machine types, EXE/DLL roles, rebuild behavior, positive and negative fixtures,
and supported `--emul` / `--debug-emul` adapters. Empty machine, role, or
producer-version lists mean that the scope is not established; they are not
wildcards. The versioned manifest format is in
[native-pe-routes.schema.json](schemas/native-pe-routes.schema.json). The CI
validator checks script and fixture hashes and rejects an added, removed, or
unclassified PE script.

Generate a complete report without external evidence:

```sh
cmake --build build --target xxdebugscript_native_pe_route_report
```

Installer and self-extractor scripts run only in `CXWindowsEmulator` and leave
files instead of an unpacked PE, so the matrix does not count them as verified.
`tools/installer_corpus_runner.py` runs them on an external corpus described by
`installer-corpus.json` and accepts a sample only when a file of the known
payload appears with the same SHA-256:

```sh
python tools/installer_corpus_runner.py --emulator CXWindowsEmulator.exe --corpus DIR \
    --output tests/fixtures/installer-corpus-results.jsonl
```

The recorded results are checked by `xxdebugscript_installer_corpus_runner`: a
change to one of these scripts requires a new run.

The report is `build/tests/native-pe-route-report.json`. Public CI also runs
`xxdebugscript_native_pe_route_matrix` and
`xxdebugscript_pack_corpus_runner_cli`. The latter executes all four public
kkrunchy fixtures through both emulated adapters and requires every resulting
record to pass the independent corpus checks. `test_native_pe_routes.c` checks
native/managed MPRESS and NsPack selection, clean and unknown detections, and
explicit rejection of unsupported PE64 kkrunchy routing and execution.

For an external corpus, configure all three evidence inputs together and build
the external target:

```sh
cmake -S . -B build \
  -DXXDEBUGSCRIPT_BUILD_TOOLS=ON \
  -DXXDEBUGSCRIPT_BUILD_TESTS=ON \
  -DXXDEBUGSCRIPT_NATIVE_PE_RESULTS=/path/to/results.jsonl \
  -DXXDEBUGSCRIPT_NATIVE_PE_DATABASE=/path/to/corpus.csv \
  -DXXDEBUGSCRIPT_NATIVE_PE_CORPUS=/path/to/corpus
cmake --build build --target xxdebugscript_native_pe_external_report
```

The target writes `build/tests/native-pe-external-report.json`. Set
`XXDEBUGSCRIPT_NATIVE_PE_REQUIRE_ALL=ON` to return failure until every declared
route and adapter is verified. For a selected route, the tool also accepts
`--require-verified PE/script.ds`. The database makes each external fixture
replayable: its current input, script, options, adapter, and optional reference
must match the JSONL record and its hashes. Records for managed routes or wrong
adapters are not attached to native routes.

Coverage is reported as `public_test`, `external_private_corpus`,
`documentation_only`, or `no_replayable_fixture`. A route is `verified` only
when every declared adapter has current, independently `verified` records for
all attached fixtures. A `duplicate` record reuses another execution and never
counts as an independent pass. Failed, stale, missing-fixture, partial, and
unverified routes are non-passing. Each route retains its latest result and its
last valid verified timestamp separately, so a newer failure cannot erase the
history or be mistaken for a pass. `rebuild_backlog` and
`unverified_priority_counts` keep unexercised rebuild routes visible for
fixture work. **A script's presence in the checkout is not verification of
that route.**

## AMD64 non-UPX and DLL evidence

`amd64-dll-coverage.json` tracks all 35 non-UPX native routes whose reviewed
scope includes AMD64. UPX is deliberately excluded from this matrix because its
large corpus share says nothing about independent family coverage. The family
set is checked against `native-pe-routes.json`; adding or removing an AMD64
route requires reviewing both manifests. Empty `configurations` means that no
producer version/options have established coverage, not that every producer is
supported.

The owned, deterministic `tests/fixtures/amd64-dll/owned-features.dll` fixture
contains DllMain, named, ordinal-only and forwarded exports, one TLS callback,
a delay import whose AMD64 IAT starts at four modulo eight, and four DIR64
relocations covering every absolute image pointer. Regenerate it with:

```sh
python tests/fixtures/amd64-dll/build_fixture.py \
  --output tests/fixtures/amd64-dll/owned-features.dll
```

The test suite regenerates and compares the bytes, parses the export and delay
import tables, finds unrelocated absolute pointers, and validates every DIR64
target at an alternate base. The clean report target is:

```sh
cmake --build build --target xxdebugscript_amd64_dll_coverage_report
```

It writes `build/tests/amd64-dll-coverage-report.json`. With no external
artifacts, all 35 families remain `missing_fixture`; the owned fixture is a
structural regression, not evidence that any packer route works.

External JSONL evidence uses schema
`xxdebugscript.amd64_dll_evidence.v1`. Each row binds a reviewed configuration
and adapter to `input`, `output` and `reference` files, with SHA-256 hashes for
each file and the current script. Its `capture`, `structure` and
`fresh_session` objects are evaluated separately. Capture must identify the
owned/reference-licensed producer, exact version and options. Structure is
recomputed from the current output rather than trusted from JSON metadata and
must match the reference layout. DLL rows must demonstrate exports, DllMain,
TLS callbacks and delay imports. Fresh-session evidence must be tied to the
same output hash, use a new process and an alternate image base, and record
those behaviors separately. Stale/missing files, incomplete DIR64 sets,
unreviewed options and same-process checks fail closed.

Configure both external inputs to build the external report; optional strict
mode returns failure while any family remains in the backlog:

```sh
cmake -S . -B build \
  -DXXDEBUGSCRIPT_BUILD_TESTS=ON \
  -DXXDEBUGSCRIPT_AMD64_DLL_EVIDENCE=/path/to/evidence.jsonl \
  -DXXDEBUGSCRIPT_AMD64_DLL_CORPUS=/path/to/artifacts \
  -DXXDEBUGSCRIPT_AMD64_DLL_REQUIRE_ALL=ON
cmake --build build --target xxdebugscript_amd64_dll_external_report
```

Private binaries stay external. The 8,910-file corpus and the non-UPX AMD64
producer artifacts are not included, so this report does not claim their
capture or execution as passing.

## Emulator telemetry

For a direct emulator script run, use a new file separate from the input and
any script output. The CLI refuses to overwrite an existing report.

```text
xxdebug-script --emul --telemetry profile.jsonl --script FILE TARGET
```

The report contains one JSON object per line. Each `stage` starts when the
driver waits for the next event and ends after the script handles it. The
stage number, event and breakpoint ID identify the stop. `instructions` counts
emulator steps attempted. `elapsed_ns` includes the callback time reported in
`callback_ns`. A failed wait has event `error`. Hardware execution breakpoint
hits and watchpoint hits are counted separately.

Read and write counts cover guest data operations through the memory API
during a step, excluding x86 instruction fetches. The corresponding times
include the access checks. `validation_ns` measures the permission or range
check for each checked operation. These timings overlap and should be
compared individually. Timing each access adds overhead when enabled.

Every 1,048,576 steps in a stage, a `progress` line gives cumulative steps,
elapsed time and watchdog state. These lines are partial totals. Use only
`stage` records to sum work. The original loop counter continues across
stages. The report includes its peak, limit and whether it tripped. A limit
of zero keeps the watchdog disabled.

A `rebuild` line measures PE reconstruction. A `save` line measures a successful
dump write, including any size changes made by the script before saving.
Each reports total bytes and the raw and virtual sizes of parsed PE sections.

Telemetry is off by default. C callers can use
`xxdebugscript_target_set_emul_telemetry(target, stream)` before binding a
direct emulator target to a script. Keep the stream open until the target is
destroyed and close it in the caller.

## Windows extraction manifests

The Windows installer and SFX workflows can optionally publish a JSON
inventory and the validated extraction as two separate host artifacts. The following
options control reporting.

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

Run the UI scripts with `CXWindowsEmulator --ui-script`. The three PE
extractors below use `CXWindowsEmulator --script` and the same
`--script-options` format. Their reports identify the producer API as
`DEBUGGER.extractionManifest` and have no selectable components. They
require at least one final file under the fresh guest
directory. Specifying a directory in the manifest does not redirect writes.

- Compaq SoftPaq requires `ACCEPT_LICENSE=true`, all three guest prompts
  and a normal exit with status zero. Specify the expected destination and
  one or more required files.
- Eschalon EPSF uses the guest's `/DUMP` switch. It fixes the destination
  at `C:/Windows/Desktop` and always requires `Dumped.spj`. Leave that
  directory absent in the input. The checkpoint follows a successful
  project write and close.
- VISE QuickTime reports the files staged by the bootstrap. Specify the
  expected staging directory and required files. This checkpoint does
  not establish that the full installation completed.

At a verified checkpoint the report contains `"completion": "checkpoint"`
and `"guestExitCode": null`. A script stop without a checkpoint cannot
publish a report. A normal exit still requires `"guestExitCode": 0`.
Leave all four reporting options at their defaults to disable reporting.

Both host paths must have existing parent directories and must not already
exist. They are rejected when they are inside mounted input roots, also when
a network share or another name leads there. The report
must also be outside `REPORT_OUTPUT_DIR`. Scripts validate the requested guest
destination and required payloads before publishing output. A rejected
password/license path, a nonzero guest exit, a missing required payload, or an
unsafe/colliding path produces no successful report.

The output directory uses the normal Windows snapshot layout (`C/`, `D/`, and
so on). The JSON report contains:

- `files` and `requiredPayloads`: every file that is in the guest directory at
  the end, with its size and hash. `movedFrom` is its first path when the
  file, or a directory above it, was renamed or moved.
- `changes`: the raw journal of file operations, in order.
- `registryChanges`: each registry key and value that differs from the state
  before the run, with the type and the data in hexadecimal. `name` is `null`
  for a key and empty for a default value. Changes made by child processes are
  included. With a saved registry the report starts from its content, and the
  new `Registry.ini` goes to the output directory.
- `selectedComponents` and the script/producer identity.

The report deliberately has no timestamps or
host output path, so equivalent runs can be compared directly. A zero guest
exit alone is not treated as payload verification.

The versioned format is defined by
[extraction-manifest.schema.json](schemas/extraction-manifest.schema.json).
