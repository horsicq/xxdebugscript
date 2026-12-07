# Windows packer samples

These 22 standalone scripts execute recognized Windows packer loaders and rebuild
PE files from stopped guest memory. Choose the script for the input's packer.
They derive capture locations from loader code, metadata and execution state;
they do not select an original entry point from a filename or file hash.

The supplied corpus at `/home/hors/ownCloud/prepare/research/packed/` is read only.
Run from an external directory such as `~/rea-work/xxdebugscript_WinPackers/`.
`DUMPER.save` writes to the host filesystem; keep packed copies, rebuilt
executables and execution logs outside the synced research and source folders.

## Scripts and capture methods

Unless marked otherwise, these samples require i386 PE32. MPress also accepts
AMD64 PE32+. The recognized layouts below describe the implemented locators;
they are not a promise that every version or every file produced by a family is
supported. The separate [Windows UPX sample](README.md#windows-pe) covers UPX.

| Script | Recognized capture method |
| --- | --- |
| [packer_AHpacker_win.ds](../../debugscripts/PE/packer_AHpacker_win.ds) | Outer PUSHAD frame; require complete register restoration, then follow the bounded final transfer into the payload. Handles deferred TLS startup before the register save. |
| [packer_ASDPack_win.ds](../../debugscripts/PE/packer_ASDPack_win.ds) | 1.0: completed TLS unpack stage before chaining original TLS callbacks. 2.0: executed PUSH EAX / RET handoff, followed by an original-entry breakpoint. |
| [packer_ASPack_win.ds](../../debugscripts/PE/packer_ASPack_win.ds) | Entry trampoline to the outer PUSHAD; restored-frame watch and final transfer. Intermediate anti-debug calls to a temporarily patched payload entry do not count as the handoff. |
| [packer_BeRoEXEPacker_win.ds](../../debugscripts/PE/packer_BeRoEXEPacker_win.ds) | Validate `packerBY` and the method loader; watch restoration of the outer saved-register frame. The verified LZBRS layout recovers retained standard relocation blocks from its loader-derived terminal page. |
| [packer_ExE_Pack_win.ds](../../debugscripts/PE/packer_ExE_Pack_win.ds) | Outer POPAD / MOV EAX / JMP EAX tail, distinct from the repeated section-decoder calls. |
| [protector_EXEFog_win.ds](../../debugscripts/PE/protector_EXEFog_win.ds) | Bounded stepping through the polymorphic decryptor; recognize its decoded aPLib routine, then follow the executed ADD [ESP],EBP / RET target. |
| [packer_Fish_PE_Packer_win.ds](../../debugscripts/PE/packer_Fish_PE_Packer_win.ds) | `.FISHPEP` loader and outer saved-register frame; follow its dynamically patched final PUSH / RET target. |
| [packer_FSG_win.ds](../../debugscripts/PE/packer_FSG_win.ds) | 1.x: executed import-terminator JZ with ZF set. 2.0: header-resident decoder ending in JMP [EBX+0x0c]. |
| [packer_JDPack_win.ds](../../debugscripts/PE/packer_JDPack_win.ds) | Rolling-XOR decoder and restored-register PUSH EAX / RET tail, or the later loader's saved-EAX write watch. |
| [packer_MEW_win.ds](../../debugscripts/PE/packer_MEW_win.ds) | Version-specific header decoder tails: final RET, LODSD / JMP EAX, or the import loop's final RET. The verified 11 SE 1.2 Appack header path observes decoded block boundaries and restores a retained terminal relocation block. |
| [packer_mPack_win.ds](../../debugscripts/PE/packer_mPack_win.ds) | 0.0.2: follow the decoded heap loader into its child mapper. Both 0.0.2 and 0.0.3 capture the completed local child PE before CreateProcess, with separate storage and declared image bases. |
| [packer_MPRESS_win.ds](../../debugscripts/PE/packer_MPRESS_win.ds) | `.MPRESS1` / `.MPRESS2`: follow the outer RET/E9 into the decoded import loader, then intercept its final register-restore/E9 transfer into the payload; i386 and AMD64. |
| [packer_nPack_win.ds](../../debugscripts/PE/packer_nPack_win.ds) | `.nPack` ADD-to-entry-slot / PUSH-same-slot / RET; read the computed target from that slot. |
| [packer_NsPack_win.ds](../../debugscripts/PE/packer_NsPack_win.ds) | `nsp0` / `nsp1` or dotted names; decoded POPAD / POPFD / E9 transfer. |
| [packer_PECompact_win.ds](../../debugscripts/PE/packer_PECompact_win.ds) | Early embedded absolute/RVA entry metadata, or the modern SEH loader's executed final JMP EAX. The modern handoff may return to the same address as the packed entry. Verified allocated 2.98.6/3.02.2 loaders expose a retained delta-coded relocation stream before consumption. |
| [packer_PeX_win.ds](../../debugscripts/PE/packer_PeX_win.ds) | Recognized exception decoder; bounded 8-byte watches observe the rewritten prefix, then follow its decoded final RET while ignoring internal CALL/POP returns. |
| [packer_Petite_win.ds](../../debugscripts/PE/packer_Petite_win.ds) | Early POPAD / 16-bit POPF / E9 tail; 1.3/1.4 use bounded bootstrap stepping until the expanded finishing stub executes. The allocated 2.4 loader captures its retained relocation stream before consumption and stops at the original entry. |
| [protector_QuickPack_NT_win.ds](../../debugscripts/PE/protector_QuickPack_NT_win.ds) | Overlapping DOS/NT-header loader and retained original-entry metadata associated with its final ADD / JMP. |
| [protector_REVProt_win.ds](../../debugscripts/PE/protector_REVProt_win.ds) | Recognized entry/banner and exception decoder; bounded 8-byte prefix watches locate the executed final payload RET. |
| [packer_RLPack_win.ds](../../debugscripts/PE/packer_RLPack_win.ds) | `.RLPack` / `.packed` sections and the executed POPAD / E9 final transfer. |
| [packer_WinUpack_win.ds](../../debugscripts/PE/packer_WinUpack_win.ds) | `.Upack` relocation/final-transfer tail with counted original-fixup capture, or the mirrored-header copy and its installed import decoder's final RET. |
| [packer_yzPack_win.ds](../../debugscripts/PE/packer_yzPack_win.ds) | 1.x PEB-resolver handoff or 2.x stack-switch layout with retained original-entry metadata; wait for execution at the payload entry. |

Most paths save only after execution reaches the original entry point (OEP).
Two capture stages need a separate description:

- **ASDPack 1.0** executes the genuine TLS loader and stops after decompression,
  section copies and import reconstruction, before its original TLS-chain walk.
  It restores the original TLS directory from decoded metadata and logs this
  stage explicitly. It does not claim that the main PE entry has executed during
  capture.
- **mPACK 0.0.2 and 0.0.3** validate the completed child PE in the parent's local memory
  before CreateProcess. Its executable entry section and import metadata are
  checked, and the preferred image base is retained when rebuilding from heap
  storage. It does not execute the child's entry in the parent or claim to
  reproduce the complete child-process launch.

For both paths, opening the saved child or restored executable in a fresh
session is essential to the execution proof.

## Typed options

Every script defines the canonical `getDefaultOptions()` hook. Its
semicolon-separated defaults are applied after top-level evaluation and before
`init()`. Host overrides from `--options` or `xxdebug_script_set_options()` are
then applied over the defaults, also before `init()`. Scripts read them with
`DEBUGGER.getOption("OUTFILE")`, for example. See the
[library option grammar](../SCRIPTING.md#script-options).

| Option | Type and default | Behavior |
| --- | --- | --- |
| `OUTFILE` | Nonempty string, `"unpacked.exe"` | Host output path, relative to the current working directory unless absolute. |
| `ADD_RELOCS` | Boolean, `true` | Preserve available valid relocation metadata through the PE rebuilder. It does not recover an erased original relocation stream. |
| `ADD_OVERLAY` | Boolean, `false` | Append the exact packed input's file tail beyond its section raw ranges. It does not reconstruct an absent original overlay. |

Use unquoted `true` and `false`. `ADD_RELOCS="true"`, `ADD_OVERLAY=1` and
`OUTFILE=1` have the wrong types and are rejected. Decimal and hexadecimal
numbers are accepted for numeric limits. Quote string values when needed, for
example `OUTFILE="rebuilt image.exe"`.

Additional limits are script-specific:

| Scripts | Additional options |
| --- | --- |
| AHPacker, ASPack, BeRoEXEPacker, Fish_PE_Packer | `MAX_BOOT_STEPS=0x100`, `MAX_TAIL_STEPS=0x100`; each accepts integers from `1` to `0x100000`. `MAX_IMAGE_SIZE=0x10000000` accepts `0x1000` through `0x10000000`. |
| ExeFog | `MAX_BOOT_STEPS=0x10000`, range `1` through `0x100000`; `MAX_IMAGE_SIZE=0x10000000`, range `0x1000` through `0x10000000`. |
| ASDPack, EXE_Pack, FSG | `MAX_IMAGE_SIZE=0x10000000`, range `0x1000` through `0x10000000`. |
| JDPack, MEW, mPACK, MPress, nPack, NsPack, PECompact, PeX, Petite, QuickPack_NT, REVProt, RLPack, Winupack, YZPack | `MAX_SCAN_SIZE=0x100000`, range `0x10` through `0x100000`. |
| Petite only | Also `MAX_BOOT_STEPS=0x100000`, range `1` through `0x1000000`, for the expanded finishing-stub search. |
| BeRoEXEPacker, MEW, PECompact, Petite, Winupack | Also `MAX_RELOCATIONS=0x100000`, bounds the observed retained-fixup stream. The accepted range is `1` through `0x1000000` for BeRo/MEW/Petite and `1` through `0x100000` for PECompact/Winupack. Exceeding the limit fails without saving a partial file. |
| MEW only | Also `MAX_BLOCKS=0x100`, range `1` through `0x10000`, bounds observed Appack output blocks. |

These limits bound particular image reads, locator searches and stepping
phases. They are not a total guest-instruction budget. Use an external timeout
when running unknown or modified inputs in a batch.

## Run through either engine

The explicit engine flags avoid relying on the host's default backend:

- `--debug-emul` runs the script through xxdebug and its emulator backend.
- `--emul` runs the same script with the direct xxemul adapter.

For example, from an external working directory:

```sh
mkdir -p /home/hors/rea-work/xxdebugscript_WinPackers/manual
cd /home/hors/rea-work/xxdebugscript_WinPackers/manual

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/packer_ASPack_win.ds \
  --options 'OUTFILE="rebuilt.exe";ADD_RELOCS=true;ADD_OVERLAY=false' \
  /home/hors/ownCloud/prepare/research/packed/ASPack_2.12/clear32.exe

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/packer_ASPack_win.ds \
  --options 'OUTFILE="direct-rebuilt.exe";ADD_RELOCS=true;ADD_OVERLAY=false' \
  /home/hors/ownCloud/prepare/research/packed/ASPack_2.12/clear32.exe
```

The CLI and the selected adapters must have been enabled at build time.
`--native` selects the host debugger backend; native Windows execution of these
samples has not been validated here. The commands above use emulation and do
not launch the supplied PE files as host processes or through Wine.

## Fresh-session validation

A successful save proves capture and serialization. Validate the rebuilt file
in a new process, without the unpacking script:

```sh
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul rebuilt.exe

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --emul direct-rebuilt.exe
```

Check the newly loaded entry, required output or other payload effects, and the
reported guest exit code. The CLI's own success status does not mean that the
guest returned zero: a successful auto-trace session prints `[exited] code=...`.
A capture script normally stops the first session before the payload exits, so
its `[script done] exit code ...` is not the fresh payload's exit proof.

For corpus validation, keep one result per input basename, script and adapter.
Record capture success, parsed output OEP, comparison against a supplied
unpacked reference where available, and the independent execution result.
Compare the complete relevant payload state when needed; rebuilding changes PE
headers, file alignment and import tables, so a whole-file hash is not generally
an identity check. A relocation directory's presence is not proof that all
original fixups survived. Proving rebasing requires checking the complete
original `(RVA,type)` relocation set and executing the rebuilt result at another
load base.

Research reports and per-file results are kept under
`/home/hors/ownCloud/prepare/research/xxdebugscript_WinPackers/`; raw evidence,
logs, snapshots and executable outputs are under
`/home/hors/rea-work/xxdebugscript_WinPackers/`. The reports distinguish capture,
reference comparison and fresh execution; aggregate success counts should come
from the consolidated validation matrix.

## Rebuild API and limits

The common helper accepts
`DEBUGGER.dumpAndRebuildAsPE(oep[, storageBase[, outputImageBase]])`.
`oep` is an address in the stopped memory image. If omitted, it defaults to the
current instruction address. A zero or omitted `storageBase` selects the main
image; a zero or omitted `outputImageBase` uses the selected storage base for the
output's declared ImageBase. The emitted entry RVA is `oep` minus the selected
memory base.

An image can be stored at an address different from the address for which its
absolute pointers were prepared. Both supported mPACK versions therefore use:

```js
var output = DEBUGGER.dumpAndRebuildAsPE(storage + entryRva,
                                       storage, preferredImageBase);
```

This selects the bytes to read and the output header's base; it is not an API
for automatically relocating arbitrary payload bytes. The caller must supply a
consistent image state. The return value is `DUMPER_PE`; `save(OUTFILE)` writes
the rebuilt executable. See the [main API guide](../SCRIPTING.md#scripting-debugger--dumper).

`ADD_RELOCS=true` normally retains the valid table exposed in captured memory,
which may describe only the packer stub. UPX, supported UPack 0.39/0.399 loaders,
the allocated Petite 2.4 loader, and the verified BeRo LZBRS terminal-block layout
additionally recover their actual retained original fixups. This does not
reconstruct information erased by a producer. FSG 1.33/2.0 and MPRESS 2.19 test outputs have no original fixups and
work only at the preferred base. A preferred-base execution pass is not an ASLR
portability proof. `ADD_RELOCS=false` strips the table and clears the relevant
ASLR header flags; validate that output at its declared image base.

The PE rebuilder accepts at most `0x400` resolved import slots and `0x20`
contiguous module runs. Repeated slots count separately, and separate runs for
the same DLL are separate runs. Exceeding either cap fails rebuilding; it does
not silently emit a partial import table. On x86 it follows at most eight
E9/EB/FF25 veneer jumps when resolving a pointer. AMD64 scanning also checks
4-byte-aligned starts for pointer-sized IAT slots.

The emulator provides readable synthetic DLL headers/exports and modeled API
and data entry points, rather than native Windows DLLs. Its export presence and
symbol names do not establish the complete native DLL export set or API
semantics. CRT data uses shared storage across modeled CRT modules; loading a
second CRT can change the DLL-qualified name attached to an existing shared
address. Generic mixed-CRT data ownership is not validated.

Import reconstruction depends on the target's symbol information and supported
IAT layouts. Some packers resolve APIs dynamically, move headers, use SEH/TLS or
execute copied code; an unsupported runtime operation or layout can stop the
session. A recognized section name alone is insufficient evidence of a valid
unpack. Rebuilt Authenticode signatures are invalid, and the helper clears the
security directory even when certificate bytes remain in a retained overlay.

Some supplied Delphi GUI payloads reach their recovered entry and then hit the
modeled Windows runtime's API/exception limits. The supplied unpacked Delphi
reference also reproduces this limitation. Such cases are recorded as captured,
with incomplete fresh execution; they are not counted as normal guest exits.
Support for the supplied native PE layouts does not establish general support
for arbitrary DLL initialization, managed payloads, other architectures or
unseen packer versions.
