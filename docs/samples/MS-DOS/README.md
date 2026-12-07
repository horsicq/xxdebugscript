# MS-DOS unpacking scripts

Choose the folder by the **original program format**. Several producers wrap
a COM input in MZ; use their COM script to recover a headerless COM file.
Scripts run through both `xxemul` and `xxdebug` with its emulator backend.
They execute the guest decoder, stop at the restored entry, and save from the
debuggee's memory. MZ scripts recover every retained DOS SEG16 relocation.

| Family | COM | MZ EXE | Verified producer/layout |
| --- | --- | --- | --- |
| 624 | [624.ds](../../../debugscripts/COM/packer_624.ds) | — | 1.1 default compression |
| aPACK / XE | [aPACK.ds](../../../debugscripts/COM/packer_aPACK.ds) | [aPACK.ds](../../../debugscripts/MSDOS/packer_aPACK.ds) | Genuine aPACK1.00 and XE1.4.5, distinct validated decoders |
| AINEXE | — | [AINEXE.ds](../../../debugscripts/MSDOS/packer_AINEXE.ds) | 2.2 AIN2 decoder |
| AVPACK | [AVPACK.ds](../../../debugscripts/COM/packer_AVPACK.ds) | [AVPACK.ds](../../../debugscripts/MSDOS/packer_AVPACK.ds) | 1.22, default, E and R |
| COMPACK | [COMPACK.ds](../../../debugscripts/COM/packer_COMPACK.ds) | — | 5.1, default, graphics and message variants |
| CRUNCH | [CRUNCH.ds](../../../debugscripts/COM/packer_CRUNCH.ds) | [CRUNCH.ds](../../../debugscripts/MSDOS/packer_CRUNCH.ds) | 1.0, COM input also uses an EXE output name |
| DIET | [DIET.ds](../../../debugscripts/COM/packer_Diet.ds) | [DIET.ds](../../../debugscripts/MSDOS/packer_DIET.ds) | 1.45f |
| ELITE | [ELITE.ds](../../../debugscripts/COM/packer_ELITE.ds) | [ELITE.ds](../../../debugscripts/MSDOS/packer_ELITE.ds) | 2.00S, ordinary, partial, far-fixup and no-fixup inputs |
| EPACK | [EPACK.ds](../../../debugscripts/COM/packer_EPACK.ds) | [EPACK.ds](../../../debugscripts/MSDOS/packer_EPACK.ds) | 1.6, self-extraction followed by real DOS EXEC |
| JAM | [JAM.ds](../../../debugscripts/COM/packer_JAM.ds) | [JAM.ds](../../../debugscripts/MSDOS/protector_JAM.ds) | 2.21 |
| LGLZ | — | [LGLZ.ds](../../../debugscripts/MSDOS/packer_LGLZ.ds) | 1.04a, 1.04e and 8086 producer |
| LZEXE | — | [LZEXE.ds](../../../debugscripts/MSDOS/packer_LZEXE.ds) | 0.91 English producer |
| MEGALITE | — | [MEGALITE.ds](../../../debugscripts/MSDOS/protector_MEGALITE.ds) | 1.20a+ |
| PACK | — | [PACK.ds](../../../debugscripts/MSDOS/packer_Pack.ds) | NoddegamrA2.01, executable MZ mode |
| PKLITE | [PKLITE.ds](../../../debugscripts/COM/packer_PKLITE.ds) | [PKLITE.ds](../../../debugscripts/MSDOS/packer_PKLITE.ds) | 2.01 standard producer |
| PKSMART | [PKSMART.ds](../../../debugscripts/COM/packer_PKSMART.ds) | [PKSMART.ds](../../../debugscripts/MSDOS/protector_Pksmart.ds) | 1.0b GUI producer, genuine F2 and natural shutdown |
| ProPack | — | [ProPack.ds](../../../debugscripts/MSDOS/packer_PRO-PACK.ds) | 2.19 PC executable mode, RNC method 1 |
| RJCRUSH | — | [RJCRUSH.ds](../../../debugscripts/MSDOS/packer_RJcrush.ds) | 1.10, verified aligned MZ inputs |
| SHRINK | [SHRINK.ds](../../../debugscripts/COM/packer_SHRINK.ds) | — | 1.0, compatible RLE input |
| TPACK | [TPACK.ds](../../../debugscripts/COM/packer_TPACK.ds) | — | 0.5 beta, methods 1 and 2 |
| TinyProg | [TinyProg.ds](../../../debugscripts/COM/packer_TinyProg.ds) | [TinyProg.ds](../../../debugscripts/MSDOS/packer_TinyProg.ds) | 3.9 |
| UCEXE | [UCEXE.ds](../../../debugscripts/COM/packer_UCEXE.ds) | [UCEXE.ds](../../../debugscripts/MSDOS/packer_UCEXE.ds) | 2.3 |
| UPX | [packer_UPX_com.ds](../../../debugscripts/COM/packer_UPX_com.ds) | [packer_UPX_msdos.ds](../../../debugscripts/MSDOS/packer_UPX_msdos.ds) | Genuine DOS producers 1.25d, 2.03d, 3.96d, 4.2.4 and 5.2.1; [UPX DOS guide](../README_DOS.md) |
| WWPACK | — | [WWPACK.ds](../../../debugscripts/MSDOS/packer_WWPACK.ds) | 3.04a / 3.05 beta 5, P and PR |
| XPACK | [XPACK.ds](../../../debugscripts/COM/packer_X-PACK.ds) | [XPACK.ds](../../../debugscripts/MSDOS/packer_XPACK.ds) | 1.67 revision m, methods 4/5, partial and far-fixup images |

Version labels describe the producer used for validation. A producer can use
an older decoder; for example PKLITE 2.01 COM output can be detected as stub
1.50, and ProPack 2.19 can use a stub identified as 2.13–2.14.

## Run and verify

Use an external working directory for generated executables:

```sh
mkdir -p /home/hors/rea-work/dos-unpack
cd /home/hors/rea-work/dos-unpack
cp /absolute/path/to/packed.exe ./packed.exe
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --capture --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/MSDOS/packer_PKLITE.ds \
  ./packed.exe

# Independent second debugger session, with another DOS load address.
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --capture --image-base 0x18000 unpacked.exe
```

The COM scripts default to `unpacked.com`; the EXE scripts use `unpacked.exe`.
Override with `--options 'OUTFILE="result.exe";MAX_IMAGE_SIZE=0x80000'`.
Every script exposes `getScriptInfo()`, `getDescription()` and
`getDefaultOptions()`; the latter returns the actual typed runtime defaults.
All bounds are checked before saving. Unknown decoder variants cause an error.

COM recovery compares the complete original file where the format retains
its extent. TPACK does not preserve the exact original EOF and can emit
padding beyond it. Its default saves the entire decoded image, with the
complete original prefix verified by tests. Set `ORIGINAL_SIZE=0x...` only
when the original file length is independently known; the default is `0`.
Both complete-image and known-prefix outputs are executable COM files.
MZ recovery compares the
complete initialized module, the full relocation set and restored CS:IP/SS:SP.
DOS headers may be normalized, and original header padding is not reproduced.
UCEXE, JAM, AINEXE, RJCRUSH and encrypted AVPACK MZ layouts do not preserve
the original minimum/maximum allocation fields:
their scripts derive a conservative allocation from the packed program's total
memory requirement. This is separately checked by fresh debugger reloads.
Overlay data discarded by the producer cannot be recovered.
PKSMART retains exact original EOF and minimum allocation, but loses maximum
allocation. Its MZ script uses `0xffff` for maximum allocation; all module
bytes, relocation sites and entry/stack metadata are verified exactly.
XE discards both allocation fields: changing them in the source can produce
the identical packed file. Its MZ reconstruction covers the retained initial
stack and requests maximum available DOS memory (`0xffff`). The aPACK1.00
variant retains allocation requirements, with independently checked paragraph
rounding. Both restore the exact complete module, fixups and entry/stack.
CRUNCH retains the complete original file, including its header and overlay.
EPACK retains the complete original header/module; its script rejects original
overlays. Its wrapper extracts a temporary file and launches a real-mode DOS
child in the same emulator. Nested real-mode EXEC is supported; protected-mode
EXEC and DPMI inside an EXEC child remain explicitly unsupported.

SHRINK's genuine producer is incompatible with some literal/RLE combinations
in a fixture containing all 256 byte values. Its tested compatible fixture and
the rejection evidence are retained in the research report. A successful tool
exit alone does not establish a usable packed program.
PACK2.01's COM-named output is a data container that intentionally exits;
its native `-R` retrieval restores exact original bytes. It is outside the
executable-decoder script's scope. Use PACK.ds for its actual executable MZ
output; it is distinct from the unrelated1987 Pack1.0 family.
RJCRUSH 1.10 produces a faulty relocation-stream position for tested unaligned
MZ modules. Its script rejects the inconsistent layout; the six successful
cases include aligned small, large, zero-fixup and long-delta modules.

## Reproducible corpus checks

Clean COM/MZ generators, source URLs, archive SHA-256 values, actual DOS
producer commands, detected stub versions, runtime fixes and per-case proof
are recorded in
`/home/hors/ownCloud/prepare/research/xxdebugscript_DOSPackers/`.
Downloaded tools and generated executable files stay under
`/home/hors/rea-work/xxdebugscript_DOSPackers/`.

The optional CTest `xxdebugscript_dos_packers_roundtrip` accepts an external
SHA-256 corpus manifest through `XXDEBUGSCRIPT_DOS_PACKER_MANIFEST`.
It runs each packed program, captures through both adapters at three load
addresses, compares original bytes/fixups, then reloads each saved file in
three fresh debugger sessions. Ordinary inputs and undersized image bounds
are negative controls. It never runs a DOS executable through the host loader.
Packed wrappers can reopen their own filename, so their input must be staged
inside the DOS working directory, as in the example and regression runner.

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/dos_packers_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --manifest /home/hors/rea-work/xxdebugscript_DOSPackers/dos-corpus.json \
  --samples /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript \
  --output /home/hors/rea-work/xxdebugscript_DOSPackers/recheck
```
