# Native FreeBSD UPX unpacking

[packer_UPX_freebsd.ds](../../debugscripts/ELF/packer_UPX_freebsd.ds) unpacks native FreeBSD i386 static ELF
executables with canonical OSABI 9. It runs the genuine UPX BSD loader,
discovers the original mapped header and entry, and saves `unpacked.elf`
when execution reaches the original entry point. Both direct xxemul and
xxdebug's emulator backend use the same script.

Run from an external scratch directory:

```sh
mkdir -p /home/hors/rea-work/xxdebugscript_UPX_FreeBSD/manual
cd /home/hors/rea-work/xxdebugscript_UPX_FreeBSD/manual

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/ELF/packer_UPX_freebsd.ds \
  /absolute/path/to/packed.elf

# Second step: open and execute the rebuilt file in a fresh debugger.
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --capture unpacked.elf
```

Use `--emul` for the direct emulator adapter. FreeBSD i386 uses arguments
on the stack after a return-address slot for `int 0x80`; success clears CF,
while failure sets CF and returns a positive errno. The process bridge
selects that ABI from the ELF header, including FreeBSD mapping flags and
startup auxiliary-vector tags. It implements the bounded services needed
by the UPX loader and the source-defined fixture. This does not establish
arbitrary libc or dynamic-linker support. The conventions are documented
by the [FreeBSD assembly guide](https://docs.freebsd.org/en/articles/x86-assembly/).

## Options

The script provides `getDefaultOptions()` and reads typed values through
`DEBUGGER.getOption(name)`. Pass overrides as
`--options 'OUTFILE="restored freebsd.elf";MAX_IMAGE_SIZE=0x4000000'`.

| Option | Default | Accepted values |
| --- | --- | --- |
| `OUTFILE` | `unpacked.elf` | Nonempty host pathname |
| `MAX_IMAGE_SIZE` | `0x10000000` | Integer, `0x1000` through `0x10000000` |
| `MAX_HEADER_SIZE` | `0xa00` | Integer, 52 through `0xa00` |

The image limit bounds segment and reconstructed-file sizes. The header
limit matches the supported BSD loader's temporary stack allocation.
PE relocation/overlay options do not apply to this static ELF rebuild.

## Loader and reconstruction

The supported layout is the native BSD loader emitted by official UPX
3.94, with loader-info version 13 and format 25. Its packed executable and
the original image can occupy different virtual addresses. The script
follows the unfolded loader at the page derived from the packed RX segment,
then stops after `upx_main`. It interprets the consumed temporary-header
extent to find the restored ELF header/program headers and returned OEP.
It validates those against mapped memory, then sets an execute breakpoint
at the discovered original entry.

`DEBUGGER.dumpAndRebuildAsELF(headerAddress, originalEntry)` preserves
file-backed `PT_LOAD` bytes, program headers, BSS geometry, OSABI/ABI version,
encoding and ELF flags. It clears reserved identification padding, which
can contain UPX's syscall escape hatch, and unmapped section-table
references. Unsupported or inconsistent state fails before saving.

The sample supports little-endian ELF32 i386, static `ET_EXEC`, and
canonical FreeBSD OSABI 9. FreeBSD AMD64 packing is rejected by the tested
UPX producers and is not counted as support. PIE, dynamic executables,
legacy `e_ident` branding and other BSD systems are outside this sample's
scope. The exact recognized loader sequence is intentionally bounded to
the validated layout.

## Producer and tests

The unmodified official [UPX 3.94 release](https://github.com/upx/upx/releases/tag/v3.94)
successfully creates genuine FreeBSD NRV2E and LZMA fixtures. Tested official
3.95, 3.96, 4.2.4 and 5.2.1 releases fail while linking their native BSD
loader; those producer failures are recorded separately. Linux-branded
packed output is never substituted for a native FreeBSD fixture.

[make_upx_freebsd_fixtures.py](../../samples/make_upx_freebsd_fixtures.py) creates owned
ELF inputs without a cross compiler. The i386 program checks a failing
write returns positive `EBADF` (9) with CF set, then checks a successful
write clears CF, reads zero BSS, writes a BSS marker and exits with status
7. It prints `freebsd upx sample: 7` followed by LF. A separate AMD64 input
records actual unsupported-packing results.

```sh
cmake -S /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript \
  -B /home/hors/ownCloud_build/xxdebugscript/build \
  -DXXDEBUGSCRIPT_FREEBSD_UPX_EXECUTABLE=/home/hors/rea-work/xxdebugscript_UPX_FreeBSD/tools/upx-3.94-amd64_linux/upx
cmake --build /home/hors/ownCloud_build/xxdebugscript/build --parallel
ctest --test-dir /home/hors/ownCloud_build/xxdebugscript/build \
  --output-on-failure -R freebsd
```

Or run the roundtrip directly after building its helper:

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_freebsd_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_freebsd_debugger_tests \
  --sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/ELF/packer_UPX_freebsd.ds \
  --upx /home/hors/rea-work/xxdebugscript_UPX_FreeBSD/tools/upx-3.94-amd64_linux/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_FreeBSD/roundtrip-proof
```

The runner verifies NRV/LZMA through both adapters, compares complete
file-backed load segments and metadata, and opens every rebuilt file in a
fresh independent xxdebug session. The verifier checks entry registers,
zero/writable BSS, native stack-syscall results, exact stdout and exit.
Early-exit controls retain the UPX entry prefix and marker but exit before
rebuilding; they must fail without saving. Unpacked, wrong-OSABI, PIE and
AMD64 inputs are also rejected. Executable artifacts stay outside ownCloud.
Native FreeBSD host/VM execution is recorded as unavailable.

The loader layout follows UPX 3.94
[entry](https://github.com/upx/upx/blob/v3.94/src/stub/src/i386-bsd.elf-entry.S),
[folded-loader linkage](https://github.com/upx/upx/blob/v3.94/src/stub/src/i386-bsd.elf-fold.S), and
[main loader](https://github.com/upx/upx/blob/v3.94/src/stub/src/i386-bsd.elf-main.c).
