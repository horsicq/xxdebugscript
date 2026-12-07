# Unpacking samples

- [UnPackMe .NET collection](README_UNPACKME_DOTNET.md): tested MPress, NsPack,
  Sixxpack, Reactor, CliSecure, CodeVeil, Maxtocode, Phoenix, SmartAssembly,
  Skater normalization and .NETZ profiles.

- [.NET compressor unpackers](README_DOTNET_COMPRESSORS.md): .NETZ,
  DotNetCompressor, Confuser/ConfuserEx, Origami, Costura, LibZ and SDK bundles.
- [GitHub .NET obfuscators](README_DOTNET_GITHUB.md): source catalogue and
  tested string, integer and call-indirection recovery profiles.
- [protector_Obfuscar_dotnet.ds](../../debugscripts/PE/protector_Obfuscar_dotnet.ds): static .NET string deobfuscation
  for the tested Obfuscar 2.2.50 profile; [sample and validation](README_DOTNET.md).
- [MS-DOS packer scripts](MS-DOS/README.md): COM and MZ EXE scripts, genuine
  DOS producer fixtures, relocation recovery and independent debugger reloads.
- [Windows packer guide](README_WINDOWS_PACKERS.md): 22 family-specific Windows PE
  scripts, options, capture methods and fresh-session validation.
- [packer_UPX_win.ds](../../debugscripts/PE/packer_UPX_win.ds): Windows i386/AMD64 and ARM32 WinCE/ARM64 PE;
  [ARM guide](README_ARM.md).
- [packer_UPX_linux.ds](../../debugscripts/ELF/packer_UPX_linux.ds): static Linux i386/AMD64, ARM32/ARM64 and
  MIPS32 little/big-endian ELF;
  [Linux usage and validation](README_LINUX.md).
- [packer_UPX_linux_so.ds](../../debugscripts/ELF/packer_UPX_linux_so.ds): entryless Linux i386/AMD64, ARM/Thumb,
  ARM64 and little/big-endian MIPS32 shared
  libraries; [shared-library usage and validation](README_LINUX_SO.md).
- [packer_UPX_freebsd.ds](../../debugscripts/ELF/packer_UPX_freebsd.ds): native FreeBSD i386 static ELF;
  [FreeBSD usage and validation](README_FREEBSD.md).
- [packer_UPX_msdos.ds](../../debugscripts/MSDOS/packer_UPX_msdos.ds): MS-DOS MZ EXE with complete segment relocations.
- [packer_UPX_com.ds](../../debugscripts/COM/packer_UPX_com.ds): MS-DOS COM, saved as the original program bytes;
  [DOS usage and validation](README_DOS.md).

The UPX samples execute the target's unpacking code and save from its original
entry point. Outputs belong in external scratch/build directories.

The supplied sample and test `.ds` files provide `getScriptInfo()`, returning
`{name: string, version: string}`, and
`getDescription()`, returning a human-readable string. Both metadata hooks are
ordinary JavaScript functions for future script catalogs; see the
[metadata contract](../SCRIPTING.md#script-metadata).

## Options

Each script's `getDefaultOptions()` returns one semicolon-separated string.
The runtime parses its values into booleans, numbers or strings, which the
script reads through `DEBUGGER.getOption(name)`. Override defaults with one
semicolon-separated `--options` argument, or the C
`xxdebug_script_set_options` setter before
running. See the [library guide](../SCRIPTING.md#script-options) for the grammar.

| Script | Defaults |
| --- | --- |
| `protector_Obfuscar_dotnet.ds` | `OUTFILE="deobfuscated.dll";` |
| `packer_UPX_win.ds` | `OUTFILE="unpacked.exe"; ADD_RELOCS=true; ADD_OVERLAY=false; MAX_RELOCATIONS=0x100000; MAX_STREAM_BYTES=0x1000000` |
| `packer_UPX_linux.ds` | `OUTFILE="unpacked.elf"; MAX_ENTRY_WRITES=0x400` |
| `packer_UPX_linux_so.ds` | `OUTFILE="unpacked.so";` |
| `packer_UPX_freebsd.ds` | `OUTFILE="unpacked.elf"; MAX_IMAGE_SIZE=0x10000000; MAX_HEADER_SIZE=0xa00` |
| `packer_UPX_msdos.ds` | `OUTFILE="unpacked.exe"; ADD_OVERLAY=false; MAX_IMAGE_SIZE=0x90000; MAX_RELOCATIONS=0xffff; MAX_COPY_STEPS=0x100000` |
| `packer_UPX_com.ds` | `OUTFILE="unpacked.com"; MAX_IMAGE_SIZE=0xff00` |
| `test_UPX_PE.ds`, `test_UPX_PE32.ds`, and `test_UPX_PE64.ds` in `debugscripts/PE` | `OUTFILE="unpacked.exe"; ADD_RELOCS=true; ADD_OVERLAY=false` |
| `test_UPX_*.ds` in `debugscripts/COM`, `debugscripts/MSDOS`, and `debugscripts/ELF` | `SCAN_SIZE=0x1000` |

`OUTFILE` must be a nonempty string and is relative to the host working
directory unless absolute. Windows UPX limits must be positive integers at or
below their defaults; other Windows packer limits are listed in the
[Windows packer guide](README_WINDOWS_PACKERS.md#typed-options).
Linux `MAX_ENTRY_WRITES` and signature-only test
`SCAN_SIZE` accept integers from 1 to 1048576. The latter controls the entry
signature search size; those older tests observe execution without saving a
rebuilt file.

`ADD_RELOCS` and `ADD_OVERLAY` are booleans consumed by PE rebuilding.
`ADD_RELOCS=false` omits the relocation table, marks relocations stripped
and disables the ASLR header flags. Such output is intended for its declared
image base. `ADD_OVERLAY=true` appends the exact packed-input file tail after
all section raw ranges; it does not reconstruct missing original-file data.
The security directory is cleared because rebuilding invalidates the
signature and certificate offset. These PE options do not affect ELF dumps.
MZ rebuilding also supports `ADD_OVERLAY`, preserving the packed input's tail
after its declared MZ size. MZ segment relocations are always restored;
`ADD_RELOCS` applies only to PE. See the [DOS guide](README_DOS.md) for DOS limits.
The FreeBSD sample's options and supported UPX producer are described in its
[guide](README_FREEBSD.md).

```sh
# Preserve the input overlay and select a pathname containing a space.
xxdebug-script --emul --options 'OUTFILE="rebuilt image.exe";ADD_OVERLAY=true' \
  --script /path/to/xxdebugscript/debugscripts/PE/packer_UPX_win.ds packed.exe
```

## Windows PE

[packer_UPX_win.ds](../../debugscripts/PE/packer_UPX_win.ds) is the common Windows UPX unpacking script. It reads
the PE COFF `Machine` field and selects the matching stub logic automatically:

| Target | PE machine | Validated relocation recovery |
| --- | --- | --- |
| i386 Windows | `0x014c` | Eight `HIGHLOW` entries |
| AMD64 Windows | `0x8664` | Two `DIR64` entries |
| ARM32 WinCE, A32 | `0x01c0` | Five `HIGHLOW` entries |
| ARM64 Windows | `0xaa64` | Five `DIR64` entries |

The script executes the target's unpacking stub through the debugger
scripting API, captures the retained relocation stream, and saves a rebuilt
PE as `unpacked.exe`. Supported layouts use `UPX0`/`UPX1` sections. An
unsupported machine, stream, or final transfer causes an error before saving.
See the [ARM guide](README_ARM.md) for its UPX version and execution limits.

The sample decodes the original relocation sites from the retained stream
and writes a fresh relocation table. It handles `HIGHLOW` (PE32), `DIR64`
(PE32+), and the optional PE32 `LOW`/`HIGH` lists.
UPX can strip relocations or discard unsupported input relocation types;
this script cannot recover information absent from the packed file and
rejects images without a recognized retained relocation stream.

PE import reconstruction infers `kernel32.dll`/`msvcrt.dll` imports for
Windows and `COREDLL.dll` imports for WinCE. The generated programs exercise
these modeled imports. Arbitrary DLL imports, TLS callbacks and unrecognized
UPX variants require additional reconstruction work. Complete Thumb-stub
unpacking remains unsupported; native Windows host execution is unvalidated.

Run from an external scratch directory because `unpacked.exe` is written
relative to the host process's current directory:

```sh
mkdir -p /home/hors/rea-work/xxdebugscript_UPX/manual
cd /home/hors/rea-work/xxdebugscript_UPX/manual

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/packer_UPX_win.ds \
  /absolute/path/to/packed.exe

# A fresh debugging session runs the rebuilt executable.
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul unpacked.exe
```

`--debug-emul` exercises `xxdebug` with its emulator backend and the scripting
layer. `--emul` uses the direct `xxemul` adapter with the same script. Native
Windows debugging exposes `--native` on a Windows host; native Windows host
execution of this sample has not been validated here.

`make_upx_fixtures.py` creates the i386/AMD64 inputs;
`make_upx_arm_fixtures.py` creates ARM32 WinCE/ARM64 Windows inputs. They
pack the programs with UPX in a supplied scratch directory. The payloads
contain consumed absolute pointers so missing relocations are observable
when running at another image base. Generated executables stay outside this
source directory and the synced research directory.

After building the test targets, run both regression drivers with the same
script. UPX 5.2.1 or newer is required for the Windows ARM64 fixture; the
commands below use the verified local 5.2.1 binary for ARM and installed
4.2.4 for i386/AMD64:

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_debugger_tests \
  --sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/packer_UPX_win.ds \
  --fixtures /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebug/tests/fixtures/bin \
  --upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX/roundtrip-proof

python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_arm_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_arm_debugger_tests \
  --sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/packer_UPX_win.ds \
  --upx /home/hors/rea-work/xxdebugscript_UPX_ARM/tools/upx-5.2.1-amd64_linux/upx \
  --old-upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_ARM/roundtrip-proof
```

Validation must compare the complete `(RVA, type)` relocation set with the
original input, then open the rebuilt executable in a second debugging
session at another image base and check its output and exit code. Merely
checking that a relocation directory exists does not prove recovery: the
original PE32 trace fixture has eight original `HIGHLOW` entries while its
packed image exposes only one unrelated UPX stub entry.

Combined coverage includes sixteen unpacks: four architectures, two
execution adapters, and two unpack load bases. Each rebuilt file then runs
in fresh debugger sessions at three load bases, with the expected output
and exit code. Tests compare every original relocation, inspect relocated
bytes and remove consumed entries as negative controls. A successful run at
the preferred base alone cannot hide a missing relocation.

The stream format and recognized stubs are described by the upstream UPX
v4.2.4 [relocation encoder](https://github.com/upx/upx/blob/v4.2.4/src/packer_r.cpp),
[x86 relocation loop](https://github.com/upx/upx/blob/v4.2.4/src/stub/src/arch/i386/macros.S),
and [x64 loader](https://github.com/upx/upx/blob/v4.2.4/src/stub/src/amd64-win64.pe.S).
The [ARM guide](README_ARM.md) links the architecture-specific 5.2.1 sources.

## Linux static ELF

`packer_UPX_linux.ds` selects ELF32 i386, ARM32 EABI/A32 or MIPS32 o32, or ELF64
AMD64/ARM64 automatically. MIPS32 supports little and big endian; the other
architectures use little endian. It watches the restored ELF entry, waits for execution to reach that entry,
then writes `unpacked.elf`. Its rebuild preserves file-backed `PT_LOAD`
bytes, program headers, original `e_flags`, data encoding and BSS apart from explicitly cleared section-table
header references and reserved ELF identification padding at bytes 9–15.
OSABI and ABI version are preserved. Static `ET_EXEC` inputs are supported;
dynamic/PIE images, interpreters, big-endian ARM and MIPS64 are outside this
sample's scope.

```sh
# Run from an external scratch directory; output is unpacked.elf there.
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/ELF/packer_UPX_linux.ds packed.elf
xxdebug-script --debug-emul unpacked.elf
# Only on a Linux host compatible with the guest architecture:
chmod +x unpacked.elf
./unpacked.elf
```

The [Linux guide](README_LINUX.md) documents the rebuild API and the two
source-only fixture generators. The x86 runner covers eight
adapter/compression cases; `tests/upx_linux_arch_roundtrip.py` prepares
sixteen more across ARM32, ARM64 and both MIPS32 byte orders. The tests
compare original load bytes, entry, ABI flags and encoding, then check
registers, BSS writes, stdout and exit status in a fresh debugger session.
All sixteen ARM/MIPS unpack-and-debug cases passed through both adapters. Optional qemu-user
checks are explicitly skipped when the tools are unavailable; native host
execution has been verified only for the x86 fixtures.
