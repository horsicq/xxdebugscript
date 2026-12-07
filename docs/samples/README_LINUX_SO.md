# Linux ELF shared libraries and UPX

[packer_UPX_linux_so.ds](../../debugscripts/ELF/packer_UPX_linux_so.ds) unpacks supported UPX Linux i386/AMD64,
ARM/Thumb, ARM64 and MIPS32 o32 shared libraries loaded as the main image.
MIPS accepts little and big endian; the other profiles use little endian.
The input profile is ET_DYN with a mapped ELF header and PT_DYNAMIC, a SysV hash,
and symbol-zero relative relocations. DT_NEEDED imports, TLS, IFUNC,
interpreter-based programs and PIE executables are outside this profile.
Relocation targets inside the retained loader-table prefix are rejected.
The separate [static ELF script](../../debugscripts/ELF/packer_UPX_linux.ds) handles ET_EXEC files.

Run from an external scratch directory. The output is `unpacked.so` by default:

```sh
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/ELF/packer_UPX_linux_so.ds packed.so
xxdebug-script --debug-emul --image-base 0x38000000 unpacked.so
```

The direct `--emul` and debugger `--debug-emul` adapters both load the library,
provide Linux startup arguments, and run DT_INIT before its live INIT_ARRAY.
Successful initialization finishes with code zero and leaves exports mapped.
The debugger's entry address identifies the first initializer; ELF e_entry
remains metadata. Supported x86/ARM wrappers may alias e_entry to DT_INIT
and carry a valid SONAME. Legacy MIPS wrappers keep e_entry zero and enter
through DT_INIT. The rebuilt original has e_entry zero.
For ARM32 the wrapper's DT_INIT may carry a Thumb bit while e_entry names the
same physical instruction. The script retains the original initializer tag
and debugger breakpoints use the physical address.
`--image-base` selects the actual mapped image address.

Override the output through the usual script options:

```sh
xxdebug-script --debug-emul --script /path/to/xxdebugscript/debugscripts/ELF/packer_UPX_linux_so.ds \
  --options 'OUTFILE="restored.so";' packed.so
```

The script uses the packed loader's metadata to locate the original DT_INIT.
It waits for execution to reach that constructor, validates restored ELF
headers, restores the retained loader-table prefix when needed, and restores
the dynamic DT_INIT value before saving. The i386, ARM and ARM64 variants
recover the decoded original header from UPX's bounded stack buffer. MIPS
3.96 stores its original prefix in a separate compressed block that its guest
stub skips; the script decodes that bounded NRV2B_LE32 block. The guest stub
executes the actual code/data unpacking. Capturing at
this point preserves initial global data and constructor pointers.
`DEBUGGER.dumpAndRebuildAsELF(runtimeHeader, 0)` preserves ET_DYN and the
link-time PT_LOAD addresses, then reverses supported relative fixups.
REL implicit addends are recovered using the actual load bias; RELA uses
its explicit addend. The output can therefore be loaded at another address.
MIPS also validates and reverses implicit local GOT fixups and supported
defined-symbol global GOT entries in the correct byte order.

The tested producers are UPX 4.2.4 for x86/ARM and UPX 3.96 for MIPS.
UPX 4.2.4 rejects the tested MIPS shared libraries. UPX 5.2.1 has two
observed upstream problems for these inputs: its AMD64 packer reports an
undefined `my_memcpy`, and its generated i386 loader returns the instruction
word `0xc36180cd` as an escape-hatch address. The latter matches the assignment
in the [official i386 loader source](https://github.com/upx/upx/blob/v5.2.1/src/stub/src/i386-linux.elf-so_main.c#L280).
Use the tested producer to reproduce the successful roundtrip.

## Owned fixtures and validation

The generator compiles freestanding libraries containing a DT_INIT function,
an INIT_ARRAY constructor, dynamic exports, BSS, and a consumed relative data
pointer. It runs the trusted compiler and UPX on the host. Generated guest
libraries execute only inside xxemul.

```sh
python3 -B samples/make_upx_linux_so_fixtures.py \
  --output "$HOME/rea-work/owned-upx-so" \
  --upx32 /usr/bin/upx --upx64 /usr/bin/upx
```

`tests/test_upx_linux_so_roundtrip.py` covers selected architectures, both adapters
and two capture bases. It compares restored program headers with the owned
original, compares all file-backed PT_LOAD bytes, reloads each rebuilt file at
a different address, executes real
exports using the guest calling convention, checks constructor counts and BSS, and then
runs initialization again in a fresh debugger session at another address.
The test also executes the clean and genuinely packed inputs independently,
rejects clean input as an UPX packet, and requires failure if an owned wrapper
returns before reaching its original initializer.

Configure optional producer paths with `XXDEBUGSCRIPT_SO_UPX32_EXECUTABLE`
and `XXDEBUGSCRIPT_SO_UPX64_EXECUTABLE`; both must identify the tested 4.2.4
producer. `XXDEBUGSCRIPT_SO_C_COMPILER` selects GCC with i386/AMD64 support.
The compiler-based tests are automatically enabled on Linux x86 hosts.
Fixture binaries and raw test results remain in the external build or scratch
directory; the repository contains source generators and verification code.

For ARM and ARM64, provide existing Linux cross compilers. The generator uses
ARMv7 EABI soft-float ARM/Thumb code and ARMv8-A code without outline atomics:

```sh
python3 -B samples/make_upx_linux_so_fixtures.py \
  --output "$HOME/rea-work/owned-upx-so-arm" \
  --upx32 /usr/bin/upx --upx64 /usr/bin/upx \
  --arm-compiler /path/to/arm-linux-gnueabi-gcc \
  --arm64-compiler /path/to/aarch64-linux-gnu-gcc \
  --architectures arm thumb arm64
```

Configure `XXDEBUGSCRIPT_SO_ARM_C_COMPILER`,
`XXDEBUGSCRIPT_SO_ARM64_C_COMPILER` and
`XXDEBUGSCRIPT_SO_ARM_UPX_EXECUTABLE` to enable the ARM/Thumb/ARM64 UPX
roundtrip test. The test compares all PT_LOAD bytes, executes exports after
rebasing, and runs the rebuilt library again through the debugger. A separate
primary-library group checks AAPCS arguments, constructor order, mixed
ARM/Thumb callbacks and guest temporary-file syscalls. The standalone xxemul
test build accepts `XXEMUL_TEST_ARM_C_COMPILER` and
`XXEMUL_TEST_ARM64_C_COMPILER` for the same primary-library checks.

For MIPS32 o32, a single Linux cross compiler can emit both byte orders with
`-EL` and `-EB`. Fixtures use MIPS32r2 soft-float PIC code and the
[owned linker layout](../../samples/owned_mips_so.ld), which keeps `.dynamic` in a writable
PT_LOAD. This avoids a legacy UPX 3.96 producer bug that can leave DT_INIT
unpatched when `.dynamic` lies in the first executable load segment.

```sh
python3 -B samples/make_upx_linux_so_fixtures.py \
  --output "$HOME/rea-work/owned-upx-so-mips" \
  --upx32 /path/to/upx-3.96 --upx64 /path/to/upx-3.96 \
  --mips-compiler /path/to/mips-linux-gnu-gcc \
  --architectures mipsel mips
```

Set `XXDEBUGSCRIPT_SO_MIPS_C_COMPILER`,
`XXDEBUGSCRIPT_SO_MIPSEL_C_COMPILER` (both may select the same cross compiler)
and `XXDEBUGSCRIPT_SO_MIPS_UPX_EXECUTABLE` to enable both-endian roundtrips.
The standalone emulator test build accepts `XXEMUL_TEST_MIPS_C_COMPILER`.
The UPX sample rejects MIPS64/n32, MIPS16/microMIPS, Release 6 and
unsupported FP/ABI flags. The generic loader/rebuilder separately supports
[n64 LE/BE shared libraries](README_MIPS64_SO.md); current UPX producers
reject these genuine ELF64 inputs. Supported reconstruction uses symbol-zero R_MIPS_REL32 plus the
validated implicit GOT profile; imports and lazy external resolver thunks are
outside the unpacking sample's scope. The repeatable roundtrip also runs 20
malformed header-block controls covering codec, filter, length and NRV bounds.
