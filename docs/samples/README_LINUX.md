# Linux UPX unpacking sample

[packer_UPX_linux.ds](../../debugscripts/ELF/packer_UPX_linux.ds) runs a UPX unpacking stub and saves a rebuilt
static Linux executable as `unpacked.elf`. It selects the architecture and
byte order from the input header. The regression fixtures use UPX 4.2.4
with NRV2E and LZMA compression.

For entryless i386/AMD64 shared libraries, use
[packer_UPX_linux_so.ds](../../debugscripts/ELF/packer_UPX_linux_so.ds) and the separate
[shared-library guide](README_LINUX_SO.md).

| Target | ELF class | Byte order | Fixture ABI flags |
| --- | --- | --- | --- |
| i386 | ELF32 | Little endian | `0` |
| AMD64 | ELF64 | Little endian | `0` |
| ARM32 EABI, A32 instructions | ELF32 | Little endian | `0x05000200`, EABI5 / soft float |
| ARM64 | ELF64 | Little endian | `0` |
| MIPS32 o32 | ELF32 | Little endian (`mipsel`) | `0x50001000`, MIPS32 / o32 |
| MIPS32 o32 | ELF32 | Big endian (`mips`) | `0x50001000`, MIPS32 / o32 |

The supported input is a static `ET_EXEC` image with mapped ELF headers.
PIE/`ET_DYN`, `PT_INTERP`, `PT_DYNAMIC`, big-endian ARM, MIPS64 and
exec-handoff loader variants are outside this sample's scope. Header
validation rejects unsupported ELF machines, byte orders, types and dynamic
metadata explicitly. The generated ARM32 proof uses A32, not Thumb code.

Execution uses xxemul's modeled Linux services. The generated payloads use
`write` and `exit`; other workloads require their own instructions and
system calls to be supported by the emulator.

## Unpack and run

Run from an external scratch directory. The output path is relative to the
host process's current directory:

```sh
mkdir -p /home/hors/rea-work/xxdebugscript_UPX_linux/manual
cd /home/hors/rea-work/xxdebugscript_UPX_linux/manual

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/ELF/packer_UPX_linux.ds \
  /absolute/path/to/packed.elf

# Run the rebuilt file in a fresh debugging session.
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul unpacked.elf

# Only on a Linux host compatible with the guest architecture:
chmod +x unpacked.elf
./unpacked.elf
```

`--emul` uses the direct emulator adapter; `--debug-emul` uses xxdebug with
its emulator backend. Both execute the guest's unpacking instructions. A
new file written by `save` has no executable permission, so native execution
requires the explicit `chmod` step.

`getDefaultOptions()` returns
`OUTFILE="unpacked.elf"; MAX_ENTRY_WRITES=1024;`. Override it with, for example,
`--options 'OUTFILE="rebuilt linux.elf";MAX_ENTRY_WRITES=2048'` before the
target argument. `OUTFILE` must be a nonempty string; `MAX_ENTRY_WRITES` is
an integer from 1 to 1048576 and bounds the watched `e_entry` updates before
the script fails. `DEBUGGER.getOption` returns these as a string and number.
The script's fixed validation limits use hexadecimal constants:
`MAX_IMAGE=0x10000000` bounds each load segment's memory size and
`MAX_ADDRESS=0x1fffffffffffff` keeps addresses exactly representable by the
interpreter. These constants are independent of the caller option string.
The PE-specific `ADD_RELOCS`/`ADD_OVERLAY` options have no effect on ELF
reconstruction.

## Entry detection and ELF reconstruction

UPX restores the original `e_entry` field before finishing the remaining
segments. The script watches that field, handles partial bytewise updates,
and installs an execution breakpoint at a valid original-entry candidate.
It saves only after that entry is reached. Its `onExit` callback rejects a
natural target exit before the rebuilt file was saved, including exit 0.

`DEBUGGER.dumpAndRebuildAsELF([headerAddress[, expectedOep]])` defaults to
the main image header and current instruction address. It checks that the
restored entry matches the stopped entry, reads the complete program-header
table, and copies each file-backed `PT_LOAD` range to its file offset.
Program-header geometry and flags remain intact. `p_memsz > p_filesz` keeps
the original zero-filled BSS without adding its runtime bytes to the file.
The original `e_flags`, ELF class and data encoding also remain intact;
header fields are decoded and rebuilt in their declared byte order.

Section tables and debug information may have no mapped bytes to recover.
The helper clears `e_shoff`, `e_shentsize`, `e_shnum` and `e_shstrndx` rather
than leaving stale section-table references. It also zeros reserved ELF
identification padding at bytes 9–15: UPX can leave escape-hatch code there.
OSABI at byte 7 and ABI version at byte 8 are preserved. Every other
file-backed load byte is preserved. The result is a `DUMPER` with
`isELF()`, `size()`, `read()` and `save()` methods.

## Reproduce the proof

Build the test targets, then run the x86 proof:

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_linux_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_linux_debugger_tests \
  --sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/ELF/packer_UPX_linux.ds \
  --upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_linux/roundtrip-proof
```

The x86 runner also accepts `--adapters native` for unpacking through the Linux
host debugger. This path has been verified for both architectures and both
compression methods, giving four additional unpack cases. Use a separate
`--output` directory for that run.

[`make_upx_linux_fixtures.py`](../../samples/make_upx_linux_fixtures.py) generates owned i386/AMD64 executables with
separate RX/RW load segments, deterministic file-backed data and 4 KiB BSS.
It packs each with NRV2E and LZMA and checks an independent UPX decompression
oracle. Both adapters produce eight unpack cases in total.

The roundtrip test compares the restored entry, program headers and load
bytes, allowing only the section-table fields and reserved padding cleared
as described above. A fresh debugger session verifies zero BSS, a subsequent guest BSS write,
stdout `linux upx sample: 7` followed by a newline, and exit status 7.
Original, packed and rebuilt generated x86 fixtures are also run natively when
the Linux host supports the corresponding architecture; unsupported native
architectures are reported as skipped.

The ARM/MIPS generator needs no cross compiler. Generate its originals,
eight packed variants and independent UPX decompression oracles with:

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/samples/make_upx_linux_arch_fixtures.py \
  --upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_linux_arch/fixtures
```

Each owned original is a 24 KiB, sectionless executable with separate RX
and RW load segments, initialized data and 4 KiB BSS. The payload prints
`linux upx sample: 7` followed by a newline, reads its exit value from the
data segment and zero BSS, writes a BSS marker, then exits with status 7.
The generator requires UPX's integrity check and byte-identical recovery
by official `upx -d` for every supported packed variant. An unavailable
compression method is recorded explicitly rather than counted as tested.

Run the new architecture roundtrip driver with the same unpacking script:

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_linux_arch_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_linux_arch_debugger_tests \
  --sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/ELF/packer_UPX_linux.ds \
  --upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_linux_arch/roundtrip-proof
```

Its full matrix has sixteen unpack cases: ARM32, ARM64, MIPS32 little
endian and MIPS32 big endian, each with NRV2E/LZMA and direct/debugger
adapters. It checks exact original entry, ELF encoding, ABI flags,
program-header geometry and every file-backed load byte, allowing only the
documented header canonicalization. A separate C helper opens each original
and rebuilt file in a fresh xxdebug emulator session. It verifies the
architecture, entry PC and stack alignment, all BSS bytes zero at entry,
the subsequent guest marker write, exact stdout and exit 7. MIPS entry
checks also require register zero to remain zero.

All sixteen unpack-and-debug cases passed on this Linux x86-64 host through
the two emulator adapters. All eight packed fixtures also passed UPX's
integrity check and byte-identical official decompression. The second-stage
verifier checks architecture-specific disassembly and MIPS register writes
as well as execution.

The runner optionally uses `qemu-arm`, `qemu-aarch64`, `qemu-mipsel` and
`qemu-mips` for a separate execution oracle. Supply paths with
`--qemu-arm32`, `--qemu-arm64`, `--qemu-mipsel` or `--qemu-mips` if needed.
Those qemu-user tools are unavailable on the current host, so their checks
are reported as skipped. Native ARM/MIPS host execution has not been tested.
The ARM/MIPS runner supports the two emulator adapters, not `--adapters native`.

Use `--architectures arm32 arm64 mipsel mips`, `--methods nrv lzma` or
`--adapters direct debugger` to select subsets. The default is the full
matrix. Its commands, hashes, comparison results and optional-oracle skips
are written to `linux-arch-roundtrip-results.json` in the output directory.

Generated executables, dumps and transcripts stay in the supplied external
directory, outside the source and synced research folders.
