# ARM guide for the Windows UPX sample

[packer_UPX_win.ds](../../debugscripts/PE/packer_UPX_win.ds) is the same script used for i386, AMD64, ARM32 WinCE
and ARM64 Windows. Its PE `Machine` dispatch selects the ARM logic
automatically. This guide describes the ARM paths and their fixtures. The
[main sample guide](README.md) covers manual execution and the combined
validation.

The recognized ARM layouts come from UPX's ARM32 A32/Thumb loaders and its
Windows ARM64 loader shipped in 5.2.1. UPX 4.2.4 supports ARM WinCE but cannot
create the Windows ARM64 input used by this sample.

Validated execution covers A32 WinCE and A64 Windows. A genuine forced Thumb
decompressor (`upx --8086`) is recognized by the script but currently fails
later in the emulator; that path is unsupported for complete unpacking.
Engine faults return a script error and do not claim a successful rebuild.

The script stops at the architecture's relocation loop before its first
stream read. It decodes all retained relocation sites and validates UPX's
decompressed original-header metadata. It then allows the real stub to
finish and rebuilds at the final original-entry transfer. ARM32 uses
`HIGHLOW`, with optional retained `LOW`/`HIGH` lists; ARM64 uses `DIR64`.
An original entry's state bit is preserved in the rebuilt header. This does
not establish successful Thumb-stub execution. Unsupported stubs or
incomplete metadata fail before writing a rebuilt file.

Build `xxdebugscript` with both execution adapters and tests enabled. Set
`XXDEBUGSCRIPT_ARM_UPX_EXECUTABLE` to a UPX 5.2.1+ binary when configuring
CMake to enable the ARM CTest regression. To run its proof directly:

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_arm_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_arm_debugger_tests \
  --sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/packer_UPX_win.ds \
  --upx /home/hors/rea-work/xxdebugscript_UPX_ARM/tools/upx-5.2.1-amd64_linux/upx \
  --old-upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_ARM/roundtrip-proof
```

`make_upx_arm_fixtures.py` generates real ARM32/ARM64 PE payloads, packs them
with UPX and checks an independent UPX decompression oracle. Each payload
contains five relocation sites, including consumed absolute-pointer chains.
Generated executables, dumps and execution transcripts belong in the supplied
external directory, outside the source and synced research directories.

For a manual run, change to a scratch directory and invoke the CLI with
`--emul --script /absolute/path/to/packer_UPX_win.ds packed.exe`; `--debug-emul`
uses the debugger's emulator backend. A fresh CLI run of `unpacked.exe`
performs the second stage. Use `--image-base` to verify another load base.
`unpacked.exe` is written relative to the host working directory.
The same [Windows options](README.md#options) apply to ARM: for example,
`--options 'OUTFILE="arm rebuilt.exe";ADD_OVERLAY=true'` changes the path
and preserves the packed input's overlay. Keep `ADD_RELOCS=true` when
checking alternate image bases; setting it false intentionally emits an
image with relocations stripped.

ARM validation compares all five original relocation sites for each
architecture. Both adapters unpack at the preferred and an alternate base;
fresh debugger sessions then execute each rebuilt file at three bases.
Removing a consumed relocation must fail the rebased run.

This is a bounded regression sample. ARM32 targets WinCE subsystem 9 and its
modeled `COREDLL.dll` calls; ARM64 targets modeled Windows imports. Native
ARM Windows hosts, arbitrary imports, TLS callbacks and other UPX versions
are not validated. The WinCE loader cannot execute the extended 32-bit
relocation-delta form, so that form is rejected instead of guessed.

The architecture-specific formats follow upstream UPX's
[ARM32 loader](https://github.com/upx/upx/blob/v5.2.1/src/stub/src/arm.v4a-wince.pe.S),
[Thumb loader](https://github.com/upx/upx/blob/v5.2.1/src/stub/src/arm.v4t-wince.pe.S),
and [Windows ARM64 loader](https://github.com/upx/upx/blob/v5.2.1/src/stub/src/arm64-win64.pe.S).
