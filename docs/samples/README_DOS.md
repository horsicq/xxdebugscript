# MS-DOS UPX unpacking

[packer_UPX_msdos.ds](../../debugscripts/MSDOS/packer_UPX_msdos.ds) restores MS-DOS MZ executables, including their
complete segment relocation table. [packer_UPX_com.ds](../../debugscripts/COM/packer_UPX_com.ds) restores raw COM
programs without the process prefix (PSP). Both scripts run through the
direct `xxemul` adapter (`--emul`) or the `xxdebug` emulator backend
(`--debug-emul`).

Run in an external scratch directory so executable outputs stay outside the
synced source and research folders:

```sh
mkdir -p /home/hors/rea-work/xxdebugscript_UPX_DOS/manual
cd /home/hors/rea-work/xxdebugscript_UPX_DOS/manual

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/MSDOS/packer_UPX_msdos.ds \
  /absolute/path/to/packed.exe

# Second step: open and execute the rebuilt file in a fresh debugger.
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul unpacked.exe
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul --image-base 0x18000 unpacked.exe

/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --emul --script \
  /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/COM/packer_UPX_com.ds \
  /absolute/path/to/packed.com
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debug-emul unpacked.com
```

## Options

Each script provides `getDefaultOptions()`. Pass overrides as
`--options 'OUTFILE="my program.exe";ADD_OVERLAY=true'`, or use the common C
options API. Defaults are:

| Script | Option | Default | Accepted values |
| --- | --- | --- | --- |
| Both | `OUTFILE` | `unpacked.exe` / `unpacked.com` | Nonempty host pathname |
| MZ | `ADD_OVERLAY` | `false` | Boolean |
| MZ | `MAX_IMAGE_SIZE` | `0x90000` | Integer, 512 through `0x90000` |
| MZ | `MAX_RELOCATIONS` | `65535` | Integer, 0 through `65535` |
| MZ | `MAX_COPY_STEPS` | `0x100000` | Integer, 1 through `0x1000000` |
| COM | `MAX_IMAGE_SIZE` | `0xff00` | Integer, 1024 through `0xff00` |

The MZ image limit includes UPX's decompressed relocation stream. Segment
relocations are always restored; `ADD_RELOCS` is a PE option. MZ
`ADD_OVERLAY=true` retains the exact packed-input tail after its declared
MZ size. COM output contains only the original program bytes.

`--image-base` selects the first load-module byte for MZ, or the first
program byte for COM. It is paragraph aligned; the PSP begins `0x100` bytes
earlier. Zero selects the default load address `0x8240`. This is distinct
from DOS's flat memory `DEBUGGER.imageBase()`, which remains zero. The
scripts derive their addresses from the runtime segment registers and do
not assume the default PSP.

## Recovery and supported layouts

The MZ sample validates the modern 27-byte UPX pack header, compressed
checksum and footer metadata, then follows the copied DOS decoder. Before
UPX applies fixups, the script snapshots the decompressed bytes, checks their
checksum and decodes the entire optimized segment relocation stream. At
the original CS:IP it checks restored SS:SP and every relocated word. The
MZ rebuild helper subtracts the runtime load segment and emits a normalized
MZ header and complete relocation table. Header padding and equivalent
segment:offset aliases can differ from the original file.

UPX's far-return transfer can overwrite four file-backed stack bytes after
decompression. The script checks the complete payload before that transfer,
then validates its exact return words at the original entry and restores
only that footprint from the verified snapshot. Other changed bytes fail
validation. This also handles LZMA programs without relocations.

The COM sample validates the modern 22-byte UPX header and loader geometry.
It checks the filtered decompressed checksum at the NRV end marker, lets
UPX's actual call/jump filter finish, and captures the exact original bytes
at CS:0100. Its output is byte-for-byte identical to the original COM file.

Genuine UPX 4.2.4 default and `--8086` COM/MZ layouts are tested. MZ NRV and
LZMA decoding are supported; the LZMA decoder has a different copy layout.
COM uses the classic NRV2B-16 decoder and supports the filter carried by its
recognized loader. The scripts accept modern UPX header versions 10–13,
but other producer versions and arbitrary modified stubs are not all
validated. Unknown layouts, checksum failures and incomplete streams fail
before saving. MZ device-driver entry and DOS extenders are outside this
sample's scope.

## Reproduce the tests

[make_upx_dos_fixtures.py](../../samples/make_upx_dos_fixtures.py) creates source-defined
16-bit COM and MZ programs, then uses the supplied UPX to pack them. No DOS
compiler is required. All executable fixtures are generated in the required
external output directory. The MZ program has distinct code, data, extra and
stack segments, with two segment operands genuinely consumed by DOS output
and exit code. Both formats print `dos upx sample: 7` followed by CRLF and
exit with status 7.

```sh
python3 -B /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/tests/upx_dos_roundtrip.py \
  --cli /home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script \
  --debugger-helper /home/hors/ownCloud_build/xxdebugscript/build/tests/xxdebugscript_upx_dos_debugger_tests \
  --com-sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/COM/packer_UPX_com.ds \
  --mz-sample /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/MSDOS/packer_UPX_msdos.ds \
  --upx /usr/bin/upx \
  --output /home/hors/rea-work/xxdebugscript_UPX_DOS/roundtrip-proof
```

The runner compares complete COM bytes and complete MZ module bytes,
canonical relocation sites, relative entry/stack and allocation fields. It
then opens each rebuilt file in a fresh debugger at multiple load addresses,
verifying real-mode registers, relocated words, PSP, stdout and exit status.
Negative controls remove each consumed MZ fixup and must fail actual
execution. A separate DOS load-address unit checks PSP/MCB/environment
initialization and rejects invalid placements. The generic MZ rebuild unit
checks complete collections, malformed metadata and overlay handling.

`tests/upx_dos_validation.py` adds rebased NRV/LZMA unpacks, exact overlay
preservation, zero-relocation programs with file-backed stacks, checksum
failures and typed-option rejection. It is registered with CTest alongside
the main DOS roundtrip. All generated executable files remain in its external
build/output directory.

The layouts follow upstream UPX 4.2.4
[MZ encoder](https://github.com/upx/upx/blob/v4.2.4/src/p_exe.cpp),
[MZ runtime](https://github.com/upx/upx/blob/v4.2.4/src/stub/src/i086-dos16.exe.S),
[COM encoder](https://github.com/upx/upx/blob/v4.2.4/src/p_com.cpp), and
[COM runtime](https://github.com/upx/upx/blob/v4.2.4/src/stub/src/i086-dos16.com.S).
