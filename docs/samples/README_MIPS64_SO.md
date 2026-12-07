# MIPS64 n64 shared ELF support

The ELF loader, emulator debugger and generic script rebuilder support
self-contained ELF64 MIPS n64 shared objects in little and big endian order.
The tested profile is freestanding MIPS64r2 integer PIC code with a SysV hash,
DT_INIT, DT_INIT_ARRAY, BSS, 8-byte GOT entries and NONE/R_MIPS_64 or the common
R_MIPS_REL32+R_MIPS_64 relocation chain. Rebuilding reverses the load bias
before saving, so a new debugger session can load the result at another
address above 4 GB. The n64 register API is separate from MIPS32.

Official UPX 3.96, 4.2.4, 5.2.1 and 5.3.0 all reject genuine ELF64 MIPS
libraries with `UnknownExecutableFormatException`. There is no supported
MIPS64 UPX packet to unpack. `packer_UPX_linux_so.ds` therefore keeps its tested
MIPS32 profile. The n64 checks below validate clean-image reconstruction;
they do not claim a successful UPX pack/unpack cycle.

Generate owned clean libraries and optionally record actual producer attempts:

```sh
python3 -B samples/make_mips64_so_fixtures.py \
  --output "$HOME/rea-work/owned-n64-so" \
  --compiler /path/to/mips64-linux-gnuabi64-gcc \
  --upx /path/to/upx
```

A GCC backend supporting `-mabi=64 -march=mips64r2 -msoft-float` and both
`-EL`/`-EB` is required; a multilib MIPS Linux compiler can also work. No guest
library is executed or loaded on the host. Configure the existing
`XXDEBUGSCRIPT_SO_MIPS64_C_COMPILER` cache option (defaults to the MIPS32
compiler option when provided) with this compiler to enable
`xxdebugscript_mips64_so_reconstruction`. This compiles both byte orders,
rebuilds through both adapters, compares every file-backed PT_LOAD byte apart
from normalized ELF padding/section-table fields, executes guest exports at
a different bias, and performs a fresh debugger run with entry/step events
and full-width register checks.

The common script target ABI is 5 and debugger backend ABI is 6. Recompile
clients and custom adapters. JavaScript numbers keep the existing exact
integer limit; arbitrary 64-bit bit patterns are available through the C
register APIs. n32, MIPS16/microMIPS, Release 6, FP/TLS/IFUNC, external loader
metadata and unsupported relocation chains fail explicitly. Static n64
ET_EXEC loading is outside this shared-object profile.
