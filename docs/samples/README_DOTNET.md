# .NET string deobfuscation

The [GitHub .NET guide](README_DOTNET_GITHUB.md) lists the other tested producers
and the broader source catalogue.

[protector_Obfuscar_dotnet.ds](../../debugscripts/PE/protector_Obfuscar_dotnet.ds) restores the string-hiding transform
produced by open-source [Obfuscar 2.2.50](https://github.com/obfuscar/obfuscar/tree/2.2.50).
Historical releases and the latest tested 3.0 prerelease are covered in the
[version guide](README_DOTNET_VERSIONS.md). The default generator still uses 2.2.50.
The owned [C# sample](../../samples/dotnet/owned_obfuscar.cs) prints an arithmetic result,
selects a message from its arguments, and exercises Unicode, an emoji, repeated
strings and an empty string.

The tested profile enables `HideStrings` and preserves identifiers:
`KeepPublicApi=true`, `HidePrivateApi=false`, property/event/field renaming
and method optimization disabled. This is a reversible string-hiding example.
Original names are not recovered after renaming, and other obfuscators or
protection profiles need their own recognizers.
Official 2.0.2 and 2.0.3 invert the `HideStrings` option; their historical fixture
configurations use `false` to produce genuine hidden strings. Old tools require
explicit runtime/compiler paths and an exact executable SHA256. See
`make_obfuscar_fixtures.py --help` for these options.

Generate actual clean and obfuscated assemblies using an existing official
Obfuscar `GlobalTools.dll` and a .NET 10 SDK/runtime:

```sh
python3 -B samples/make_obfuscar_fixtures.py \
  --output "$HOME/rea-work/owned-obfuscar" \
  --obfuscar /path/to/Obfuscar-2.2.50/GlobalTools.dll
```

Run from an external output directory:

```sh
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/PE/protector_Obfuscar_dotnet.ds \
  --options 'OUTFILE="deobfuscated.dll";' /path/to/obfuscated/OwnedObfuscar.dll

dotnet exec --runtimeconfig /path/to/clean/OwnedObfuscar.runtimeconfig.json \
  deobfuscated.dll alternate
```

`--debug-emul` can be used with the same script. Both adapters run this static
transformation without launching the input. `getDefaultOptions()` returns
`OUTFILE="deobfuscated.dll";`; the script also supplies `getScriptInfo()` and
`getDescription()`.

The script checks the metadata, helper CIL and FieldRVA/ClassLayout profile,
then decodes the UTF-8 blob and appends UTF-16 strings to a rebuilt `#US` heap.
It changes each five-byte `call` to the matching five-byte `ldstr`, retaining
branch offsets, method bodies and metadata row identities. A new contiguous
metadata root is written by safely extending the last PE section. Unused
injected helper methods and their encrypted data remain in the output.

Signed, mixed-mode/native, overlay-bearing and unrecognized/malformed inputs
are rejected before saving. The bounded recognizer is specific to the tested
helper layout. It never runs a decryption method, loads the assembly into the
host CLR, or calls an external deobfuscation tool. Runtime equivalence tests
separately execute only the owned clean, obfuscated and recovered programs.

Set CMake's `XXDEBUGSCRIPT_OBFUSCAR_TOOL` to the existing official tool DLL to
enable `xxdebugscript_obfuscar_roundtrip`. The test generates two independent
obfuscated assemblies, runs both adapters, compares recovered string loads
with the clean original using `System.Reflection.Metadata`, verifies all
unrelated IL bytes and metadata tables against the obfuscated input, and
checks both program inputs. Negative controls cover clean input, damaged
headers, signed/native flags, altered helpers and invalid string ranges.
No binary fixtures or downloaded tool packages are stored in this source tree.
