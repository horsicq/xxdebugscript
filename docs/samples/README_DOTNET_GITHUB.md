# GitHub .NET obfuscators

The [machine-readable catalogue](../../samples/dotnet/github_obfuscators.json) records a
finite GitHub search, pinned source identities, licenses, families and support
status. The search returned 938 distinct repositories; 126 main-inventory candidates were
reviewed, including 91 licensed candidates with acquired source snapshots.
Two additional classic Confuser mirrors were examined afterward and are
included separately, giving 128 catalogue entries.
A source snapshot does not establish working obfuscation or deobfuscation.
The [historical-version guide](README_DOTNET_VERSIONS.md) extends this original
baseline with additional versions, source revisions and private regression tests.
Only `tested_bounded_profile` entries have the producer/recovery/runtime proof
listed below. Other projects remain catalogued without a recovery script.

| Producer | Tested profile | Script |
| --- | --- | --- |
| Obfuscar 2.2.50 | String hiding, names preserved | [protector_Obfuscar_dotnet.ds](../../debugscripts/PE/protector_Obfuscar_dotnet.ds) |
| BitMono 0.45.0 | CallToCalli -> direct calls | [protector_BitMono_dotnet.ds](../../debugscripts/PE/protector_BitMono_dotnet.ds) |
| Obfy 1.3.0 | XOR strings | [protector_Obfy_dotnet.ds](../../debugscripts/PE/protector_Obfy_dotnet.ds) |
| Cloak, commit `48d9b44` | Integer lookup/XOR | [protector_Cloak_dotnet.ds](../../debugscripts/PE/protector_Cloak_dotnet.ds) |
| MurkyStrings, commit `b813466` | `replace[simple]`, BMP fixture | [protector_MurkyStrings_dotnet.ds](../../debugscripts/PE/protector_MurkyStrings_dotnet.ds) |
| Noisette, commit `bd31c9b` | Original engine's string/Int32 outlining | [protector_Noisette_dotnet.ds](../../debugscripts/PE/protector_Noisette_dotnet.ds) |
| LoGiC.NET v1, commit `31ea331` | Additive UTF-16 strings | [protector_LoGiC.NET_dotnet.ds](../../debugscripts/PE/protector_LoGiC.NET_dotnet.ds) |
| ConfuserEx, mkaring 1.6.0 | Constants normal/S, cfg=false, one decoder | [obfuscator_ConfuserEx_dotnet.ds](../../debugscripts/PE/obfuscator_ConfuserEx_dotnet.ds) |
| ConfuserEx, yck1509 1.0.0 | Same bounded constants profile | [obfuscator_ConfuserEx_dotnet.ds](../../debugscripts/PE/obfuscator_ConfuserEx_dotnet.ds) |
| NeoConfuserEx, commit `d3ecbe33` | Same bounded constants profile | [obfuscator_ConfuserEx_dotnet.ds](../../debugscripts/PE/obfuscator_ConfuserEx_dotnet.ds) |

Classic Confuser 1.9 (`letiemble/confuser`) has separately passed a build from
unmodified sources, real constants protection and both owned-program runtime
cases. Its different AES/MD5/64-bit constant format has no inverse script here;
the registry marks it `producer_validated_inverse_not_implemented`. The older
KenMacD mirror is incomplete. Neither mirror is advertised as a recovery profile.

These are static `.ds` transformations. No target decoder or CLR is invoked
by a script. The owned clean, protected and recovered programs are executed
separately to verify behavior. All scripts use the shared
[native DotNet API](README_DOTNET_API.md) for metadata and CIL. They provide
`getScriptInfo()`, `getDescription()` and `getDefaultOptions()`; `OUTFILE` selects
the output.
Noisette/LoGiC default to `deobfuscated.exe`; the others use `deobfuscated.dll`.
Use `--emul` or `--debug-emul` with the same script:

```sh
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/PE/protector_Obfy_dotnet.ds \
  --options 'OUTFILE="recovered.dll";' /path/to/protected.dll
```

The profiles do not restore lost identifier names or arbitrary combinations of
protections. Unused injected helpers remain. Signed, native/mixed-mode,
unrecognized helper layouts and malformed inputs fail explicitly. The
ConfuserEx script additionally requires `elements=S`, `mode=normal`,
`cfg=false`, `decoderCount=1`. It recognizes independently tested
helper templates; it does not treat arbitrary forks as equivalent.

The old ConfuserEx, Noisette and LoGiC.NET fixtures use a locally extracted
Mono 6.12 runtime and compiler, with no system installation. BitMono, Obfy,
Cloak and MurkyStrings use .NET 10. The unchanged BitMono release requires its
own embedded Costura dependency DLLs extracted beside it on Linux. Noisette's
profile host calls its original outlining API without unused Windows-only
constructor setup. LoGiC.NET's source host changes only reflection module
loading from an HINSTANCE to the original assembly's file path. Neo's host
isolates an unused plugin and handles a producer path separator issue.
These adaptations and all original source/package hashes are recorded in the
research evidence; they are not changes to the protection algorithms.

MurkyStrings' writer can corrupt split UTF-16 surrogate pairs before recovery.
The validated fixture therefore uses BMP Unicode (`Привет`, `世界`, `☀`).
The original emoji failure is retained as producer-failure evidence; the
script cannot reconstruct information already lost by the producer.

## Reproduction

Fixture generators accept existing pinned tools/source trees and explicit
external output directories:

- [make_obfuscar_fixtures.py](../../samples/make_obfuscar_fixtures.py)
- [make_dotnet_modern_fixtures.py](../../samples/make_dotnet_modern_fixtures.py): BitMono/Obfy
- [make_cloak_fixtures.py](../../samples/make_cloak_fixtures.py)
- [make_murkystrings_fixtures.py](../../samples/make_murkystrings_fixtures.py)
- [make_dotnet_legacy_fixtures.py](../../samples/make_dotnet_legacy_fixtures.py): Noisette/LoGiC
- [make_confuser_fixtures.py](../../samples/make_confuser_fixtures.py): three ConfuserEx producers

Set CMake's `XXDEBUGSCRIPT_DOTNET_GITHUB_INPUTS` to an external JSON file with
the producer/source paths to enable `xxdebugscript_dotnet_github_roundtrip`.
The test creates fresh protected programs, runs both adapters, independently
compares strings, normalized integers and resolved direct calls with the
clean program, checks all table bytes/non-US heaps, helper IL, method geometry
and unrelated original bytes, then runs both program input cases.
The existing Obfuscar-only test remains available separately.

`DUMPER.decompressLzma(maxOutput)` is a generic bounded helper for known-size
LZMA-Alone buffers. It accepts encoder streams without an end marker, requires
a known nonzero size within the caller's `maxOutput` (at most `0x10000000`),
and caps dictionaries at `0x1000000`. It returns a new owned buffer or null
and preserves its input. The ConfuserEx script normalizes its transport
header and performs key recovery in `.ds`; the C helper contains no
obfuscator-specific transform.

Compiled programs, downloaded producers, source archives and raw build output
must remain outside ownCloud. The source tree contains scripts, text manifests
and owned source generators only.
