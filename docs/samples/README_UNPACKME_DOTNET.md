# UnPackMe .NET collection profiles

These scripts implement verified static inverses for the supplied legacy
collection. They preserve input files, validate the exact supported loader or
helper pattern, and write owned output buffers. No protected entry point,
protector DLL or external CLR executes during static recovery.

| Collection profile | Script | Verified transformation |
| --- | --- | --- |
| MPress 0.71 / 0.75 / 0.77 | [packer_MPRESS_dotnet.ds](../../debugscripts/PE/packer_MPRESS_dotnet.ds) | Managed block-LZ overlay |
| MPress 2.12 | [packer_MPRESS_dotnet.ds](../../debugscripts/PE/packer_MPRESS_dotnet.ds) | Managed nibble LZMAT overlay |
| NsPack 3.6 | [packer_NsPack_dotnet.ds](../../debugscripts/PE/packer_NsPack_dotnet.ds) | Native adapter descriptor and LZMA payload |
| Sixxpack 2.2 | [packer_Sixxpack_dotnet.ds](../../debugscripts/PE/packer_Sixxpack_dotnet.ds) | Appended managed LZMA payload |
| Reactor 2.0.0.1 / 2.1.5.3 a+b / 2.5.0.0 | [protector_Reactor_dotnet.ds](../../debugscripts/PE/protector_Reactor_dotnet.ds) | AES application/settings overlays, legacy ZIP and dependencies |
| CliSecure 3.2 | [protector_CliSecure_dotnet.ds](../../debugscripts/PE/protector_CliSecure_dotnet.ds) | Relocated CIL, XOR strings and verified native initializer removal |
| CliSecure 4.5 | [protector_CliSecure_dotnet.ds](../../debugscripts/PE/protector_CliSecure_dotnet.ds) | Hidden CLI, XOR method bodies and a relocatable CLR bootstrap |
| CodeVeil 1.2 | [protector_CodeVeil_dotnet.ds](../../debugscripts/PE/protector_CodeVeil_dotnet.ds) | 36 method bodies, resources, legacy EH normalization and relocatable CLR bootstrap |
| Skater Light 2.6 | [protector_Skater_dotnet.ds](../../debugscripts/PE/protector_Skater_dotnet.ds) | Two private field/method name pairs normalized; original names unavailable |
| DNGuard HVM 2.6.2.0 | [protector_DNGuard_dotnet.ds](../../debugscripts/PE/protector_DNGuard_dotnet.ds) | 11 original method bodies, six strings, resources and verified startup removal; generated private names |
| Maxtocode 3.2 | [protector_Maxtocode_dotnet.ds](../../debugscripts/PE/protector_Maxtocode_dotnet.ds) | Five encrypted method bodies, resources and verified native initializer removal |
| Phoenix Protector 1.7.0.1 | [obfuscator_PhoenixProtector_dotnet.ds](../../debugscripts/PE/obfuscator_PhoenixProtector_dotnet.ds) | Eight constant string calls, retaining identifiers |
| Smart Assembly 1.3 / 2.0 | [protector_Smart_Assembly_dotnet.ds](../../debugscripts/PE/protector_Smart_Assembly_dotnet.ds) | Ten / 227 constant string calls with explicit strong-name removal |
| dotNETZ 0.2.7 | [packer_NETZ_dotnet.ds](../../debugscripts/PE/packer_NETZ_dotnet.ds) | Original payload extraction; legacy void entry support |

These profiles cover **20 original executables** in this collection. Existing
native `packer_MPRESS_win.ds` and `packer_NsPack_win.ds` implement different Windows packer
formats; use the new managed variants for these samples. Version labels refer
to the supplied collection profiles and do not promise every product option.

All scripts provide `getScriptInfo()` (name/version), `getDescription()` and
`getDefaultOptions()`. Override values using the existing option string API.
Run from an external working directory, keeping generated executables outside
the source and research folders:

```sh
/home/hors/ownCloud_build/xxdebugscript/build/xxdebug-script --debug-emul \
  --script /home/hors/ownCloud/prepare/qt5/_mylibs/xxdebugscript/debugscripts/PE/protector_Smart_Assembly_dotnet.ds \
  --options 'OUTFILE="/home/hors/rea-work/UnPackMe_dotNET_Scripts/output/smart.exe";STRIP_STRONG_NAME=true;' \
  '/home/hors/ownCloud/prepare/research/UnPackMe Collection/dotNET/Smart Assembly 2.0/UnPackMe_Smart Assembly 2.0.exe'
```

The output parent directory must already exist. Both `--emul` and `--debug-emul`
run these static scripts without starting the protected program. Reactor's
`ADD_DEPENDENCIES` defaults to true and `OUTDIR` to `unpacked_dependencies`;
2.0 recovers `ziplib.dll` there. CliSecure's `DECRYPT_STRINGS` defaults to true.
SmartAssembly's `STRIP_STRONG_NAME=true` changes output assembly identity. The
other unrelated protections and unused helpers/resources are retained.

## Current limits

- Skater Light 2.6: original names are unavailable. The script changes only two
  exact shared private field/method name clusters to `N0001` / `N0002`, retaining
  tokens, code, other identifiers and metadata. It rejects unrelated aliases,
  reflection/name-data references and collisions. This is bounded normalization.
- DNGuard Standard 2.6: full recovery is unsupported; 47 block-cipher method
  bodies remain encrypted. `protector_DNGuard_dotnet.ds` defaults to refusing this profile.
  Explicit `STRINGS_ONLY=true` writes an **analysis-only** string inspection
  copy, retaining protected code and startup. It is not a runnable recovery.
- DNGuard HVM: seven invalid private names receive generated labels, not recovered
  original names. Two removed, malformed native helper bodies throw if called.
  Exact native bootstrap calls are removed only after original code is restored.
- Themida .NET 1.9.3.0 is deferred at the user’s request. No script is included.

Static recovery is separate from program execution. These collection payloads
are GUI applications; the bounded CLR/BCL host does not provide full WinForms.
The managed loader now supports verified unoptimized `#-` pointer tables,
while unsupported CLR/BCL services still stop execution explicitly.
Independent metadata/CIL and byte/string proofs establish the listed static
transformations; they do not claim GUI completion or restoration of unknown
original identifiers. SmartAssembly string cleanup does not remove licensing,
error reporting or every unrelated protection. Maxtocode admits only the
verified fragment algorithms/layout; other cipher and virtualized profiles fail.

## Private replay

Set `XXDEBUGSCRIPT_BUILD_PRIVATE_TESTS=ON` and
`XXDEBUGSCRIPT_DOTNET_UNPACKME_CORPUS` to the external JSON corpus described in
[private_tests/README.md](../../private_tests/README.md). Then build and run:

```sh
ctest --test-dir /home/hors/ownCloud_build/xxdebugscript/build \
  -R private_dotnet_unpackme --output-on-failure
```

The replay checks complete output hashes through both adapters, script metadata
and defaults, wrong-family rejection and input immutability. It keeps binaries
and generated runs in external directories. Research, independent inverses,
malformed-input controls and runtime limitations are recorded in
`/home/hors/ownCloud/prepare/research/UnPackMe_dotNET_Scripts/REPORT.md`.
