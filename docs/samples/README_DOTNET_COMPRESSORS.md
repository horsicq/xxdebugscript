# .NET compressor unpackers

These scripts statically extract or restore the demonstrated compressor
profiles. They use native metadata, buffer, compression and cryptographic APIs;
extraction does not start the packed loader or a CLR. Both `--emul` and
`--debug-emul` adapters support these file operations.

| Script | Tested producer/profile | Default output |
| --- | --- | --- |
| [packer_NETZ_dotnet.ds](../../debugscripts/PE/packer_NETZ_dotnet.ds) | .NETZ source and 0.4.5/0.4.8, zlib/raw Deflate | `unpacked.exe` and embedded DLLs beside it |
| [packer_DotNetCompressor_dotnet.ds](../../debugscripts/PE/packer_DotNetCompressor_dotnet.ds) | TotalTechGeek source, releases 1/1.01; GZip, LZip, LZMA-Alone and nested wrappers | `unpacked.exe` |
| [protector_ConfuserEx_unpack_dotnet.ds](../../debugscripts/PE/protector_ConfuserEx_unpack_dotnet.ds) | mkaring 1.6.0 and yck1509 1.0.0 compressor, normal/dynamic and compatibility/default profiles | `unpacked/unpacked.exe` and embedded DLLs |
| [protector_Confuser_unpack_dotnet.ds](../../debugscripts/PE/protector_Confuser_unpack_dotnet.ds) | Classic Confuser 1.9 AES-CBC/LZMA compressor | `unpacked/unpacked.exe` and embedded DLLs |
| [packer_Origami_dotnet.ds](../../debugscripts/PE/packer_Origami_dotnet.ds) | Pinned Origami section/debug-data profiles | `unpacked.exe`; existing sidecar DLLs remain external |
| [packer_Costura_dotnet.ds](../../debugscripts/PE/packer_Costura_dotnet.ds) | Costura.Fody 6.2 compressed/stored managed dependencies | `unpacked_costura/unpacked.exe` and DLL/PDB resources |
| [packer_LibZ_dotnet.ds](../../debugscripts/PE/packer_LibZ_dotnet.ds) | LibZ 1.2 direct `asmz://` injection, compressed/stored | `unpacked_libz/unpacked.exe` and managed DLLs |
| [packer_DotNetSingleFile.ds](../../debugscripts/PE/packer_DotNetSingleFile.ds) | .NET SDK 10 PE/ELF apphosts, compressed/uncompressed manifest 6; older manifest layouts have schema controls | `unpacked_bundle/` |

Each script supplies `getScriptInfo()` with its name/version,
`getDescription()`, and `getDefaultOptions()`. Options use the common typed
semicolon-separated format. All scripts accept a positive bounded `MAX_OUTPUT`
(default `0x10000000`). Inspect each script's defaults for its other options.

Run from an output directory outside the source tree and synced folders:

```sh
xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/PE/packer_NETZ_dotnet.ds \
  --options 'OUTFILE="recovered.exe"; ADD_DEPENDENCIES=true;' /scratch/packed.exe

xxdebug-script --debug-emul --script /path/to/xxdebugscript/debugscripts/PE/protector_ConfuserEx_unpack_dotnet.ds \
  --options 'OUTDIR="recovered"; OUTFILE="app.exe";' /scratch/packed.exe

xxdebug-script --emul --script /path/to/xxdebugscript/debugscripts/PE/packer_DotNetSingleFile.ds \
  --options 'OUTDIR="recovered_bundle"; FRAMEWORK_DEPENDENT=true;' /scratch/apphost
```

Multi-file `saveTo` outputs create directories and refuse existing output files,
unsafe member paths, linked output roots and linked descendant directories.
Use a fresh output directory for each attempt. The `OUTFILE` parent for the
flat-file scripts must already exist. Do not place executable test outputs in
ownCloud or the research reports directory.

The Confuser compressor scripts restore executable entry-point metadata and
recover embedded dependencies. Identifier/string obfuscation applied before
compression remains. The existing [obfuscator_ConfuserEx_dotnet.ds](../../debugscripts/PE/obfuscator_ConfuserEx_dotnet.ds)
is a separate string deobfuscator. Original metadata bytes can differ after
promotion of a netmodule or upstream merging; successful extraction is not a
promise to reconstruct the exact pre-protection file.

Costura and LibZ disable their validated automatic resolver registration and
write dependencies as external DLLs. Unused embedded resources and loader
helpers remain in the main assembly. Missing-DLL controls verify the restored
program actually uses those external dependencies. LibZ container workflows
and other untested initializer profiles are rejected. Genuine PDB producer
fixtures were not part of the Costura matrix.

For SDK bundles, `FRAMEWORK_DEPENDENT=true` converts the extracted
`runtimeOptions.includedFrameworks` property into `frameworks` for execution
with an installed compatible shared runtime. The exact original configuration
is retained as `*.original.json`. All other extracted member bytes remain
unchanged. `FRAMEWORK_DEPENDENT=false` preserves every extracted member exactly;
that self-contained deployment may need its original native hosting setup.
The script does not generate an unpacked native apphost. Run the recovered
managed entry with `dotnet recovered_bundle/App.dll` when using conversion.
Windows apphost extraction was tested on Linux; native Windows apphost
execution was not tested.

Retained private tests use owned two-seed applications, resources, dependencies,
spaces/Unicode arguments and nonzero exit codes. Tests compare extracted hashes,
use an independent .NET metadata/resource oracle, and run recovered files with
Mono or .NET. Packed input files with unsupported Linux loaders can still have
working recovered payloads. Origami never embedded the dependency sidecars in
these profiles, so their independently recorded originals are supplied only
after extraction for the runtime check.

See [private test instructions](../../private_tests/README.md) and the
[native API](README_DOTNET_API.md). Full acquisition, commands, results and
limitations are recorded under the external research target
`/home/hors/ownCloud/prepare/research/DotNet_Compressor_Unpackers/`.
