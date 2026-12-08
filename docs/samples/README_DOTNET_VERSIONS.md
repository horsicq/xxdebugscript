# Historical .NET obfuscator versions

The [version index](../../samples/dotnet/github_obfuscator_versions.json), recorded on
2026-11-02, checks all 128 entries from the original GitHub catalogue. Public Git
queries succeeded for 122 repositories: 50 expose 479 named tags and 72 have no
named tags. Six repositories were unavailable. Histories for unversioned tools
are recorded as source revisions with commit identities, rather than invented
release numbers.

The index also contains 181 published-release records from ten complete GitHub
API histories. Release APIs for the other 118 entries returned rate-limit
errors; their successful Git tag queries do not establish complete release-asset
coverage. Source histories are bounded to the recorded depth. Obfuscar's two
official NuGet indexes additionally provide 89 `Obfuscar` and 62
`Obfuscar.GlobalTool` package versions. Discovery alone does not establish a
working producer or inverse.

The retained private corpus covers these bounded profiles:

| Producer | Validated versions or source revisions | Transform |
| --- | --- | --- |
| Obfuscar | 2.0.0–2.0.4; 2.1.0–2.1.1; 2.2.0, .1, .5, .10, .14, .15, .20, .30, .40, .49, .50; 3.0.0-beta.22 | String hiding, names preserved |
| BitMono | 0.26.0, 0.43.0, 0.44.1, 0.45.0 | CallToCalli |
| Obfy | 1.3.0 | XOR string encryption |
| Cloak | `6a847254`, `d8cdb2`, `48d9b44` | Integer lookup/XOR |
| MurkyStrings | `eb766a7`, `b813466` | Simple Replace, backslash/U+115F markers, BMP strings |
| LoGiC.NET | Releases 1.0–1.5; source `31ea331` | UTF8/UTF32 Base64, junk-filtered Base64, additive UTF16 |
| Noisette | Release 1.0.0; source `fb0ca18c`, `a1f164cb`, `bd31c9b` | String/Int32 outlining |
| ConfuserEx, mkaring | 1.1.0, 1.2.0, 1.3.0, 1.3.1, 1.4.0, 1.4.1, 1.5.0, 1.6.0 | Constants normal/S, cfg=false, one decoder |
| ConfuserEx, yck1509 | 0.1.2, 0.2.0–0.2.3, 0.3.0–0.6.0, 1.0.0 | Same bounded constants profile |
| NeoConfuserEx | Source `d3ecbe33` | Same bounded constants profile |

The eight existing `.ds` files implement these profiles. Historical helper
layouts have explicit opcode, signature and member checks; unknown layouts fail.
Names and unused helpers are retained. Scripts perform static byte/CIL recovery
through either `--emul` or `--debug-emul`; program behavior is checked separately
under the appropriate .NET or Mono runtime. This does not add managed CLR
execution to the native DebugAPI backend.

For the LoGiC.NET 1.5 full-protection profile, recovery validates the input MD5
footer, normalizes the verified pointer-sized constants to four bytes, and
regenerates the footer. Set `REPAIR_ONLY=true` and an `OUTFILE` to create a
compatible protected copy that retains its encrypted strings. Both output
modes keep the CLR startup integrity check active.

Several acquired versions did not produce valid owned fixtures. BitMono 0.35.6
hits an upstream writer error on the tested SDK10 input. Obfy 1.0.0 and 1.0.3 hit
branch-target writer errors; 1.0.6 and source tag 1.2.0 leave encrypted strings
without a working runtime decoder. Obfuscar 3.0.0-beta.1 produced an assembly
with a missing entry point. Original ConfuserEx 0.1.0/0.1.1 failed dependency
resolution on this Mono setup. Those observations are retained as failures,
not passing recovery profiles or universal claims about each release.

## Private regression tests

The opt-in [private test harness](../../private_tests/README.md) replays created files
from a retained external corpus. It verifies every file hash before execution,
runs clean and protected assemblies with distinct default/alternate inputs,
recovers through both adapters, compares application CIL and metadata with the
independent `System.Reflection.Metadata` oracle, and runs the recovered files.
Invalid-header, signed/native, clean and invalid-option inputs must be rejected.
Each run writes new output and leaves retained fixtures unchanged.

The corpus contains 77 generated fixture pairs across 59 version/revision
profiles. ConfuserEx has two independently seeded fixtures per release. Normal
builds do not need these files: `XXDEBUGSCRIPT_BUILD_PRIVATE_TESTS` defaults to
`OFF`. Enable it with `XXDEBUGSCRIPT_DOTNET_VERSION_CORPUS` pointing to an external
`corpus.json`, then run CTest's `private` label. Sample generators can also create
fresh inputs; the common public test accepts explicit historical version/source
parameters while keeping its original defaults.

Executable assemblies, downloaded producers, packages and raw builds belong
outside ownCloud. The source tree holds scripts, source and text indexes only.
