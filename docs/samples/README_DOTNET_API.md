# Native DotNet script API

The [compressor samples](README_DOTNET_COMPRESSORS.md) also use the static
resource and owned-buffer operations described below.

`DotNet` provides shared native PE/CLI metadata, CIL and user-string operations.
The .NET sample scripts keep their producer-specific recognizers and
decoders in JavaScript and use this API for common format operations. No method
in this API loads an assembly into a CLR or executes its code.

```javascript
function init() {
    var image = DotNet.open(true, true);
    var method = DotNet.getMethod(0x06000001);
    var methodRowSize = DotNet.rowSize(6);
    var methodFileOffset = DotNet.row(6, 1);
    DEBUGGER.log("MethodDef row bytes: " + methodRowSize);
}
```

`DotNet.open(editable = false, alignedStreams = false, stripStrongName = false)` parses the current
input file and returns its metadata snapshot. `editable=true` additionally
requires unsigned IL-only PE input, standard four/five metadata streams, no
native CLR directories or overlay, and an extendible last section. Passing
`alignedStreams=true` requires stream offsets divisible by four. Some genuine
producers use unaligned streams, so their samples leave this argument false.
All supplied options must be booleans. `stripStrongName=true` requires an editable
view and explicitly permits strong-name input. Rebuilding then clears the CLI
signed flag, signature directory/data and Assembly public-key flag/index in the
owned output. This changes assembly identity; it does not authenticate or re-sign
anything. Authenticode, native CLR directories and overlays remain unsupported
by the editable layout. The original input and original metadata view retain
the public key for producer-specific decoding. Default behavior is unchanged.

The native parser reuses xxfclib's metadata schema, table sizes and heap reader.
The shared CIL decoder/control-flow checks are implemented by xxfclib's public
`xx_dotnet_cil.h` API. UTF conversion, `#US` encoding and PE metadata rebuilding
use its public `xx_dotnet_edit.h` API; these C APIs also work without JavaScript.
The current script view uses PE/CLI input with a `#~` (or read-only `#-`) tables stream and the
`#Strings`, `#Blob`, `#GUID` and optional `#US` heaps. It does not resolve other
assemblies or restore names. Format validity does not establish a supported
obfuscator profile; scripts still validate their exact helpers and transforms.

Each script instance has its own binding. Starting another script run resets
its native metadata state. `open()` replaces the current parsed view; a failed
parse clears it. Returned JavaScript snapshots may be annotated by a script,
while native row offsets, row counts and heap bounds remain independent of
changes to snapshot arrays. Buffers returned by rebuild operations are owned
copies; changing them leaves the original input intact.

## Metadata snapshot

Row-indexed collections reserve index zero; metadata RIDs are one-based.
`image` contains:

- `rows`, `sizes`, `starts`: table row counts, row sizes and file offsets.
- `methods`: `rid`, `rva`, `impl`, `flags`, `name`, `sig`, `owner`, `code`,
  `length`, `extra`, `locals`, `il` and `targets`.
- `fields`: `flags`, `name`, `sig`, `owner`.
- `types`: `name`, `ns`, `field`, `method`; `typeRefs`: `name`, `ns`;
  `memberRefs`: `parent`, `name`, `sig`.
- `sections`, `last`, `streams`, `strHeap`, `blobHeap`, `guidHeap`, `usHeap`;
  absent `usHeap` is null.
- `fileSize`, `meta`, `metaSize`, `opt`, `cli`, `fileAlign`, `sectionAlign`,
  `ver`, `headerEnd`, `headerGrow`, `streamCount` and heap index widths
  `stringWidth`, `blobWidth`, `guidWidth`.

Name/signature fields contain heap indexes, and `owner` is a TypeDef RID.
`code` is the file offset of the first CIL instruction, while `locals` is the
local StandAloneSig token or zero. CIL instructions have `at` (method-relative
offset), `op`, `width` (whole instruction size), and `value` (unsigned four-byte
operand, zero for other operand widths). Prefixed opcodes use `0xfe00 + opcode`.
`targets` contains validated method-relative branch/switch destinations.

## Operations

| Calls | Result |
| --- | --- |
| `read(offset, width)` | Little-endian integer from the original file; width 1–8, exact JavaScript numeric range required |
| `align(value, alignment)` | Rounded-up nonnegative integer |
| `ascii(offset, text)` | Exact NUL-terminated byte-string match |
| `rva(address, count)` | File offset for one unambiguous, fully raw-backed RVA range |
| `compressed(offset, end)` | Compressed integer `{value, size}` within the specified file range |
| `stream(name, optional=false)` | Stream `{header,nameAt,offset,at,size,name}`; optional missing stream returns null |
| `idx(table)` | Width of a simple table index, 2 or 4 bytes |
| `coded(bits, tables)` | Width of a coded index; `bits` is 1–15 and `tables` is an Array of table IDs |
| `rowSize(table)` / `row(table, rid)` | Native schema row size / validated row file offset |
| `blob(index)` | Blob payload `{at, size}` after its length prefix |
| `signature(index, bytes)` / `sameBlob(a, b)` | Exact blob comparison |
| `heapName(heap, index, text)` / `stringIs(index, text)` | Bounded NUL-terminated heap-name comparison |
| `typeRefIs(token, namespace, name)` | TypeRef identity match |
| `codedTypeRefIs(value, namespace, name)` | TypeDefOrRef coded-index match against a TypeRef |
| `memberIs(token, namespace, owner, name)` | MemberRef identity match with a TypeRef owner |
| `fieldToken(token)` / `methodToken(token)` | Validated Field/MethodDef RID |
| `getMethod(token)` | Method object from the current snapshot |
| `localSignature(method, bytes)` | Exact local StandAloneSig blob comparison |
| `body(method)` | Populate CIL body, locals, instructions and targets on a method object |
| `instructions(method)` | Decode instructions and update `method.targets` |
| `opWidth(opcodeByte, prefixed)` | Operand size; `-1` for invalid opcode, `-2` for a switch |
| `codeRead(method, offset, width)` | Bounded read within the method's CIL bytes |
| `match(method, bytes)` | Exact method-body comparison; template byte `-1` is a wildcard |
| `integer(method, instruction)` | Signed `ldc.i4` value, or null for another instruction |
| `localIndex(method, instruction, store)` | Local store index (`store=true`) or local address index (`false`, `ldloca`), or `-1` |
| `branchTarget(method, instruction)` | Validated relative branch destination |
| `safeSpan(method, start, end)` | Require an instruction-aligned span with no branch entering its interior and no exception sections |
| `utf16(bytes, start, length)` | Canonical UTF8 byte range decoded to UTF16 code units |
| `userString(token)` / `userUnits(token)` | UTF16 units of a validated `#US` token |
| `userStringPool()` | Copy of the original `#US` heap, or `[0]` if absent |
| `appendString(pool, units)` | Append a UTF16 entry and return its `0x70xxxxxx` token |
| `rebuildUserStrings(pool)` | New owned DUMPER with relocated metadata and the replacement `#US` heap |

Metadata operations require an open view. `read`, `ascii`, alignment and pure
UTF/CIL helpers can work without opening metadata. Predicates return false for
valid nonmatching data. Invalid types/ranges, malformed data and unsupported
layouts throw a `DotNet:` error. Arrays must be actual Arrays, with valid byte
or UTF16 values; numeric arguments are finite nonnegative integers without
coercion. Signed CIL integer results are an exception to that nonnegative rule.
`compressed()` preserves the scripts' bounded structural decoding, including
longer encodings of small values; blob payload lookup uses xxfclib's canonical
length-prefix reader.

Limits are `0x10000000` input/rebuilt bytes, `0x1000000` metadata/CIL/US bytes,
`0x100000` rows per table and `0x10000` switch destinations. UTF8 decoding rejects
overlong sequences and invalid Unicode scalars. `#US` encoding preserves UTF16
code units, including lone surrogates, without normalization.

`rebuildUserStrings()` requires an editable view and a pool beginning with its
reserved zero byte. It preserves existing table/non-US heap bytes, adds a `#US`
stream header when needed, extends the last section and updates CLI/PE sizes.
It returns a fresh DUMPER; the script still applies its producer-specific CIL
patches and chooses the output filename with `DEBUGGER.getOption("OUTFILE")`.

```javascript
var image = DotNet.open(true);
var pool = DotNet.userStringPool();
var token = DotNet.appendString(pool, [0x0048, 0x0069]);
var output = DotNet.rebuildUserStrings(pool);
// Apply a validated producer-specific IL replacement using token here.
if (!output.save(DEBUGGER.getOption("OUTFILE"))) throw "save failed";
```

The default tests cover native API/lifecycle and CIL/encoding boundaries without
requiring a CLR. The optional public producer tests create fresh assemblies;
the [private version tests](../../private_tests/README.md) replay retained fixtures
with both adapters, an independent metadata/CIL oracle and real CLR behavior runs.

## Static compressor operations

`DotNet.openBuffer(dumper, editable=false, alignedStreams=false,
stripStrongName=false)` copies an owned DUMPER before parsing. `DotNet.read`,
metadata/RVA queries and rebuilding then use this immutable copy; later mutation
or resizing of the DUMPER does not affect the view. `Binary` continues to expose
the original target input. `DotNet.openBufferMetadata(dumper)` opens a copied
metadata-only view, including valid `#-` pointer-table layouts. These operations
never execute the copied image.

`DotNet.publicKeyToken()` returns eight SHA-1-derived token bytes from the current
Assembly public-key blob, or an empty array when no key is present. The Assembly
field always holds the full key, even in the tested SmartAssembly profile whose
PublicKey flag is clear. This differs from AssemblyRef's key/token encoding.

`DotNet.safeSpan(method,start,end,true)` additionally admits same-size rewrites
inside exception-bearing methods. It binds the original MethodDef, revalidates
all code/branch boundaries and small/fat/chained exception regions, and rejects
any try/handler/filter boundary strictly inside the replacement. Original
three-argument behavior continues to reject exception sections. The caller must
preserve span size and stack behavior; scripts use exact producer patterns.

The canonical xxfclib method reader has an explicit
`xx_dotnet_inspect_method_body_ex(...,XX_DOTNET_METHOD_BODY_ALLOW_UNALIGNED_FAT,...)`
policy for validated legacy unaligned fat headers. Its default wrapper remains
strict. Exception-section alignment follows the absolute RVA. The script
same-size span checker uses this policy for the supplied SmartAssembly 1.3 file.

`DotNet.openMetadata()` opens the same metadata snapshot without eagerly
decoding CIL bodies. `getMethod(token)` decodes a requested method on demand.
Rebuilding user strings still requires `open(true)`. `DotNet.resources()`
enumerates ManifestResource rows independently of an open snapshot, without
decoding or executing any method. `DotNet.userStringIs(token, text)` compares a
validated user-string token with a string using UTF16 code units.

`Binary.slice(offset,size)` and `DUMPER.slice(offset,size)` return independent
owned buffers; zero-length slices at EOF are valid. Their
`findBytes(offset,size,byteArray)` searches an exact, nonempty byte pattern
of at most `0x10000` bytes and returns an offset or `-1`. Invalid ranges/types
throw. No mapped target is required.

| Owned-buffer operation | Result |
| --- | --- |
| `resources()` | Manifest resources `{rid,name,flags,implementation,offset,size}`; offsets are relative to this buffer, excluding each embedded resource's four-byte length prefix |
| `resourceEntries()` | Typed `.resources` version 2 byte-array/Stream entries `{name,type,offset,size}`; never runs BinaryFormatter or resource constructors |
| `assemblyInfo()` | Metadata-only `{name,culture,version,entryToken,flags}`; `flags` is the CLI flag field |
| `isNetTypePresent(namespace,name)` | TypeDef query through xxfclib; an empty namespace skips that component |
| `decompressDeflate(maxOutput)` | Complete raw Deflate stream, with an exact compressed extent |
| `decompressGzip(maxOutput)` | Complete GZip members, including checksum/trailer validation |
| `decompressZlib(maxOutput)` | Complete RFC1950 stream, including Adler-32 and window validation |
| `decompressLzip(maxOutput)` | Complete LZip stream, including member CRC/size validation |
| `decryptAesCbc(keyBytes,ivBytes)` | AES-CBC with a 16/24/32-byte key, a 16-byte IV, and checked PKCS7 padding removal |
| `md5()` | Lowercase hexadecimal MD5 of the owned buffer for compatibility with existing file formats |
| `decryptTeaVariant(offset,size,keyWords,passes)` | In-place additive TEA variant used by AverCryptor and Pohernah, with four unsigned 32-bit key words and 8-byte blocks |
| `toAssembly(donor,entryToken)` | Owned executable assembly with a validated managed entry; adds an unsigned donor identity when the input is a netmodule |
| `saveTo(directory,relativePath)` | Creates parents and exclusively writes a validated relative file; refuses existing files, root symlinks and linked descendant directories |

Metadata/resource operations reject malformed input. Resource enumeration
returns linked resources with a nonzero `implementation`; they have no embedded
payload. The `.resources` helper deliberately supports only version 2 typed
byte arrays/Streams, not arbitrary serialized objects. Decompression returns
null for malformed/oversized streams and enforces the positive limit during
decoding, at most `0x10000000`. AES padding validation does not authenticate
plaintext; scripts validate the recovered format before saving it.

`decryptTeaVariant` returns true on success. It requires a nonempty buffer
range, 1 to 250 passes, and at most 16 million block passes per call. The
operation uses the packers' additive variant of TEA.

`toAssembly` delegates to xxfclib's `xx_dotnet_promote_module`. It requires an
unsigned IL-only editable PE layout and a supported static void/int32 entry
signature. It preserves method/resource bytes, relocates metadata when an
Assembly row is inserted, and normalizes the DLL/CLR bootstrap for executable
output. Strong names, public-key donor identities and heap-index width changes
are rejected. A pre-existing Assembly identity is preserved. These bounded
operations do not establish whole-CLR execution through xxdebug.

`DUMPER.crc32()` computes native standard CRC-32 over its complete owned buffer
through xxfclib. It takes no arguments; the empty buffer checksum is zero. The
Reactor legacy ZIP profile uses this shared primitive instead of JavaScript CRC.

`DotNet.stringReferences(index,length)` enumerates native metadata-schema string
references whose full NUL-terminated UTF-8 span overlaps the requested #Strings
index range, including aliases starting before or inside it. Results contain
`table`, `rid`, `column`, `index` and absolute file `offset`. A nonempty range
must fit the heap and exclude its reserved index zero. Invalid referenced names,
more than 0x100000 total rows or 0x10000 matching references fail explicitly.
Skater's bounded same-size private-name normalization uses this to reject edits
that would also rename unrelated metadata or shared suffix/prefix strings.

`DotNet.validateMetadata()` validates the current immutable native view's table
columns and ordinary field/method/property/local/type signatures. It returns
true or throws for invalid heap/row/coded references, malformed signatures,
unknown populated schemas, more than 0x100000 rows, missing views or arguments.
Mutable snapshot arrays cannot change this validation. It does not validate CIL,
EH control flow, resource contents, signing or opaque custom-attribute/security
payloads. Scripts must validate those separately. DNGuard uses it after deleting
an exact unused trailing invalid TypeRef, so remaining metadata/signature links
to that removed RID fail before output is saved.

`DotNet.methodSpan(methodDefToken)` returns the current immutable view's native
method extent: `rva`, `headerOffset`, `codeOffset`, `codeSize`, `totalSize`,
`localSignatureToken`, `flags`, `maxStack`, `initLocals` and
`hasExceptionHandlers`. Offsets are absolute file positions; `totalSize` includes
the header, CIL, section alignment and validated small/fat/chained EH sections.
It uses the explicit legacy unaligned-fat-header reader policy. Invalid tokens,
absent/native/runtime/PInvoke bodies, malformed sections and truncated extents
throw. Changing a script's method snapshots or a prior result cannot change
this query. This validates the native body structure, not CIL instructions or
whether another live method follows within a caller's proposed output slot.
