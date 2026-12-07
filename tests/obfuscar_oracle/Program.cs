// Independent, execution-free oracle using the installed .NET SDK metadata reader.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;

sealed record Instruction(int Offset, int Size, string Op, uint? Token, string? Literal);
sealed record Method(string Key, string Type, string Name, uint Token, string Signature,
    int BodyOffset, int IlOffset, byte[] Il, List<Instruction> Instructions);
sealed class Image : IDisposable
{
    public byte[] Data;
    public PEReader Pe;
    public MetadataReader Md;
    public List<Method> Methods = new();
    public string Mvid;
    public string Sha;
    public int MetadataOffset;
    public int MetadataSize;
    public int CliOffset;
    static readonly Dictionary<ushort, OpCode> Codes = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(f => f.FieldType == typeof(OpCode)).Select(f => (OpCode)f.GetValue(null)!)
        .ToDictionary(op => unchecked((ushort)op.Value));
    public Image(string path)
    {
        Data = File.ReadAllBytes(path);
        Pe = new PEReader(new MemoryStream(Data, false));
        if (!Pe.HasMetadata || Pe.PEHeaders.CorHeader == null) throw new Exception("missing CLI metadata");
        Md = Pe.GetMetadataReader();
        Mvid = Md.GetGuid(Md.GetModuleDefinition().Mvid).ToString();
        Sha = Convert.ToHexString(SHA256.HashData(Data)).ToLowerInvariant();
        var dir = Pe.PEHeaders.CorHeader.MetadataDirectory;
        MetadataOffset = Map(dir.RelativeVirtualAddress); MetadataSize = dir.Size;
        CliOffset = Pe.PEHeaders.CorHeaderStartOffset;
        foreach (var th in Md.TypeDefinitions)
        {
            var td = Md.GetTypeDefinition(th);
            string type = Md.GetString(td.Namespace) + "." + Md.GetString(td.Name);
            foreach (var mh in td.GetMethods())
            {
                var m = Md.GetMethodDefinition(mh); string name = Md.GetString(m.Name);
                var sig = Md.GetBlobBytes(m.Signature); string signature = Convert.ToHexString(sig);
                if (m.RelativeVirtualAddress == 0) continue;
                var body = Pe.GetMethodBody(m.RelativeVirtualAddress);
                byte[] il = body.GetILBytes() ?? Array.Empty<byte>();
                int offset = Map(m.RelativeVirtualAddress);
                int head = (Data[offset] & 3) == 2 ? 1 : ((Data[offset + 1] >> 4) * 4);
                Methods.Add(new Method(type + "::" + name + ":" + signature, type, name,
                    unchecked((uint)MetadataTokens.GetToken(mh)), signature, offset, offset + head, il, Decode(il)));
            }
        }
    }
    public int Map(int rva)
    {
        foreach (var sec in Pe.PEHeaders.SectionHeaders)
            if (rva >= sec.VirtualAddress && rva - sec.VirtualAddress < sec.SizeOfRawData)
                return checked(sec.PointerToRawData + rva - sec.VirtualAddress);
        throw new Exception("RVA is not file backed");
    }
    public static uint U32(byte[] b, int at) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(at, 4));
    List<Instruction> Decode(byte[] il)
    {
        var list = new List<Instruction>(); int at = 0;
        while (at < il.Length)
        {
            int start = at; ushort code = il[at++];
            if (code == 0xfe) { if (at == il.Length) throw new Exception("truncated opcode"); code = (ushort)(0xfe00 | il[at++]); }
            if (!Codes.TryGetValue(code, out var op)) throw new Exception("invalid opcode");
            int n = op.OperandType switch {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineBrTarget or OperandType.InlineField or OperandType.InlineI or OperandType.InlineMethod or
                OperandType.InlineSig or OperandType.InlineString or OperandType.InlineTok or OperandType.InlineType or OperandType.ShortInlineR => 4,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => checked(4 + 4 * (int)U32(il, at)),
                _ => throw new Exception("unsupported operand kind")
            };
            if (n > il.Length - at) throw new Exception("truncated operand");
            uint? token = op.OperandType is OperandType.InlineMethod or OperandType.InlineField or OperandType.InlineString or OperandType.InlineTok or OperandType.InlineType ? U32(il, at) : null;
            string? literal = null;
            if (op == OpCodes.Ldstr) {
                if ((token!.Value >> 24) != 0x70) throw new Exception("invalid ldstr token");
                literal = Md.GetUserString(MetadataTokens.UserStringHandle((int)(token.Value & 0xffffff)));
            }
            at += n; list.Add(new Instruction(start, at - start, op.Name!, token, literal));
        }
        return list;
    }
    public string TypeName(EntityHandle h) => h.Kind switch {
        HandleKind.TypeDefinition => Md.GetString(Md.GetTypeDefinition((TypeDefinitionHandle)h).Namespace) + "." + Md.GetString(Md.GetTypeDefinition((TypeDefinitionHandle)h).Name),
        HandleKind.TypeReference => Md.GetString(Md.GetTypeReference((TypeReferenceHandle)h).Namespace) + "." + Md.GetString(Md.GetTypeReference((TypeReferenceHandle)h).Name),
        HandleKind.TypeSpecification => "spec:" + Convert.ToHexString(Md.GetBlobBytes(Md.GetTypeSpecification((TypeSpecificationHandle)h).Signature)),
        _ => h.Kind.ToString()
    };
    public string CallName(uint token)
    {
        var h = MetadataTokens.EntityHandle(unchecked((int)token));
        if (h.Kind == HandleKind.MethodSpecification) return CallName(unchecked((uint)MetadataTokens.GetToken(Md.GetMethodSpecification((MethodSpecificationHandle)h).Method)));
        if (h.Kind == HandleKind.MethodDefinition) { var m = Md.GetMethodDefinition((MethodDefinitionHandle)h); return TypeName(m.GetDeclaringType()) + "::" + Md.GetString(m.Name) + ":" + Convert.ToHexString(Md.GetBlobBytes(m.Signature)); }
        if (h.Kind == HandleKind.MemberReference) { var m = Md.GetMemberReference((MemberReferenceHandle)h); return TypeName(m.Parent) + "::" + Md.GetString(m.Name) + ":" + Convert.ToHexString(Md.GetBlobBytes(m.Signature)); }
        throw new Exception("invalid call target");
    }
    public object Summary() => new { sha256 = Sha, mvid = Mvid, metadataOffset = MetadataOffset,
        metadataSize = MetadataSize, cliOffset = CliOffset,
        methods = Methods.Select(m => new { m.Key, m.Type, m.Name, m.Token, m.Signature, m.BodyOffset, m.IlOffset,
            codeSize = m.Il.Length, instructions = m.Instructions, calls = m.Instructions.Where(i => i.Op == "call" || i.Op == "callvirt" || i.Op == "newobj").Select(i => new { i.Offset, name = CallName(i.Token!.Value) }).ToArray() }).ToArray() };
    public void Dispose() => Pe.Dispose();
}
static class Program
{
    static void Require(bool b, string message) { if (!b) throw new Exception(message); }
    static object Compare(string cleanPath, string protectedPath, string recoveredPath)
    {
        using var clean = new Image(cleanPath); using var obf = new Image(protectedPath); using var recovered = new Image(recoveredPath);
        var cleanMethods = clean.Methods.ToDictionary(m => m.Key);
        var obfMethods = obf.Methods.ToDictionary(m => m.Key);
        var restored = recovered.Methods.ToDictionary(m => m.Key);
        var getters = obf.Methods.Where(m => !cleanMethods.ContainsKey(m.Key) && m.Signature == "00000E").Select(m => m.Token).ToHashSet();
        Require(getters.Count != 0, "actual obfuscation must inject string getters");
        Require(obf.Mvid == recovered.Mvid, "reconstruction changed MVID");
        Require(obf.Methods.Count == recovered.Methods.Count, "method inventory changed");
        foreach (TableIndex table in Enum.GetValues<TableIndex>())
            Require(obf.Md.GetTableRowCount(table) == recovered.Md.GetTableRowCount(table), "metadata table row count changed: " + table);
        int hiddenCalls = 0, strings = 0, modified = 0;
        foreach (var original in clean.Methods)
        {
            Require(obfMethods.ContainsKey(original.Key) && restored.ContainsKey(original.Key), "application method disappeared");
            var protectedMethod = obfMethods[original.Key]; var recoveredMethod = restored[original.Key];
            var expected = original.Instructions.Where(i => i.Op == "ldstr").Select(i => i.Literal).ToArray();
            var actual = recoveredMethod.Instructions.Where(i => i.Op == "ldstr").Select(i => i.Literal).ToArray();
            Require(expected.SequenceEqual(actual), "restored literals differ: " + original.Key);
            Require(!protectedMethod.Instructions.Any(i => i.Op == "ldstr"), "fixture string hiding was incomplete");
            strings += expected.Length;
        }
        foreach (var source in obf.Methods)
        {
            Require(restored.TryGetValue(source.Key, out var result), "protected method disappeared");
            Require(source.Il.Length == result!.Il.Length && source.IlOffset == result.IlOffset, "method geometry changed");
            var allowed = new HashSet<int>();
            foreach (var ins in source.Instructions.Where(i => i.Op == "call" && i.Token.HasValue && getters.Contains(i.Token.Value)))
            {
                Require(result.Il[ins.Offset] == 0x72 && ins.Size == 5, "protected call was not replaced by ldstr");
                for (int i = 0; i < 5; ++i) allowed.Add(ins.Offset + i);
                ++hiddenCalls;
            }
            for (int i = 0; i < source.Il.Length; ++i)
                Require(source.Il[i] == result.Il[i] || allowed.Contains(i), "unrelated IL byte changed");
            if (allowed.Count != 0) ++modified;
            Require(!result.Instructions.Any(i => i.Op == "call" && i.Token.HasValue && getters.Contains(i.Token.Value)), "hidden getter call remains");
        }
        Require(hiddenCalls == strings && strings > 0, "protected/restored string counts differ");
        return new { passed = true, applicationMethods = clean.Methods.Count, injectedGetters = getters.Count,
            hiddenCalls, restoredLiteralLoads = strings, modifiedMethods = modified, metadataTablesPreserved = true,
            unrelatedIlPreserved = true, clean = clean.Summary(), obfuscated = obf.Summary(), recovered = recovered.Summary() };
    }
    static int[] Integers(Method m) => m.Instructions.Where(i => i.Op.StartsWith("ldc.i4")).Select(i => {
        if(i.Op == "ldc.i4") return unchecked((int)Image.U32(m.Il,i.Offset+1));
        if(i.Op == "ldc.i4.s") return (int)unchecked((sbyte)m.Il[i.Offset+1]);
        if(i.Op == "ldc.i4.m1") return -1;
        return int.Parse(i.Op.Substring("ldc.i4.".Length));
    }).ToArray();
    static string[] Calls(Image image, Method m) => m.Instructions.Where(i => i.Op == "call" || i.Op == "callvirt" || i.Op == "newobj")
        .Select(i => i.Op + ":" + image.CallName(i.Token!.Value)).ToArray();
    static object CompareProfile(string profile, string cleanPath, string protectedPath, string recoveredPath)
    {
        using var clean = new Image(cleanPath); using var obf = new Image(protectedPath); using var rec = new Image(recoveredPath);
        Require(obf.Mvid == rec.Mvid && obf.Methods.Count == rec.Methods.Count,"module identity/inventory changed");
        foreach(TableIndex table in Enum.GetValues<TableIndex>()) {
            int n=obf.Md.GetTableRowCount(table), size=obf.Md.GetTableRowSize(table);
            Require(n==rec.Md.GetTableRowCount(table) && size==rec.Md.GetTableRowSize(table),"table geometry changed");
            if(n>0) Require(obf.Data.AsSpan(obf.MetadataOffset+obf.Md.GetTableMetadataOffset(table),n*size).SequenceEqual(
                rec.Data.AsSpan(rec.MetadataOffset+rec.Md.GetTableMetadataOffset(table),n*size)),"metadata table bytes changed: "+table);
        }
        foreach(var heap in new[]{HeapIndex.String,HeapIndex.Blob,HeapIndex.Guid}) {
            int n=obf.Md.GetHeapSize(heap);Require(n==rec.Md.GetHeapSize(heap),"heap size changed");
            Require(obf.Data.AsSpan(obf.MetadataOffset+obf.Md.GetHeapMetadataOffset(heap),n).SequenceEqual(
                rec.Data.AsSpan(rec.MetadataOffset+rec.Md.GetHeapMetadataOffset(heap),n)),"unrelated metadata heap changed");
        }
        var restored=rec.Methods.ToDictionary(m=>m.Token);
        var byKey=obf.Methods.GroupBy(m=>m.Key).ToDictionary(g=>g.Key,g=>g.ToArray());
        var userTokens=new HashSet<uint>();int literals=0,changed=0,integerConstants=0,directCalls=0;
        foreach(var original in clean.Methods) {
            Require(byKey.TryGetValue(original.Key,out var matches) && matches!.Length==1,"original application method missing/ambiguous");
            var before=matches![0];var after=restored[before.Token];userTokens.Add(before.Token);
            Require(original.Instructions.Where(i=>i.Op=="ldstr").Select(i=>i.Literal).SequenceEqual(after.Instructions.Where(i=>i.Op=="ldstr").Select(i=>i.Literal)),"application string values changed: "+original.Key);
            Require(Integers(original).SequenceEqual(Integers(after)),"application integer values changed: "+original.Key);
            Require(Calls(clean,original).SequenceEqual(Calls(rec,after)),"application direct-call sequence differs: "+original.Key);
            Require(!after.Instructions.Any(i=>i.Op=="calli"),"indirect call remains in owned application");
            literals+=original.Instructions.Count(i=>i.Op=="ldstr");integerConstants+=Integers(original).Length;directCalls+=Calls(clean,original).Length;
        }
        var allowed=new bool[obf.Data.Length];Array.Fill(allowed,true,0,obf.Pe.PEHeaders.PEHeader!.SizeOfHeaders);
        Array.Fill(allowed,true,obf.CliOffset+8,8);
        foreach(var before in obf.Methods) {
            Require(restored.TryGetValue(before.Token,out var after)&&before.Key==after!.Key&&before.IlOffset==after.IlOffset&&before.Il.Length==after.Il.Length,"method identity/geometry changed");
            if(userTokens.Contains(before.Token)) {Array.Fill(allowed,true,before.IlOffset,before.Il.Length);if(!before.Il.SequenceEqual(after!.Il))changed++;}
            else Require(before.Il.SequenceEqual(after!.Il),"injected helper IL changed");
        }
        Require(changed>0,"deobfuscation did not change application IL");Require(rec.Data.Length>=obf.Data.Length,"input bytes were removed");
        for(int i=0;i<obf.Data.Length;i++) Require(allowed[i]||obf.Data[i]==rec.Data[i],"unrelated original file byte changed at "+i);
        return new {passed=true,profile,applicationMethods=clean.Methods.Count,restoredLiteralLoads=literals,
            integerConstants,directCalls,changedApplicationMethods=changed,metadataTablesAndHeapsPreserved=true,
            helperIlPreserved=true,unrelatedOriginalBytesPreserved=true,cleanSha256=clean.Sha,obfuscatedSha256=obf.Sha,recoveredSha256=rec.Sha};
    }
    public static int Main(string[] args)
    {
        try {
            object result;
            if (args.Length == 2 && args[0] == "inspect") { using var image = new Image(args[1]); result = image.Summary(); }
            else if (args.Length == 4 && args[0] == "compare") result = Compare(args[1], args[2], args[3]);
            else if (args.Length == 5 && args[0] == "compare-profile") result = CompareProfile(args[1], args[2], args[3], args[4]);
            else throw new Exception("usage: oracle inspect IMAGE | compare CLEAN OBFUSCATED RECOVERED");
            Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })); return 0;
        } catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }
}
