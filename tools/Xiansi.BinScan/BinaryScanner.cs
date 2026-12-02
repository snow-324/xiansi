using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

namespace Xiansi.BinScan;

/// <summary>
/// PE 二进制扫描器：
/// - 托管程序集：扫描 P/Invoke (ImplMap) 禁用名与按序号导入、DefinePInvokeMethod/SendKeys 成员与类型引用、#US 用户字符串堆。
/// - 原生 PE（含混合模式 PE 的原生部分）：扫描标准导入表、延迟导入表（禁用名与 user32 按序号导入）、以及原始 ASCII / UTF-16 字符串。
/// </summary>
public sealed class BinaryScanner
{
    private static readonly (string Name, byte[] Ascii, byte[] Utf16)[] NativePatterns =
        ForbiddenApiCatalog.ForbiddenNativeList
            .Select(name => (name, Encoding.ASCII.GetBytes(name), Encoding.Unicode.GetBytes(name)))
            .ToArray();

    private static readonly string[] ManagedStringTokens =
        ForbiddenApiCatalog.ForbiddenNativeList.Add("SendKeys").ToArray();

    public ScanSummary ScanDirectories(IEnumerable<string> directories, AllowlistValidator allowlist)
    {
        var findings = new List<EvaluatedFinding>();
        var errors = new List<string>();
        var filesScanned = 0;

        foreach (var dir in directories)
        {
            var fullDir = Path.GetFullPath(dir);
            if (!Directory.Exists(fullDir))
            {
                errors.Add($"扫描目录不存在：{fullDir}");
                continue;
            }

            var rootLabel = DeriveRootLabel(fullDir);
            var files = Directory.EnumerateFiles(fullDir, "*", SearchOption.AllDirectories)
                .Where(p => p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                         || p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (files.Count == 0)
            {
                errors.Add($"扫描目录中未发现任何 .dll 或 .exe：{fullDir}");
                continue;
            }

            foreach (var file in files)
            {
                filesScanned++;
                var relPath = Path.GetRelativePath(fullDir, file).Replace('\\', '/');
                var rawFindings = ScanFile(file, rootLabel, relPath);
                foreach (var f in rawFindings)
                {
                    var matched = allowlist.Match(f);
                    findings.Add(new EvaluatedFinding(f, matched != null, matched));
                }
            }
        }

        return new ScanSummary(filesScanned, findings, errors);
    }

    public IReadOnlyList<ScanFinding> ScanFile(string filePath, string? rootLabel = null, string? relativePath = null)
    {
        var fileName = Path.GetFileName(filePath);
        var label = rootLabel ?? Path.GetFileName(Path.GetDirectoryName(filePath) ?? "") ?? "";
        var rel = (relativePath ?? fileName).Replace('\\', '/');
        var isFirstParty = ForbiddenApiCatalog.IsFirstPartyFile(fileName);
        var findings = new List<ScanFinding>();
        var dedup = new HashSet<(string Kind, string Api, string Detail)>();

        void Add(string kind, string api, string detail)
        {
            if (dedup.Add((kind, api, detail)))
            {
                findings.Add(new ScanFinding(label, rel, fileName, kind, api, detail, isFirstParty));
            }
        }

        byte[] rawBytes;
        try
        {
            rawBytes = File.ReadAllBytes(filePath);
        }
        catch (Exception ex)
        {
            Add(FindingKinds.ScanError, "<io>", $"无法读取文件：{ex.Message}");
            return findings;
        }

        try
        {
            using var ms = new MemoryStream(rawBytes, writable: false);
            using var pe = new PEReader(ms);
            if (pe.PEHeaders.PEHeader == null)
            {
                Add(FindingKinds.ScanError, "<pe>", "不是有效的 PE 文件（缺少 PE 可选头）");
                return findings;
            }

            var isManaged = pe.HasMetadata;
            if (isManaged)
            {
                ScanManagedMetadata(pe.GetMetadataReader(), Add);
            }

            // 原生导入表与延迟导入表：对所有原生 PE 以及混合模式 PE 均扫描（纯 IL 托管程序集也顺便扫，开销极小）
            var importApis = new HashSet<string>(StringComparer.Ordinal);
            ScanNativeImportTable(pe, Add, importApis);
            ScanNativeDelayImportTable(pe, Add, importApis);

            // 原始 ASCII / UTF-16 字符串扫描：针对原生 DLL/EXE（以及非纯 IL 的混合 PE）
            var isPureIl = isManaged
                && pe.PEHeaders.CorHeader != null
                && (pe.PEHeaders.CorHeader.Flags & CorFlags.ILOnly) != 0;

            if (!isPureIl)
            {
                ScanRawBinaryStrings(rawBytes, Add);
            }
        }
        catch (BadImageFormatException ex)
        {
            Add(FindingKinds.ScanError, "<pe>", $"PE/元数据格式损坏：{ex.Message}");
        }
        catch (Exception ex)
        {
            Add(FindingKinds.ScanError, "<scan>", $"扫描异常：{ex.Message}");
        }

        return findings;
    }

    // ------------------------------------------------------------ 托管程序集扫描

    private static void ScanManagedMetadata(MetadataReader md, Action<string, string, string> add)
    {
        // 1. P/Invoke 表 (ImplMap)：禁用名与按序号导入
        foreach (var handle in md.MethodDefinitions)
        {
            var method = md.GetMethodDefinition(handle);
            var imp = method.GetImport();
            if (imp.Name.IsNil && imp.Module.IsNil)
            {
                continue;
            }

            var modName = imp.Module.IsNil ? "" : md.GetString(md.GetModuleReference(imp.Module).Name);
            var entryName = imp.Name.IsNil ? md.GetString(method.Name) : md.GetString(imp.Name);
            var managedMethodName = md.GetString(method.Name);

            if (entryName.TrimStart().StartsWith("#", StringComparison.Ordinal))
            {
                add(FindingKinds.ManagedPInvokeOrdinal, entryName, $"{modName}!{entryName} (method {managedMethodName})");
            }
            else if (ForbiddenApiCatalog.ForbiddenNatives.Contains(entryName))
            {
                add(FindingKinds.ManagedPInvoke, entryName, $"{modName}!{entryName} (method {managedMethodName})");
            }
        }

        // 2. MemberRef：DefinePInvokeMethod、SendKeys
        foreach (var handle in md.MemberReferences)
        {
            var mr = md.GetMemberReference(handle);
            var memberName = md.GetString(mr.Name);
            var parentName = ResolveEntityName(md, mr.Parent);

            if (string.Equals(memberName, "DefinePInvokeMethod", StringComparison.Ordinal))
            {
                add(FindingKinds.ManagedMemberRef, "DefinePInvokeMethod", $"{parentName}.{memberName}");
            }

            if (IsSendKeysTypeName(parentName))
            {
                add(FindingKinds.ManagedMemberRef, "SendKeys", $"{parentName}.{memberName}");
            }
        }

        // 3. TypeRef：System.Windows.Forms.SendKeys
        foreach (var handle in md.TypeReferences)
        {
            var tr = md.GetTypeReference(handle);
            var ns = md.GetString(tr.Namespace);
            var name = md.GetString(tr.Name);
            var full = string.IsNullOrEmpty(ns) ? name : ns + "." + name;
            if (IsSendKeysTypeName(full))
            {
                add(FindingKinds.ManagedTypeRef, "SendKeys", full);
            }
        }

        // 4. 用户字符串堆 (#US)
        if (md.GetHeapSize(HeapIndex.UserString) > 1)
        {
            for (var h = MetadataTokens.UserStringHandle(1); !h.IsNil; h = md.GetNextHandle(h))
            {
                var str = md.GetUserString(h);
                if (string.IsNullOrEmpty(str))
                {
                    continue;
                }

                foreach (var token in ManagedStringTokens)
                {
                    if (ContainsWholeIdentifierToken(str, token))
                    {
                        var preview = str.Length <= 80 ? str : str[..80] + "...";
                        preview = preview.Replace("\r", "\\r").Replace("\n", "\\n");
                        add(FindingKinds.ManagedUserString, token, $"#US \"{preview}\"");
                    }
                }
            }
        }
    }

    private static string ResolveEntityName(MetadataReader md, EntityHandle parent)
    {
        if (parent.IsNil)
        {
            return "";
        }

        switch (parent.Kind)
        {
            case HandleKind.TypeReference:
            {
                var tr = md.GetTypeReference((TypeReferenceHandle)parent);
                var ns = md.GetString(tr.Namespace);
                var name = md.GetString(tr.Name);
                return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
            }
            case HandleKind.TypeDefinition:
            {
                var td = md.GetTypeDefinition((TypeDefinitionHandle)parent);
                var ns = md.GetString(td.Namespace);
                var name = md.GetString(td.Name);
                return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
            }
            case HandleKind.ModuleReference:
                return md.GetString(md.GetModuleReference((ModuleReferenceHandle)parent).Name);
            default:
                return parent.Kind.ToString();
        }
    }

    private static bool IsSendKeysTypeName(string fullName) =>
        string.Equals(fullName, "System.Windows.Forms.SendKeys", StringComparison.Ordinal)
        || string.Equals(fullName, "SendKeys", StringComparison.Ordinal);

    // ------------------------------------------------------------ 原生 PE 导入表与延迟导入表扫描

    private static void ScanNativeImportTable(PEReader pe, Action<string, string, string> add, HashSet<string> importedApis)
    {
        var opt = pe.PEHeaders.PEHeader!;
        var dir = opt.ImportTableDirectory;
        if (dir.RelativeVirtualAddress == 0 || dir.Size <= 0)
        {
            return;
        }

        var isPe64 = opt.Magic == PEMagic.PE32Plus;
        var block = pe.GetSectionData(dir.RelativeVirtualAddress);
        if (block.Length < 20)
        {
            return;
        }

        var reader = block.GetReader();
        var maxDescriptors = Math.Min(block.Length, Math.Max(dir.Size, 20)) / 20;

        for (var i = 0; i < maxDescriptors && reader.RemainingBytes >= 20; i++)
        {
            var originalFirstThunk = reader.ReadUInt32();
            _ = reader.ReadUInt32(); // TimeDateStamp
            _ = reader.ReadUInt32(); // ForwarderChain
            var nameRva = reader.ReadUInt32();
            var firstThunk = reader.ReadUInt32();

            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
            {
                break;
            }

            var dllName = ReadNullTerminatedAscii(pe, (int)nameRva);
            var thunkRva = originalFirstThunk != 0 && pe.GetSectionData((int)originalFirstThunk).Length > 0
                ? (int)originalFirstThunk
                : (int)firstThunk;
            if (thunkRva == 0)
            {
                continue;
            }

            ScanThunkArray(
                pe,
                thunkRva,
                isPe64,
                isRva: true,
                imageBase: opt.ImageBase,
                dllName,
                FindingKinds.NativeImport,
                FindingKinds.NativeImportOrdinal,
                add,
                importedApis);
        }
    }

    private static void ScanNativeDelayImportTable(PEReader pe, Action<string, string, string> add, HashSet<string> importedApis)
    {
        var opt = pe.PEHeaders.PEHeader!;
        var dir = opt.DelayImportTableDirectory;
        if (dir.RelativeVirtualAddress == 0 || dir.Size <= 0)
        {
            return;
        }

        var isPe64 = opt.Magic == PEMagic.PE32Plus;
        var block = pe.GetSectionData(dir.RelativeVirtualAddress);
        if (block.Length < 32)
        {
            return;
        }

        var reader = block.GetReader();
        var maxDescriptors = Math.Min(block.Length, Math.Max(dir.Size, 32)) / 32;

        for (var i = 0; i < maxDescriptors && reader.RemainingBytes >= 32; i++)
        {
            var attrs = reader.ReadUInt32();
            var nameAddr = reader.ReadUInt32();
            _ = reader.ReadUInt32(); // phmod
            var iatAddr = reader.ReadUInt32();
            var intAddr = reader.ReadUInt32();
            _ = reader.ReadUInt32(); // pBoundIAT
            _ = reader.ReadUInt32(); // pUnloadIAT
            _ = reader.ReadUInt32(); // dwTimeStamp

            if (nameAddr == 0 && intAddr == 0 && iatAddr == 0)
            {
                break;
            }

            var isRva = (attrs & 1) != 0;
            var nameRva = AddrToRva(nameAddr, isRva, opt.ImageBase);
            var thunkAddr = intAddr != 0 ? intAddr : iatAddr;
            var thunkRva = AddrToRva(thunkAddr, isRva, opt.ImageBase);
            if (nameRva <= 0 || thunkRva <= 0)
            {
                continue;
            }

            var dllName = ReadNullTerminatedAscii(pe, nameRva);
            ScanThunkArray(
                pe,
                thunkRva,
                isPe64,
                isRva,
                opt.ImageBase,
                dllName,
                FindingKinds.NativeDelayImport,
                FindingKinds.NativeDelayImportOrdinal,
                add,
                importedApis);
        }
    }

    private static void ScanThunkArray(
        PEReader pe,
        int thunkRva,
        bool isPe64,
        bool isRva,
        ulong imageBase,
        string dllName,
        string namedKind,
        string ordinalKind,
        Action<string, string, string> add,
        HashSet<string> importedApis)
    {
        var block = pe.GetSectionData(thunkRva);
        var entrySize = isPe64 ? 8 : 4;
        if (block.Length < entrySize)
        {
            return;
        }

        var reader = block.GetReader();
        var isUser32 = IsUser32Dll(dllName);

        while (reader.RemainingBytes >= entrySize)
        {
            bool byOrdinal;
            ushort ordinal;
            int hintNameRva;

            if (isPe64)
            {
                var thunk = reader.ReadUInt64();
                if (thunk == 0)
                {
                    break;
                }

                byOrdinal = (thunk & 0x8000_0000_0000_0000UL) != 0;
                ordinal = (ushort)(thunk & 0xFFFFUL);
                hintNameRva = byOrdinal ? 0 : (isRva ? (int)(thunk & 0x7FFF_FFFFUL) : (int)(thunk - imageBase));
            }
            else
            {
                var thunk = reader.ReadUInt32();
                if (thunk == 0)
                {
                    break;
                }

                byOrdinal = (thunk & 0x8000_0000U) != 0;
                ordinal = (ushort)(thunk & 0xFFFFU);
                hintNameRva = byOrdinal ? 0 : AddrToRva(thunk, isRva, imageBase);
            }

            if (byOrdinal)
            {
                if (isUser32)
                {
                    var ordStr = "#" + ordinal;
                    add(ordinalKind, ordStr, $"{dllName}!{ordStr}");
                }
            }
            else if (hintNameRva > 0)
            {
                // IMAGE_IMPORT_BY_NAME: 2-byte Hint + null-terminated ASCII name
                var funcName = ReadNullTerminatedAscii(pe, hintNameRva + 2);
                if (ForbiddenApiCatalog.ForbiddenNatives.Contains(funcName))
                {
                    importedApis.Add(funcName);
                    add(namedKind, funcName, $"{dllName}!{funcName}");
                }
            }
        }
    }

    private static int AddrToRva(uint addr, bool isRva, ulong imageBase)
    {
        if (isRva)
        {
            return (int)addr;
        }

        return addr >= imageBase ? (int)(addr - imageBase) : -1;
    }

    private static string ReadNullTerminatedAscii(PEReader pe, int rva)
    {
        if (rva <= 0)
        {
            return "";
        }

        var block = pe.GetSectionData(rva);
        if (block.Length == 0)
        {
            return "";
        }

        var reader = block.GetReader();
        var maxLen = Math.Min(reader.RemainingBytes, 512);
        var bytes = new byte[maxLen];
        var len = 0;
        while (len < maxLen)
        {
            var b = reader.ReadByte();
            if (b == 0)
            {
                break;
            }

            bytes[len++] = b;
        }

        return Encoding.ASCII.GetString(bytes, 0, len);
    }

    private static bool IsUser32Dll(string dllName)
    {
        var baseName = Path.GetFileName(dllName);
        return string.Equals(baseName, "user32.dll", StringComparison.OrdinalIgnoreCase)
            || string.Equals(baseName, "user32", StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------ 原生 PE 原始 ASCII / UTF-16 字符串扫描

    private static void ScanRawBinaryStrings(byte[] bytes, Action<string, string, string> add)
    {
        var span = bytes.AsSpan();
        foreach (var (name, ascii, utf16) in NativePatterns)
        {
            var asciiOffset = FindTokenAscii(span, ascii);
            if (asciiOffset >= 0)
            {
                add(FindingKinds.NativeStringAscii, name, $"ASCII @ 0x{asciiOffset:X}");
            }

            var utf16Offset = FindTokenUtf16Le(span, utf16);
            if (utf16Offset >= 0)
            {
                add(FindingKinds.NativeStringUtf16, name, $"UTF-16LE @ 0x{utf16Offset:X}");
            }
        }
    }

    private static int FindTokenAscii(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        var offset = 0;
        while (offset <= haystack.Length - needle.Length)
        {
            var idx = haystack[offset..].IndexOf(needle);
            if (idx < 0)
            {
                return -1;
            }

            var pos = offset + idx;
            var leftOk = pos == 0 || !IsAsciiLetterOrDigit(haystack[pos - 1]);
            var rightPos = pos + needle.Length;
            var rightOk = rightPos >= haystack.Length || !IsAsciiLetterOrDigit(haystack[rightPos]);
            if (leftOk && rightOk)
            {
                return pos;
            }

            offset = pos + 1;
        }

        return -1;
    }

    private static int FindTokenUtf16Le(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        var offset = 0;
        while (offset <= haystack.Length - needle.Length)
        {
            var idx = haystack[offset..].IndexOf(needle);
            if (idx < 0)
            {
                return -1;
            }

            var pos = offset + idx;
            var leftOk = pos < 2 || !IsUtf16LeAsciiLetterOrDigit(haystack[pos - 2], haystack[pos - 1]);
            var rightPos = pos + needle.Length;
            var rightOk = rightPos + 1 >= haystack.Length || !IsUtf16LeAsciiLetterOrDigit(haystack[rightPos], haystack[rightPos + 1]);
            if (leftOk && rightOk)
            {
                return pos;
            }

            offset = pos + 1;
        }

        return -1;
    }

    internal static bool ContainsWholeIdentifierToken(string text, string token)
    {
        var start = 0;
        while (start <= text.Length - token.Length)
        {
            var idx = text.IndexOf(token, start, StringComparison.Ordinal);
            if (idx < 0)
            {
                return false;
            }

            var leftOk = idx == 0 || !IsAsciiLetterOrDigitChar(text[idx - 1]);
            var end = idx + token.Length;
            var rightOk = end >= text.Length || !IsAsciiLetterOrDigitChar(text[end]);
            if (leftOk && rightOk)
            {
                return true;
            }

            start = idx + 1;
        }

        return false;
    }

    private static bool IsAsciiLetterOrDigit(byte b) =>
        (b >= (byte)'A' && b <= (byte)'Z')
        || (b >= (byte)'a' && b <= (byte)'z')
        || (b >= (byte)'0' && b <= (byte)'9');

    private static bool IsUtf16LeAsciiLetterOrDigit(byte lo, byte hi) =>
        hi == 0 && IsAsciiLetterOrDigit(lo);

    private static bool IsAsciiLetterOrDigitChar(char c) =>
        (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9');

    private static string DeriveRootLabel(string fullDir)
    {
        // 从 ...\src\Xiansi.Shell\bin\Debug\net10.0-windows 提炼出 Xiansi.Shell
        var parts = fullDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var binIdx = Array.FindIndex(parts, p => string.Equals(p, "bin", StringComparison.OrdinalIgnoreCase));
        if (binIdx > 0)
        {
            return parts[binIdx - 1];
        }

        return parts.Length > 0 ? parts[^1] : fullDir;
    }
}
