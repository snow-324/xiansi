using System.Buffers.Binary;
using System.Text;

namespace Xiansi.BinScan.Tests;

/// <summary>
/// 构造符合 PE/COFF 规范的最小原生 PE32 / PE32+ 二进制字节（约 1~2 KB），
/// 支持标准导入表、延迟导入表（RVA 与 VA 两种格式）、按序号导入与任意原始字节载荷，无需引用系统 DLL。
/// </summary>
internal static class MinimalPeBuilder
{
    public sealed record ImportSpec(string DllName, IReadOnlyList<ImportEntry> Entries);

    public sealed record ImportEntry(string? Name, ushort? Ordinal)
    {
        public static ImportEntry ByName(string name) => new(name, null);
        public static ImportEntry ByOrdinal(ushort ordinal) => new(null, ordinal);
    }

    public static byte[] Build(
        bool isPe64 = true,
        IReadOnlyList<ImportSpec>? imports = null,
        IReadOnlyList<ImportSpec>? delayImports = null,
        bool delayUseRva = true,
        byte[]? extraRawPayload = null)
    {
        imports ??= [];
        delayImports ??= [];

        const int sectionRva = 0x1000;
        const int fileAlignment = 0x200;
        const int sectionAlignment = 0x1000;
        ulong imageBase = isPe64 ? 0x0000_0001_8000_0000UL : 0x1000_0000UL;
        var ptrSize = isPe64 ? 8 : 4;

        using var sec = new MemoryStream();
        int CurrentRva() => sectionRva + (int)sec.Position;

        void Align(int alignment)
        {
            var rem = (int)(sec.Position % alignment);
            if (rem != 0)
            {
                sec.Write(new byte[alignment - rem]);
            }
        }

        int WriteAsciiZ(string text)
        {
            var rva = CurrentRva();
            var bytes = Encoding.ASCII.GetBytes(text);
            sec.Write(bytes);
            sec.WriteByte(0);
            return rva;
        }

        int WriteHintName(string name)
        {
            Align(2);
            var rva = CurrentRva();
            sec.WriteByte(0);
            sec.WriteByte(0);
            var bytes = Encoding.ASCII.GetBytes(name);
            sec.Write(bytes);
            sec.WriteByte(0);
            return rva;
        }

        uint EncodeDelayAddr(int rva) =>
            delayUseRva ? (uint)rva : checked((uint)((ulong)rva + imageBase));

        // 1. 预留标准导入表与延迟导入表描述符空间
        var importDirRva = 0;
        var importDirSize = 0;
        var importDescPos = -1L;
        if (imports.Count > 0)
        {
            Align(4);
            importDescPos = sec.Position;
            importDirRva = CurrentRva();
            importDirSize = (imports.Count + 1) * 20;
            sec.Write(new byte[importDirSize]);
        }

        var delayDirRva = 0;
        var delayDirSize = 0;
        var delayDescPos = -1L;
        if (delayImports.Count > 0)
        {
            Align(4);
            delayDescPos = sec.Position;
            delayDirRva = CurrentRva();
            delayDirSize = (delayImports.Count + 1) * 32;
            sec.Write(new byte[delayDirSize]);
        }

        // 2. 写入标准导入表的 DLL 名、Hint/Name 与 Thunk 数组，然后回填描述符
        var importDescs = new List<(int OftRva, int NameRva, int FtRva)>();
        foreach (var spec in imports)
        {
            var dllNameRva = WriteAsciiZ(spec.DllName);
            var entryRvas = new List<(bool ByOrd, ushort Ord, int HintNameRva)>();
            foreach (var e in spec.Entries)
            {
                if (e.Ordinal.HasValue)
                {
                    entryRvas.Add((true, e.Ordinal.Value, 0));
                }
                else
                {
                    entryRvas.Add((false, 0, WriteHintName(e.Name!)));
                }
            }

            Align(ptrSize);
            var oftRva = CurrentRva();
            WriteThunks(sec, entryRvas, isPe64, useRva: true, imageBase);
            Align(ptrSize);
            var ftRva = CurrentRva();
            WriteThunks(sec, entryRvas, isPe64, useRva: true, imageBase);
            importDescs.Add((oftRva, dllNameRva, ftRva));
        }

        // 3. 写入延迟导入表的 DLL 名、Hint/Name 与 INT 数组，然后回填描述符
        var delayDescs = new List<(int NameRva, int IntRva)>();
        foreach (var spec in delayImports)
        {
            var dllNameRva = WriteAsciiZ(spec.DllName);
            var entryRvas = new List<(bool ByOrd, ushort Ord, int HintNameRva)>();
            foreach (var e in spec.Entries)
            {
                if (e.Ordinal.HasValue)
                {
                    entryRvas.Add((true, e.Ordinal.Value, 0));
                }
                else
                {
                    entryRvas.Add((false, 0, WriteHintName(e.Name!)));
                }
            }

            Align(ptrSize);
            var intRva = CurrentRva();
            WriteThunks(sec, entryRvas, isPe64, useRva: delayUseRva, imageBase);
            delayDescs.Add((dllNameRva, intRva));
        }

        // 4. 附加原始字节载荷（独立 ASCII / UTF-16LE 字符串等）
        if (extraRawPayload is { Length: > 0 })
        {
            Align(16);
            sec.Write(extraRawPayload);
        }

        if (sec.Length == 0)
        {
            sec.Write(new byte[16]);
        }

        var secBytes = sec.ToArray();

        // 回填标准导入表描述符
        if (importDescPos >= 0)
        {
            var off = (int)importDescPos;
            foreach (var (oft, name, ft) in importDescs)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(secBytes.AsSpan(off + 0, 4), (uint)oft);
                BinaryPrimitives.WriteUInt32LittleEndian(secBytes.AsSpan(off + 12, 4), (uint)name);
                BinaryPrimitives.WriteUInt32LittleEndian(secBytes.AsSpan(off + 16, 4), (uint)ft);
                off += 20;
            }
        }

        // 回填延迟导入表描述符
        if (delayDescPos >= 0)
        {
            var off = (int)delayDescPos;
            foreach (var (name, intRva) in delayDescs)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(secBytes.AsSpan(off + 0, 4), delayUseRva ? 1u : 0u);
                BinaryPrimitives.WriteUInt32LittleEndian(secBytes.AsSpan(off + 4, 4), EncodeDelayAddr(name));
                BinaryPrimitives.WriteUInt32LittleEndian(secBytes.AsSpan(off + 16, 4), EncodeDelayAddr(intRva));
                off += 32;
            }
        }

        var rawSecSize = AlignUp(secBytes.Length, fileAlignment);
        var virtualSecSize = AlignUp(secBytes.Length, sectionAlignment);
        var sizeOfImage = sectionRva + virtualSecSize;
        var totalSize = fileAlignment + rawSecSize;

        var pe = new byte[totalSize];
        var span = pe.AsSpan();

        // DOS Header
        span[0] = (byte)'M';
        span[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(0x3C, 4), 0x80);

        // PE Signature
        span[0x80] = (byte)'P';
        span[0x81] = (byte)'E';

        // COFF Header (0x84..0x97)
        var optSize = isPe64 ? (ushort)240 : (ushort)224;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(0x84, 2), isPe64 ? (ushort)0x8664 : (ushort)0x014C);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(0x86, 2), 1); // NumberOfSections
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(0x94, 2), optSize);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(0x96, 2), 0x2022); // Executable | LargeAddressAware | DLL

        // Optional Header (0x98..)
        const int optStart = 0x98;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(optStart + 0, 2), isPe64 ? (ushort)0x20B : (ushort)0x10B);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 32, 4), sectionAlignment);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 36, 4), fileAlignment);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(optStart + 40, 2), 6); // MajorOperatingSystemVersion
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(optStart + 48, 2), 6); // MajorSubsystemVersion
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 56, 4), (uint)sizeOfImage);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 60, 4), fileAlignment); // SizeOfHeaders
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(optStart + 68, 2), 3); // Windows CUI

        int dataDirOffset;
        if (isPe64)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(span.Slice(optStart + 24, 8), imageBase);
            BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 108, 4), 16); // NumberOfRvaAndSizes
            dataDirOffset = optStart + 112;
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 28, 4), (uint)imageBase);
            BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(optStart + 92, 4), 16); // NumberOfRvaAndSizes
            dataDirOffset = optStart + 96;
        }

        // DataDirectory[1]: Import Table
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(dataDirOffset + 1 * 8 + 0, 4), (uint)importDirRva);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(dataDirOffset + 1 * 8 + 4, 4), (uint)importDirSize);

        // DataDirectory[13]: Delay Import Table
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(dataDirOffset + 13 * 8 + 0, 4), (uint)delayDirRva);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(dataDirOffset + 13 * 8 + 4, 4), (uint)delayDirSize);

        // Section Header (.rdata)
        var secHdr = optStart + optSize;
        Encoding.ASCII.GetBytes(".rdata").CopyTo(span.Slice(secHdr, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(secHdr + 8, 4), (uint)secBytes.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(secHdr + 12, 4), sectionRva);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(secHdr + 16, 4), (uint)rawSecSize);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(secHdr + 20, 4), fileAlignment);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(secHdr + 36, 4), 0x4000_0040);

        // Copy section payload at offset 0x200
        secBytes.CopyTo(span.Slice(fileAlignment, secBytes.Length));
        return pe;
    }

    private static void WriteThunks(
        MemoryStream sec,
        List<(bool ByOrd, ushort Ord, int HintNameRva)> entries,
        bool isPe64,
        bool useRva,
        ulong imageBase)
    {
        Span<byte> buf = stackalloc byte[8];
        foreach (var (byOrd, ord, hintRva) in entries)
        {
            if (isPe64)
            {
                var val = byOrd
                    ? 0x8000_0000_0000_0000UL | ord
                    : (useRva ? (ulong)hintRva : (ulong)hintRva + imageBase);
                BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
                sec.Write(buf);
            }
            else
            {
                var val = byOrd
                    ? 0x8000_0000U | ord
                    : (useRva ? (uint)hintRva : checked((uint)((ulong)hintRva + imageBase)));
                BinaryPrimitives.WriteUInt32LittleEndian(buf[..4], val);
                sec.Write(buf[..4]);
            }
        }

        // Null terminator thunk
        sec.Write(new byte[isPe64 ? 8 : 4]);
    }

    private static int AlignUp(int value, int alignment) =>
        (value + alignment - 1) / alignment * alignment;
}
