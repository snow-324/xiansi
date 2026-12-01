using System.Buffers.Binary;
using System.Text;

namespace Xiansi.Guard.Platform;

/// <summary>Windows 回收站 $I 元数据文件头（支持 Vista/7/8 的 v1 格式与 Windows 10/11 的 v2 格式）。</summary>
public sealed record RecycleInfoHeader(long Version, long OriginalSize, DateTimeOffset DeletedAtUtc, string OriginalPath);

/// <summary>
/// 解析 Windows 回收站 $I* 元数据文件并核验对应的 $R* 数据项（RT-01）。
/// 纯文件格式解析，便于在临时目录上用合成 $I/$R 文件做单元测试而不碰真实回收站。
/// </summary>
public static class RecycleBinInfoParser
{
    private const int V1HeaderBytes = 24;
    private const int V1PathBytes = 520; // 260 UTF-16LE chars
    private const int V2HeaderBytes = 28; // version(8) + size(8) + filetime(8) + pathChars(4)

    public static bool TryParse(ReadOnlySpan<byte> bytes, out RecycleInfoHeader? header)
    {
        header = null;
        if (bytes.Length < V1HeaderBytes)
        {
            return false;
        }

        var version = BinaryPrimitives.ReadInt64LittleEndian(bytes[0..8]);
        var size = BinaryPrimitives.ReadInt64LittleEndian(bytes[8..16]);
        var fileTime = BinaryPrimitives.ReadInt64LittleEndian(bytes[16..24]);
        if (size < 0 || fileTime < 0)
        {
            return false;
        }

        DateTimeOffset deletedUtc;
        try
        {
            deletedUtc = DateTimeOffset.FromFileTime(fileTime).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }

        string path;
        if (version == 2)
        {
            if (bytes.Length < V2HeaderBytes)
            {
                return false;
            }

            var charCount = BinaryPrimitives.ReadUInt32LittleEndian(bytes[24..28]);
            if (charCount == 0 || charCount > 32768)
            {
                return false;
            }

            var byteCount = checked((int)(charCount * 2));
            if (bytes.Length < V2HeaderBytes + byteCount)
            {
                return false;
            }

            path = DecodeUtf16Z(bytes.Slice(V2HeaderBytes, byteCount));
        }
        else if (version == 1)
        {
            var avail = Math.Min(bytes.Length - V1HeaderBytes, V1PathBytes);
            if (avail < 2)
            {
                return false;
            }

            path = DecodeUtf16Z(bytes.Slice(V1HeaderBytes, avail - (avail % 2)));
        }
        else
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        header = new RecycleInfoHeader(version, size, deletedUtc, StripExtendedPrefix(path));
        return true;
    }

    public static bool TryParseFile(string infoFilePath, out RecycleInfoHeader? header)
    {
        header = null;
        try
        {
            var bytes = File.ReadAllBytes(Win32.Long(infoFilePath));
            return TryParse(bytes, out header);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>给定回收站中的 $R… 路径，推算同目录下的 $I… 元数据文件路径。</summary>
    public static string? InfoPathForBinItem(string binItemPath)
    {
        var dir = Path.GetDirectoryName(binItemPath);
        var leaf = Path.GetFileName(binItemPath);
        if (string.IsNullOrEmpty(dir) || leaf.Length < 3 || !leaf.StartsWith("$R", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return Path.Combine(dir, "$I" + leaf[2..]);
    }

    /// <summary>给定 $I… 路径，推算同目录下的 $R… 实际内容路径。</summary>
    public static string? BinItemPathForInfo(string infoFilePath)
    {
        var dir = Path.GetDirectoryName(infoFilePath);
        var leaf = Path.GetFileName(infoFilePath);
        if (string.IsNullOrEmpty(dir) || leaf.Length < 3 || !leaf.StartsWith("$I", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return Path.Combine(dir, "$R" + leaf[2..]);
    }

    /// <summary>扫描指定回收站目录（例如 D:\$Recycle.Bin\&lt;SID&gt;），检查是否存在原路径为 <paramref name="originalPath"/> 且 $R 项仍在的记录。</summary>
    public static bool? ContainsInDirectory(string binDir, string originalPath)
    {
        if (!Directory.Exists(binDir))
        {
            return false;
        }

        var wanted = StripExtendedPrefix(originalPath).TrimEnd('\\');
        try
        {
            foreach (var infoFile in Directory.EnumerateFiles(binDir, "$I*", new EnumerationOptions { RecurseSubdirectories = false, AttributesToSkip = 0, IgnoreInaccessible = true }))
            {
                if (!TryParseFile(infoFile, out var hdr) || hdr == null)
                {
                    continue;
                }

                if (!string.Equals(hdr.OriginalPath.TrimEnd('\\'), wanted, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var binItem = BinItemPathForInfo(infoFile);
                if (binItem != null && (File.Exists(Win32.Long(binItem)) || Directory.Exists(Win32.Long(binItem))))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>生成合法的 Windows 10/11 v2 格式 $I 二进制内容（供单元测试使用）。</summary>
    internal static byte[] BuildV2(long originalSize, DateTimeOffset deletedAtUtc, string originalPath)
    {
        var pathWithNul = originalPath + "\0";
        var pathBytes = Encoding.Unicode.GetBytes(pathWithNul);
        var buf = new byte[V2HeaderBytes + pathBytes.Length];
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(0, 8), 2);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8, 8), originalSize);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(16, 8), deletedAtUtc.ToFileTime());
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), (uint)pathWithNul.Length);
        pathBytes.CopyTo(buf, V2HeaderBytes);
        return buf;
    }

    private static string DecodeUtf16Z(ReadOnlySpan<byte> bytes)
    {
        var s = Encoding.Unicode.GetString(bytes);
        var nul = s.IndexOf('\0');
        return nul >= 0 ? s[..nul] : s;
    }

    private static string StripExtendedPrefix(string path) =>
        path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
}
