using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Xiansi.Core.Deliverables;

/// <summary>单个源文件的安全检查与哈希结果。</summary>
public sealed record FileInspectionResult(
    bool Ok,
    string? NormalizedPath,
    string? Sha256,
    long SizeBytes,
    int HardLinkCount,
    bool IsReparsePoint,
    string? ErrorCode,
    string? ErrorMessage)
{
    public static FileInspectionResult Success(string normalizedPath, string sha256, long sizeBytes, int hardLinkCount) =>
        new(true, normalizedPath, sha256, sizeBytes, hardLinkCount, false, null, null);

    public static FileInspectionResult Failure(string code, string message, bool isReparsePoint = false, int hardLinkCount = 0) =>
        new(false, null, null, 0, hardLinkCount, isReparsePoint, code, message);
}

/// <summary>文件安全检查器抽象（允许测试确定性模拟重解析点/硬链接对抗场景）。</summary>
public interface IFileSafetyInspector
{
    FileInspectionResult InspectSourceFile(string rootDir, string filePath, long maxFileSizeBytes);

    bool HasReparsePointInPath(string rootDir, string targetPath);
}

/// <summary>
/// 平台文件安全检查器：
/// 1. 校验路径必须位于根目录之内（防穿越、防控制字符、防 NTFS ADS）；
/// 2. 沿根目录到目标文件的每一层检查 <see cref="FileAttributes.ReparsePoint"/> 与符号链接；
/// 3. 在 Windows 上经 <c>GetFileInformationByHandle</c> 核查硬链接数（必须 ≤ 1）；
/// 4. 以只读句柄流式计算 SHA-256 并核验文件大小。
/// </summary>
public sealed partial class PlatformFileSafetyInspector : IFileSafetyInspector
{
    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    public FileInspectionResult InspectSourceFile(string rootDir, string filePath, long maxFileSizeBytes)
    {
        if (string.IsNullOrWhiteSpace(rootDir) || string.IsNullOrWhiteSpace(filePath))
        {
            return FileInspectionResult.Failure("invalid_path", "路径不能为空");
        }

        if (ContainsInvalidPathTokens(filePath))
        {
            return FileInspectionResult.Failure("invalid_path", "路径包含非法字符、控制字符或备用数据流标记");
        }

        string fullRoot;
        string fullTarget;
        try
        {
            fullRoot = EnsureTrailingSeparator(Path.GetFullPath(rootDir));
            fullTarget = Path.GetFullPath(filePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return FileInspectionResult.Failure("invalid_path", "路径格式无效");
        }

        if (!fullTarget.StartsWith(fullRoot, PathComparison) || fullTarget.Length <= fullRoot.Length)
        {
            return FileInspectionResult.Failure("path_outside_playground", "源文件路径必须位于自由区目录内");
        }

        if (HasReparsePointInPath(fullRoot, fullTarget))
        {
            return FileInspectionResult.Failure("reparse_point_denied", "源文件或其父目录包含重解析点/符号链接，拒绝交付", isReparsePoint: true);
        }

        if (!File.Exists(fullTarget))
        {
            return FileInspectionResult.Failure("file_not_found", "源文件不存在或不是常规文件");
        }

        try
        {
            var attrs = File.GetAttributes(fullTarget);
            if (attrs.HasFlag(FileAttributes.Directory))
            {
                return FileInspectionResult.Failure("not_a_file", "源路径必须是文件，不能是目录");
            }

            if (attrs.HasFlag(FileAttributes.ReparsePoint))
            {
                return FileInspectionResult.Failure("reparse_point_denied", "源文件是重解析点，拒绝交付", isReparsePoint: true);
            }

            using var handle = File.OpenHandle(fullTarget, FileMode.Open, FileAccess.Read, FileShare.Read);
            var hardLinks = GetHardLinkCount(handle);
            if (hardLinks > 1)
            {
                return FileInspectionResult.Failure("hardlink_denied", $"源文件硬链接数为 {hardLinks}（上限 1），拒绝交付", hardLinkCount: hardLinks);
            }

            using var stream = new FileStream(handle, FileAccess.Read);
            var length = stream.Length;
            if (length > maxFileSizeBytes)
            {
                return FileInspectionResult.Failure("file_too_large", $"源文件大小 {length} 字节超过上限 {maxFileSizeBytes}");
            }

            var hashBytes = SHA256.HashData(stream);
            var sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
            return FileInspectionResult.Success(fullTarget, sha256, length, hardLinks);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return FileInspectionResult.Failure("file_unreadable", "无法读取源文件");
        }
    }

    public bool HasReparsePointInPath(string rootDir, string targetPath)
    {
        string fullRoot;
        string fullTarget;
        try
        {
            fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDir));
            fullTarget = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetPath));
        }
        catch
        {
            return true;
        }

        if (IsSingleEntryReparsePoint(fullRoot))
        {
            return true;
        }

        var rootWithSep = EnsureTrailingSeparator(fullRoot);
        if (!fullTarget.StartsWith(rootWithSep, PathComparison))
        {
            return false;
        }

        var relative = fullTarget[rootWithSep.Length..];
        var parts = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        var current = fullRoot;
        foreach (var part in parts)
        {
            current = Path.Combine(current, part);
            if (IsSingleEntryReparsePoint(current))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSingleEntryReparsePoint(string path)
    {
        if (!File.Exists(path) && !Directory.Exists(path))
        {
            return false;
        }

        try
        {
            var attrs = File.GetAttributes(path);
            if (attrs.HasFlag(FileAttributes.ReparsePoint))
            {
                return true;
            }

            if (File.Exists(path) && new FileInfo(path).LinkTarget != null)
            {
                return true;
            }

            if (Directory.Exists(path) && new DirectoryInfo(path).LinkTarget != null)
            {
                return true;
            }
        }
        catch
        {
            return true;
        }

        return false;
    }

    private static int GetHardLinkCount(SafeFileHandle handle)
    {
        if (!OperatingSystem.IsWindows())
        {
            return 1;
        }

        return GetFileInformationByHandle(handle, out var info)
            ? checked((int)Math.Min(info.NumberOfLinks, int.MaxValue))
            : int.MaxValue;
    }

    private static bool ContainsInvalidPathTokens(string path)
    {
        foreach (var c in path)
        {
            if (c == '\0' || char.IsControl(c))
            {
                return true;
            }
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return true;
        }

        if (OperatingSystem.IsWindows())
        {
            var colonStart = path.Length >= 2 && path[1] == ':' ? 2 : 0;
            if (path.IndexOf(':', colonStart) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    internal static string EnsureTrailingSeparator(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar) || path.EndsWith(Path.AltDirectorySeparatorChar)
            ? path
            : path + Path.DirectorySeparatorChar;

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationTimeLow;
        public uint CreationTimeHigh;
        public uint LastAccessTimeLow;
        public uint LastAccessTimeHigh;
        public uint LastWriteTimeLow;
        public uint LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);
}
