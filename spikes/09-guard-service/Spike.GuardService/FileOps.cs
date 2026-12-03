using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;

namespace Spike.GuardService;

internal sealed record QuarantineResult(
    bool DirectMoveOk,
    string DirectNtStatusHex,
    int DirectWin32Error,
    string DirectTargetPath,
    bool FallbackRan,
    bool FallbackOk,
    string? FallbackPath,
    bool FallbackHashMatch,
    string? SourceSha256,
    string? QuarantineSha256,
    string? FallbackNote,
    string? Error);

internal sealed record RecycleVerifyResult(
    bool Ok,
    bool ReadOk,
    int ReadWin32Error,
    bool ParseOk,
    long? ParsedVersion,
    string? ParsedOriginalPath,
    long? ParsedOriginalSize,
    bool PathMatch,
    bool SizeMatch,
    string? Error);

internal static unsafe class FileOps
{
    private const uint DELETE = 0x00010000;
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint FILE_READ_DATA = 0x0001;
    private const uint FILE_ADD_FILE = 0x0002;
    private const uint FILE_TRAVERSE = 0x0020;

    private const FILE_SHARE_MODE ShareAll =
        FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE;

    public static string LongPath(string path) =>
        path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path : @"\\?\" + Path.GetFullPath(path);

    public static SafeFileHandle? OpenHandle(
        string path,
        uint desiredAccess,
        FILE_SHARE_MODE shareMode,
        FILE_CREATION_DISPOSITION disposition,
        bool backupSemantics,
        bool openReparsePoint,
        out int win32Error)
    {
        FILE_FLAGS_AND_ATTRIBUTES flags = 0;
        if (backupSemantics)
        {
            flags |= FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS;
        }

        if (openReparsePoint)
        {
            flags |= FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OPEN_REPARSE_POINT;
        }

        fixed (char* p = LongPath(path))
        {
            var h = PInvoke.CreateFile(new PCWSTR(p), desiredAccess, shareMode, null, disposition, flags, HANDLE.Null);
            if (h.IsNull || h.Value == (void*)(-1))
            {
                win32Error = Marshal.GetLastPInvokeError();
                return null;
            }

            win32Error = 0;
            return new SafeFileHandle((nint)h.Value, ownsHandle: true);
        }
    }

    /// <summary>S6.1：在已模拟用户态下，通过句柄改名。</summary>
    public static (bool Ok, int Win32Error, string? Error) RenameImpersonated(HANDLE pipeHandle, string sourcePath, string destPath)
    {
        if (!PInvoke.ImpersonateNamedPipeClient(pipeHandle))
        {
            var err = Marshal.GetLastPInvokeError();
            return (false, err, $"ImpersonateNamedPipeClient failed: {err}");
        }

        try
        {
            using var h = OpenHandle(sourcePath, DELETE | SYNCHRONIZE, ShareAll, FILE_CREATION_DISPOSITION.OPEN_EXISTING, backupSemantics: true, openReparsePoint: true, out var openErr);
            if (h == null)
            {
                return (false, openErr, $"CreateFileW(source) failed: {openErr}");
            }

            var target = LongPath(destPath);
            var size = sizeof(FILE_RENAME_INFO) + (target.Length * sizeof(char));
            var buf = new byte[size];
            fixed (byte* b = buf)
            {
                var info = (FILE_RENAME_INFO*)b;
                info->Anonymous.ReplaceIfExists = true;
                info->RootDirectory = HANDLE.Null;
                info->FileNameLength = (uint)(target.Length * sizeof(char));
                target.AsSpan().CopyTo(new Span<char>((char*)&info->FileName, target.Length));

                if (!PInvoke.SetFileInformationByHandle(h, FILE_INFO_BY_HANDLE_CLASS.FileRenameInfo, new ReadOnlySpan<byte>(b, size)))
                {
                    var renameErr = Marshal.GetLastPInvokeError();
                    return (false, renameErr, $"SetFileInformationByHandle(FileRenameInfo) failed: {renameErr}");
                }
            }

            return (true, 0, null);
        }
        finally
        {
            PInvoke.RevertToSelf();
        }
    }

    /// <summary>S6.2：模拟用户读文件，立即 RevertToSelf，然后以服务身份写进 snapshots\。</summary>
    public static (bool Ok, string? SnapshotPath, long Size, string? Sha256, int Win32Error, string? Error) SnapshotImpersonated(
        HANDLE pipeHandle,
        string sourcePath,
        string snapshotsDir,
        string snapshotName)
    {
        byte[] content;
        if (!PInvoke.ImpersonateNamedPipeClient(pipeHandle))
        {
            var err = Marshal.GetLastPInvokeError();
            return (false, null, 0, null, err, $"ImpersonateNamedPipeClient failed: {err}");
        }

        try
        {
            content = File.ReadAllBytes(LongPath(sourcePath));
        }
        catch (Exception ex)
        {
            return (false, null, 0, null, Marshal.GetLastWin32Error(), $"Read source while impersonating failed: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            PInvoke.RevertToSelf();
        }

        try
        {
            Directory.CreateDirectory(snapshotsDir);
            var dest = Path.Combine(snapshotsDir, Path.GetFileName(snapshotName));
            File.WriteAllBytes(dest, content);
            var sha = Convert.ToHexStringLower(SHA256.HashData(content));
            return (true, dest, content.Length, sha, 0, null);
        }
        catch (Exception ex)
        {
            return (false, null, 0, null, Marshal.GetLastWin32Error(), $"Write snapshot as service failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// S6.3（关键项）：隔离区跨身份搬运。
    /// 1) 模拟用户打开源文件句柄（DELETE|SYNCHRONIZE + FILE_FLAG_OPEN_REPARSE_POINT）；
    /// 2) 立即 RevertToSelf；
    /// 3) 以服务身份打开 quarantine 目录句柄，调 NtSetInformationFile(FileRenameInformation=10) 以 RootDirectory 改名进去；
    /// 4) 若失败，测试退路：模拟用户读 -> 恢复身份写 quarantine -> 核对哈希（不删原件）。
    /// </summary>
    public static QuarantineResult QuarantineCrossIdentity(HANDLE pipeHandle, string sourcePath, string quarantineDir, string leafName)
    {
        var safeLeaf = Path.GetFileName(leafName);
        var directTarget = Path.Combine(quarantineDir, safeLeaf);
        SafeFileHandle? srcHandle = null;

        if (!PInvoke.ImpersonateNamedPipeClient(pipeHandle))
        {
            var err = Marshal.GetLastPInvokeError();
            return new QuarantineResult(false, "0x00000000", err, directTarget, false, false, null, false, null, null, null, $"ImpersonateNamedPipeClient failed: {err}");
        }

        int openSrcErr;
        try
        {
            srcHandle = OpenHandle(sourcePath, DELETE | SYNCHRONIZE, ShareAll, FILE_CREATION_DISPOSITION.OPEN_EXISTING, backupSemantics: false, openReparsePoint: true, out openSrcErr);
        }
        finally
        {
            PInvoke.RevertToSelf();
        }

        if (srcHandle == null)
        {
            return new QuarantineResult(false, "0x00000000", openSrcErr, directTarget, false, false, null, false, null, null, null, $"Open source (DELETE|SYNCHRONIZE) while impersonating failed: {openSrcErr}");
        }

        int directNtStatus;
        int directWin32Err;
        bool directOk;
        try
        {
            Directory.CreateDirectory(quarantineDir);
            using var dirHandle = OpenHandle(quarantineDir, FILE_TRAVERSE | FILE_ADD_FILE | SYNCHRONIZE, ShareAll, FILE_CREATION_DISPOSITION.OPEN_EXISTING, backupSemantics: true, openReparsePoint: true, out var dirErr);
            if (dirHandle == null)
            {
                return new QuarantineResult(false, "0x00000000", dirErr, directTarget, false, false, null, false, null, null, null, $"Open quarantine dir as service failed: {dirErr}");
            }

            (directNtStatus, directWin32Err) = RenameRelativeNt(srcHandle, dirHandle, safeLeaf, replace: true);
            directOk = directNtStatus >= 0;
        }
        finally
        {
            srcHandle.Dispose();
        }

        if (directOk)
        {
            return new QuarantineResult(
                DirectMoveOk: true,
                DirectNtStatusHex: $"0x{directNtStatus:X8}",
                DirectWin32Error: 0,
                DirectTargetPath: directTarget,
                FallbackRan: false,
                FallbackOk: false,
                FallbackPath: null,
                FallbackHashMatch: false,
                SourceSha256: null,
                QuarantineSha256: null,
                FallbackNote: null,
                Error: null);
        }

        // 跨身份直接改名失败 -> 测试退路：模拟用户读内容 -> 恢复身份写入隔离区 -> 核对哈希；绝不删除原件
        byte[] sourceBytes;
        if (!PInvoke.ImpersonateNamedPipeClient(pipeHandle))
        {
            var err = Marshal.GetLastPInvokeError();
            return new QuarantineResult(false, $"0x{directNtStatus:X8}", directWin32Err, directTarget, true, false, null, false, null, null, null, $"Fallback impersonate failed: {err}");
        }

        try
        {
            sourceBytes = File.ReadAllBytes(LongPath(sourcePath));
        }
        catch (Exception ex)
        {
            return new QuarantineResult(false, $"0x{directNtStatus:X8}", directWin32Err, directTarget, true, false, null, false, null, null, null, $"Fallback read source failed: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            PInvoke.RevertToSelf();
        }

        try
        {
            var fallbackPath = Path.Combine(quarantineDir, "fallback-" + safeLeaf);
            var srcHash = Convert.ToHexStringLower(SHA256.HashData(sourceBytes));
            File.WriteAllBytes(fallbackPath, sourceBytes);
            var writtenBytes = File.ReadAllBytes(fallbackPath);
            var dstHash = Convert.ToHexStringLower(SHA256.HashData(writtenBytes));
            var match = string.Equals(srcHash, dstHash, StringComparison.Ordinal);

            return new QuarantineResult(
                DirectMoveOk: false,
                DirectNtStatusHex: $"0x{directNtStatus:X8}",
                DirectWin32Error: directWin32Err,
                DirectTargetPath: directTarget,
                FallbackRan: true,
                FallbackOk: match,
                FallbackPath: fallbackPath,
                FallbackHashMatch: match,
                SourceSha256: srcHash,
                QuarantineSha256: dstHash,
                FallbackNote: "此处应把原件送回收站（按简报要求未删除原件）",
                Error: null);
        }
        catch (Exception ex)
        {
            return new QuarantineResult(false, $"0x{directNtStatus:X8}", directWin32Err, directTarget, true, false, null, false, null, null, null, $"Fallback write quarantine failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>S6.4：模拟用户期间尝试读服务自己的 state\dpapi.bin，预期 ACCESS_DENIED。</summary>
    public static (bool Opened, int Win32Error) TryReadOwnFileWhileImpersonating(HANDLE pipeHandle, string serviceOwnFilePath)
    {
        if (!PInvoke.ImpersonateNamedPipeClient(pipeHandle))
        {
            return (false, Marshal.GetLastPInvokeError());
        }

        try
        {
            using var h = OpenHandle(serviceOwnFilePath, FILE_READ_DATA, FILE_SHARE_MODE.FILE_SHARE_READ, FILE_CREATION_DISPOSITION.OPEN_EXISTING, backupSemantics: false, openReparsePoint: true, out var err);
            return (h != null, err);
        }
        finally
        {
            PInvoke.RevertToSelf();
        }
    }

    /// <summary>S7：模拟用户读取 $I 元数据文件，恢复身份后解析并核对原路径与大小。</summary>
    public static RecycleVerifyResult VerifyRecycleInfoImpersonated(HANDLE pipeHandle, string infoPath, string expectedOriginalPath, long expectedSize)
    {
        byte[] bytes;
        if (!PInvoke.ImpersonateNamedPipeClient(pipeHandle))
        {
            var err = Marshal.GetLastPInvokeError();
            return new RecycleVerifyResult(false, false, err, false, null, null, null, false, false, $"ImpersonateNamedPipeClient failed: {err}");
        }

        try
        {
            bytes = File.ReadAllBytes(LongPath(infoPath));
        }
        catch (Exception ex)
        {
            var err = Marshal.GetLastWin32Error();
            return new RecycleVerifyResult(false, false, err, false, null, null, null, false, false, $"Read $I failed while impersonating: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            PInvoke.RevertToSelf();
        }

        if (!TryParseRecycleInfo(bytes, out var version, out var origSize, out var origPath))
        {
            return new RecycleVerifyResult(false, true, 0, false, null, null, null, false, false, "parse_$I_failed");
        }

        var normActual = StripExtendedPrefix(origPath).TrimEnd('\\');
        var normExpected = StripExtendedPrefix(expectedOriginalPath).TrimEnd('\\');
        var pathMatch = string.Equals(normActual, normExpected, StringComparison.OrdinalIgnoreCase);
        var sizeMatch = origSize == expectedSize;
        return new RecycleVerifyResult(
            Ok: pathMatch && sizeMatch,
            ReadOk: true,
            ReadWin32Error: 0,
            ParseOk: true,
            ParsedVersion: version,
            ParsedOriginalPath: origPath,
            ParsedOriginalSize: origSize,
            PathMatch: pathMatch,
            SizeMatch: sizeMatch,
            Error: pathMatch && sizeMatch ? null : $"mismatch: pathMatch={pathMatch}, sizeMatch={sizeMatch}");
    }

    private static (int NtStatus, int Win32Error) RenameRelativeNt(SafeFileHandle h, SafeFileHandle parentDir, string leafName, bool replace)
    {
        var size = sizeof(FILE_RENAME_INFO) + (leafName.Length * sizeof(char));
        var buf = new byte[size];
        fixed (byte* b = buf)
        {
            var info = (FILE_RENAME_INFO*)b;
            info->Anonymous.ReplaceIfExists = replace;
            info->RootDirectory = new HANDLE((void*)parentDir.DangerousGetHandle());
            info->FileNameLength = (uint)(leafName.Length * sizeof(char));
            leafName.AsSpan().CopyTo(new Span<char>((char*)&info->FileName, leafName.Length));

            IO_STATUS_BLOCK iosb = default;
            const int FileRenameInformation = 10;
            var status = NtSetInformationFile(h.DangerousGetHandle(), &iosb, b, (uint)size, FileRenameInformation);
            GC.KeepAlive(h);
            GC.KeepAlive(parentDir);
            var win32 = status >= 0 ? 0 : (int)RtlNtStatusToDosError(status);
            return (status, win32);
        }
    }

    private static bool TryParseRecycleInfo(ReadOnlySpan<byte> bytes, out long version, out long size, out string path)
    {
        version = 0;
        size = -1;
        path = string.Empty;
        if (bytes.Length < 24)
        {
            return false;
        }

        version = BinaryPrimitives.ReadInt64LittleEndian(bytes[0..8]);
        size = BinaryPrimitives.ReadInt64LittleEndian(bytes[8..16]);
        if (size < 0)
        {
            return false;
        }

        if (version == 2)
        {
            if (bytes.Length < 28)
            {
                return false;
            }

            var charCount = BinaryPrimitives.ReadUInt32LittleEndian(bytes[24..28]);
            if (charCount == 0 || charCount > 32768)
            {
                return false;
            }

            var byteCount = checked((int)(charCount * 2));
            if (bytes.Length < 28 + byteCount)
            {
                return false;
            }

            path = DecodeUtf16Z(bytes.Slice(28, byteCount));
        }
        else if (version == 1)
        {
            var avail = Math.Min(bytes.Length - 24, 520);
            if (avail < 2)
            {
                return false;
            }

            path = DecodeUtf16Z(bytes.Slice(24, avail - (avail % 2)));
        }
        else
        {
            return false;
        }

        path = StripExtendedPrefix(path);
        return !string.IsNullOrWhiteSpace(path);
    }

    private static string DecodeUtf16Z(ReadOnlySpan<byte> bytes)
    {
        var s = Encoding.Unicode.GetString(bytes);
        var nul = s.IndexOf('\0');
        return nul >= 0 ? s[..nul] : s;
    }

    private static string StripExtendedPrefix(string path) =>
        path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_STATUS_BLOCK
    {
        public nint Status;
        public nuint Information;
    }

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NtSetInformationFile(nint fileHandle, IO_STATUS_BLOCK* ioStatusBlock, void* fileInformation, uint length, int fileInformationClass);

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint RtlNtStatusToDosError(int status);
}
