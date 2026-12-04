using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;

namespace Xiansi.Guard.Platform;

/// <summary>底层 IO 失败。<see cref="Code"/> 是对外的稳定代码。</summary>
public sealed class GuardIoException : Exception
{
    public GuardIoException(string code, int win32Error = 0, string? detail = null)
        : base(detail == null ? $"{code} (win32={win32Error})" : $"{code}: {detail} (win32={win32Error})")
    {
        Code = code;
        Win32Error = win32Error;
    }

    public string Code { get; }

    public int Win32Error { get; }
}

public static class IoCodes
{
    public const string InUse = "file_in_use";
    public const string Race = "path_changed_during_operation";
    public const string Exists = "target_exists";
    public const string NotFound = "path_not_found";
    public const string AccessDenied = "access_denied";
    public const string CrossVolume = "cross_volume";
    public const string Failed = "io_failed";
    public const string TooLarge = "too_large";
    public const string DirHasReparse = "dir_contains_reparse_point";
    public const string DirHasHardLink = "dir_contains_hardlink";
    public const string DirTooLarge = "dir_too_many_entries";
    public const string RecycleUnavailable = "recycle_bin_unavailable";
    public const string RecyclePathTooLong = "recycle_path_too_long";
    public const string RecycleUnverified = "recycle_unverified";
    public const string Cancelled = "operation_cancelled";
}

/// <summary>由 Guard 打开并已核验身份的句柄（核验内容：最终路径、文件 ID、不是重解析点、硬链接数）。</summary>
public sealed class VerifiedHandle : IDisposable
{
    internal VerifiedHandle(SafeFileHandle handle, string path, HandleFacts facts)
    {
        Handle = handle;
        Path = path;
        Facts = facts;
    }

    public SafeFileHandle Handle { get; }

    public string Path { get; private set; }

    public HandleFacts Facts { get; private set; }

    internal void Update(string path, HandleFacts facts)
    {
        Path = path;
        Facts = facts;
    }

    public void Dispose() => Handle.Dispose();
}

public sealed record HandleFacts(
    string FinalPath,
    bool IsDirectory,
    bool IsReparsePoint,
    uint LinkCount,
    ulong VolumeSerial,
    string FileId,
    long Size,
    long LastWriteUtcTicks);

/// <summary>
/// Win32 原语（经 CsWin32 生成的 P/Invoke）。所有打开都带 FILE_FLAG_OPEN_REPARSE_POINT（不跟随链接）和
/// FILE_FLAG_BACKUP_SEMANTICS（能打开目录），并用 \\?\ 前缀绕开 Win32 的路径「修正」。
/// </summary>
internal static unsafe class Win32
{
    public const uint FILE_READ_ATTRIBUTES = 0x0080;
    public const uint FILE_READ_DATA = 0x0001;
    public const uint FILE_WRITE_DATA = 0x0002;
    public const uint FILE_APPEND_DATA = 0x0004;
    public const uint FILE_WRITE_ATTRIBUTES = 0x0100;
    public const uint DELETE = 0x00010000;
    public const uint SYNCHRONIZE = 0x00100000;
    public const uint GENERIC_READ = 0x80000000;

    public const int ERROR_FILE_NOT_FOUND = 2;
    public const int ERROR_PATH_NOT_FOUND = 3;
    public const int ERROR_ACCESS_DENIED = 5;
    public const int ERROR_SHARING_VIOLATION = 32;
    public const int ERROR_LOCK_VIOLATION = 33;
    public const int ERROR_FILE_EXISTS = 80;
    public const int ERROR_ALREADY_EXISTS = 183;
    public const int ERROR_NOT_SAME_DEVICE = 17;
    public const int ERROR_INVALID_NAME = 123;
    public const int ERROR_BAD_NETPATH = 53;

    public static string Long(string path) => @"\\?\" + path;

    public static SafeFileHandle? Open(string path, uint access, FILE_SHARE_MODE share, FILE_CREATION_DISPOSITION disposition, out int error, bool directory = false)
    {
        var flags = FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OPEN_REPARSE_POINT;
        if (directory)
        {
            flags |= FILE_FLAGS_AND_ATTRIBUTES.FILE_ATTRIBUTE_DIRECTORY;
        }

        HANDLE h;
        fixed (char* p = Long(path))
        {
            h = PInvoke.CreateFile(new PCWSTR(p), access, share, null, disposition, flags, HANDLE.Null);
        }

        if (h.Value == (void*)(-1) || h.IsNull)
        {
            error = Marshal.GetLastPInvokeError();
            return null;
        }

        error = 0;
        return new SafeFileHandle((nint)h.Value, ownsHandle: true);
    }

    public static HandleFacts Facts(SafeFileHandle h)
    {
        if (!PInvoke.GetFileInformationByHandle(h, out var info))
        {
            throw new GuardIoException(IoCodes.Failed, Marshal.GetLastPInvokeError(), "GetFileInformationByHandle");
        }

        FILE_ID_INFO id;
        var span = new Span<byte>(&id, sizeof(FILE_ID_INFO));
        string fileId;
        ulong volume;
        if (PInvoke.GetFileInformationByHandleEx(h, FILE_INFO_BY_HANDLE_CLASS.FileIdInfo, span))
        {
            var bytes = new ReadOnlySpan<byte>(&id.FileId, 16);
            fileId = Convert.ToHexStringLower(bytes);
            volume = id.VolumeSerialNumber;
        }
        else
        {
            fileId = ((((ulong)info.nFileIndexHigh) << 32) | info.nFileIndexLow).ToString("x16");
            volume = info.dwVolumeSerialNumber;
        }

        var attrs = (FILE_FLAGS_AND_ATTRIBUTES)info.dwFileAttributes;
        var size = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
        var mtime = ((long)info.ftLastWriteTime.dwHighDateTime << 32) | (uint)info.ftLastWriteTime.dwLowDateTime;
        return new HandleFacts(
            FinalPath(h),
            (attrs & FILE_FLAGS_AND_ATTRIBUTES.FILE_ATTRIBUTE_DIRECTORY) != 0,
            (attrs & FILE_FLAGS_AND_ATTRIBUTES.FILE_ATTRIBUTE_REPARSE_POINT) != 0,
            info.nNumberOfLinks,
            volume,
            fileId,
            size,
            DateTime.FromFileTimeUtc(mtime).Ticks);
    }

    public static string FinalPath(SafeFileHandle h)
    {
        Span<char> buf = stackalloc char[1024];
        var n = PInvoke.GetFinalPathNameByHandle(h, buf, GETFINALPATHNAMEBYHANDLE_FLAGS.FILE_NAME_NORMALIZED | GETFINALPATHNAMEBYHANDLE_FLAGS.VOLUME_NAME_DOS);
        if (n == 0 || n >= buf.Length)
        {
            if (n >= buf.Length)
            {
                var big = new char[n + 1];
                n = PInvoke.GetFinalPathNameByHandle(h, big, GETFINALPATHNAMEBYHANDLE_FLAGS.FILE_NAME_NORMALIZED | GETFINALPATHNAMEBYHANDLE_FLAGS.VOLUME_NAME_DOS);
                if (n > 0 && n < big.Length)
                {
                    return new string(big, 0, (int)n);
                }
            }

            throw new GuardIoException(IoCodes.Failed, Marshal.GetLastPInvokeError(), "GetFinalPathNameByHandle");
        }

        return new string(buf[..(int)n]);
    }

    /// <summary>经句柄改名（不覆盖或覆盖）。目标必须是完整路径。</summary>
    public static int Rename(SafeFileHandle h, string newFullPath, bool replace)
    {
        var name = Long(newFullPath);
        return RenameCore(h, HANDLE.Null, name, replace);
    }

    /// <summary>
    /// 经句柄相对已钉住的父目录句柄改名（RT-10）：
    /// Win32 SetFileInformationByHandle(FileRenameInfo) 会在 kernelbase 层拒绝非空 RootDirectory（ERROR_INVALID_PARAMETER=87），
    /// 因此直接调用 ntdll!NtSetInformationFile(FileRenameInformation=10) 传 RootDirectory=父目录句柄 与相对叶子名，
    /// 由内核直接落入钉住的目录对象，不重走路径解析。
    /// </summary>
    public static int RenameRelative(SafeFileHandle h, SafeFileHandle parentDir, string leafName, bool replace)
    {
        var size = sizeof(FILE_RENAME_INFO) + (leafName.Length * sizeof(char));
        var buf = new byte[size];
        fixed (byte* b = buf)
        {
            var info = (FILE_RENAME_INFO*)b;
            info->Anonymous.ReplaceIfExists = replace;
            info->RootDirectory = new HANDLE((void*)parentDir.DangerousGetHandle());
            info->FileNameLength = (uint)(leafName.Length * sizeof(char));
            var dst = (char*)&info->FileName;
            leafName.AsSpan().CopyTo(new Span<char>(dst, leafName.Length));
            IO_STATUS_BLOCK iosb = default;
            const int FileRenameInformation = 10;
            var status = NtSetInformationFile(h.DangerousGetHandle(), &iosb, b, (uint)size, FileRenameInformation);
            GC.KeepAlive(h);
            GC.KeepAlive(parentDir);
            return status >= 0 ? 0 : (int)RtlNtStatusToDosError(status);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_STATUS_BLOCK
    {
        public nint Status;
        public nuint Information;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtSetInformationFile(nint fileHandle, IO_STATUS_BLOCK* ioStatusBlock, void* fileInformation, uint length, int fileInformationClass);

    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);

    private static int RenameCore(SafeFileHandle h, HANDLE rootDir, string name, bool replace)
    {
        var size = sizeof(FILE_RENAME_INFO) + (name.Length * sizeof(char));
        var buf = new byte[size];
        fixed (byte* b = buf)
        {
            var info = (FILE_RENAME_INFO*)b;
            info->Anonymous.ReplaceIfExists = replace;
            info->RootDirectory = rootDir;
            info->FileNameLength = (uint)(name.Length * sizeof(char));
            var dst = (char*)&info->FileName;
            name.AsSpan().CopyTo(new Span<char>(dst, name.Length));
            if (!PInvoke.SetFileInformationByHandle(h, FILE_INFO_BY_HANDLE_CLASS.FileRenameInfo, new ReadOnlySpan<byte>(b, size)))
            {
                return Marshal.GetLastPInvokeError();
            }
        }

        return 0;
    }

    /// <summary>
    /// 读取文件的 NTFS USN（FSCTL_READ_FILE_USN_DATA）。若卷未启用 USN 日志或不支持，返回 false / usn=0。
    /// </summary>
    public static bool TryReadUsn(SafeFileHandle h, out long usn)
    {
        usn = 0;
        const uint FSCTL_READ_FILE_USN_DATA = 0x000900EB;
        Span<byte> buf = stackalloc byte[1024];
        fixed (byte* p = buf)
        {
            uint returned = 0;
            if (!PInvoke.DeviceIoControl(new HANDLE((void*)h.DangerousGetHandle()), FSCTL_READ_FILE_USN_DATA, null, 0, p, (uint)buf.Length, &returned, null)
                || returned < 40)
            {
                return false;
            }

            var majorVersion = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(4, 2));
            if (majorVersion == 2 && returned >= 40)
            {
                usn = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(buf.Slice(32, 8));
                return usn > 0;
            }

            if (majorVersion == 3 && returned >= 56)
            {
                usn = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(buf.Slice(48, 8));
                return usn > 0;
            }

            return false;
        }
    }

    /// <summary>标记删除（关闭句柄后生效）。只用于 Guard 自己刚建的临时项和你二次确认过的永久删除。</summary>
    public static int MarkDelete(SafeFileHandle h)
    {
        FILE_DISPOSITION_INFO d = default;
        d.DeleteFile = true;
        return PInvoke.SetFileInformationByHandle(h, FILE_INFO_BY_HANDLE_CLASS.FileDispositionInfo, new ReadOnlySpan<byte>(&d, sizeof(FILE_DISPOSITION_INFO)))
            ? 0
            : Marshal.GetLastPInvokeError();
    }

    public static bool IsFixedDrive(char drive) => PInvoke.GetDriveType(drive + @":\") == 3 /* DRIVE_FIXED */;

    public static string Describe(int err) => new Win32Exception(err).Message;
}
