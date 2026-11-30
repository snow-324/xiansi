using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.Shell;

namespace Xiansi.Guard.Platform;

/// <summary>
/// 真实回收站（Shell 的 SHFileOperation，FOF_ALLOWUNDO，无界面）。
/// SHFileOperation 在回收站放不下或该卷关闭回收站时会悄悄改成永久删除，所以执行前先查该卷的回收站设置：
/// NukeOnDelete=1 或文件超过 MaxCapacity 时直接拒绝。
/// 测试里一律用替身；真实回收站只在征得你同意后，用一个微小标记文件做一次集成测试。
/// </summary>
public sealed unsafe class ShellRecycleBin : IRecycleBin
{
    private const uint FO_DELETE = 3;
    private const ushort FOF_SILENT = 0x0004;
    private const ushort FOF_NOCONFIRMATION = 0x0010;
    private const ushort FOF_ALLOWUNDO = 0x0040;
    private const ushort FOF_NOCONFIRMMKDIR = 0x0200;
    private const ushort FOF_NOERRORUI = 0x0400;

    public void Recycle(string path)
    {
        EnsureRecyclable(path);
        var from = path + "\0\0";
        fixed (char* p = from)
        {
            var op = new SHFILEOPSTRUCTW
            {
                hwnd = HWND.Null,
                wFunc = FO_DELETE,
                pFrom = p,
                pTo = null,
                fFlags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR),
            };
            var rc = PInvoke.SHFileOperation(ref op);
            if (rc != 0 || op.fAnyOperationsAborted)
            {
                throw new GuardIoException(IoCodes.RecycleUnavailable, rc, "SHFileOperation");
            }
        }

        if (Directory.Exists(path) || File.Exists(path))
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "item still present after recycle");
        }
    }

    public bool? Contains(string originalPath) => null;

    private static void EnsureRecyclable(string path)
    {
        var volume = VolumeGuid(path);
        if (volume == null)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "volume unknown");
        }

        using var key = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{volume}");
        if (key?.GetValue("NukeOnDelete") is int nuke && nuke != 0)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "recycle bin disabled on this volume");
        }

        if (key?.GetValue("MaxCapacity") is int maxMb)
        {
            var size = File.Exists(path) ? new FileInfo(path).Length : DirSize(path);
            if (size > (long)maxMb * 1024 * 1024)
            {
                throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "item larger than recycle bin capacity");
            }
        }
    }

    private static long DirSize(string dir) =>
        new DirectoryInfo(dir).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }).Sum(f => f.Length);

    private static string? VolumeGuid(string path)
    {
        Span<char> mount = stackalloc char[300];
        if (!PInvoke.GetVolumePathName(path, mount))
        {
            return null;
        }

        var mp = new string(mount.TrimEnd('\0'));
        Span<char> name = stackalloc char[100];
        if (!PInvoke.GetVolumeNameForVolumeMountPoint(mp, name))
        {
            return null;
        }

        // \\?\Volume{GUID}\ → {GUID}
        var s = new string(name.TrimEnd('\0'));
        var i = s.IndexOf('{');
        var j = s.IndexOf('}');
        return i >= 0 && j > i ? s[i..(j + 1)] : null;
    }
}
