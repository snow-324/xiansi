using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Platform;

/// <summary>基于 Win32 句柄的文件系统适配层（见 <see cref="IGuardFileSystem"/>）。</summary>
public sealed unsafe class Win32FileSystem : IGuardFileSystem
{
    public const long FullHashLimit = 64L * 1024 * 1024;
    private const int PartialChunk = 4 * 1024 * 1024;

    private const FILE_SHARE_MODE ShareAll = FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE;
    // 不带 FILE_SHARE_DELETE：持有期间别人不能改名或删除它，因此也就不能把它偷换成链接
    private const FILE_SHARE_MODE SharePin = FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE;
    private const FILE_SHARE_MODE ShareReadOnly = FILE_SHARE_MODE.FILE_SHARE_READ;

    public bool IsFixedDrive(char drive) => Win32.IsFixedDrive(drive);

    public ProbeInfo Probe(string path)
    {
        using var h = Win32.Open(path, Win32.FILE_READ_ATTRIBUTES | Win32.SYNCHRONIZE, ShareAll, FILE_CREATION_DISPOSITION.OPEN_EXISTING, out var err);
        if (h == null)
        {
            return err is Win32.ERROR_FILE_NOT_FOUND or Win32.ERROR_PATH_NOT_FOUND ? ProbeInfo.NotFound : ProbeInfo.Failed;
        }

        try
        {
            var f = Win32.Facts(h);
            return new ProbeInfo
            {
                Status = ProbeStatus.Exists,
                IsDirectory = f.IsDirectory,
                IsReparsePoint = f.IsReparsePoint,
                LinkCount = f.LinkCount,
                FinalPath = f.FinalPath,
                VolumeSerial = f.VolumeSerial,
                FileId = f.FileId,
                Size = f.Size,
                LastWriteUtcTicks = f.LastWriteUtcTicks,
            };
        }
        catch (GuardIoException)
        {
            return ProbeInfo.Failed;
        }
    }

    public bool Exists(string path) => Probe(path).Status == ProbeStatus.Exists;

    public IReadOnlyList<DirEntry> ListDir(string dir, int max, out bool truncated)
    {
        // 先钉住目录（不共享删除），枚举期间它不能被偷换成链接
        using var pin = OpenVerified(dir, null, HandleAccess.ReadShared);
        if (!pin.Facts.IsDirectory)
        {
            throw new GuardIoException(IoCodes.Failed, 0, "not a directory");
        }

        var list = new List<DirEntry>();
        truncated = false;
        var opts = new EnumerationOptions
        {
            AttributesToSkip = 0,
            IgnoreInaccessible = true,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
        };
        foreach (var e in new DirectoryInfo(Win32.Long(dir)).EnumerateFileSystemInfos("*", opts))
        {
            if (list.Count >= max)
            {
                truncated = true;
                break;
            }

            var isDir = (e.Attributes & FileAttributes.Directory) != 0;
            list.Add(new DirEntry(
                e.Name,
                isDir,
                (e.Attributes & FileAttributes.ReparsePoint) != 0,
                isDir ? 0 : ((FileInfo)e).Length,
                new DateTimeOffset(e.LastWriteTimeUtc, TimeSpan.Zero)));
        }

        return list;
    }

    public VerifiedHandle OpenVerified(string path, string? expectedFileId, HandleAccess access)
    {
        var (desired, share) = access switch
        {
            HandleAccess.ReadExclusive => (Win32.GENERIC_READ | Win32.FILE_READ_ATTRIBUTES, ShareReadOnly),
            HandleAccess.ReadShared => (Win32.GENERIC_READ | Win32.FILE_READ_ATTRIBUTES, SharePin),
            HandleAccess.Delete => (Win32.DELETE | Win32.GENERIC_READ | Win32.FILE_READ_ATTRIBUTES | Win32.SYNCHRONIZE, ShareReadOnly),
            HandleAccess.Write => (Win32.GENERIC_READ | Win32.FILE_WRITE_DATA | Win32.FILE_APPEND_DATA | Win32.FILE_WRITE_ATTRIBUTES | Win32.DELETE, ShareReadOnly),
            _ => (Win32.FILE_READ_ATTRIBUTES | Win32.SYNCHRONIZE, ShareAll),
        };
        var h = Win32.Open(path, desired, share, FILE_CREATION_DISPOSITION.OPEN_EXISTING, out var err)
            ?? throw MapOpenError(err);
        try
        {
            var facts = Win32.Facts(h);
            Check(path, expectedFileId, facts);
            return new VerifiedHandle(h, path, facts);
        }
        catch
        {
            h.Dispose();
            throw;
        }
    }

    public VerifiedHandle CreateNew(string path, bool directory)
    {
        // RT-10：先钉住父目录（不共享删除），阻止创建前/创建中被换成 Junction
        var parent = Path.GetDirectoryName(path)
            ?? throw new GuardIoException(IoCodes.Failed, 0, "missing parent directory");
        using var parentPin = OpenVerified(parent, null, HandleAccess.ReadShared);
        if (!parentPin.Facts.IsDirectory)
        {
            throw new GuardIoException(IoCodes.Failed, 0, "parent is not a directory");
        }

        SafeFileHandle? h;
        if (directory)
        {
            fixed (char* p = Win32.Long(path))
            {
                if (!PInvoke.CreateDirectory(new PCWSTR(p), null))
                {
                    throw MapCreateError(System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
                }
            }

            h = Win32.Open(path, Win32.DELETE | Win32.GENERIC_READ | Win32.FILE_READ_ATTRIBUTES | Win32.SYNCHRONIZE, SharePin, FILE_CREATION_DISPOSITION.OPEN_EXISTING, out var err2, directory: true)
                ?? throw MapOpenError(err2);
        }
        else
        {
            h = Win32.Open(path, Win32.GENERIC_READ | Win32.FILE_WRITE_DATA | Win32.FILE_APPEND_DATA | Win32.FILE_WRITE_ATTRIBUTES | Win32.DELETE | Win32.SYNCHRONIZE, ShareReadOnly, FILE_CREATION_DISPOSITION.CREATE_NEW, out var err)
                ?? throw MapCreateError(err);
        }

        HandleFacts facts;
        try
        {
            facts = Win32.Facts(h);
        }
        catch
        {
            _ = Win32.MarkDelete(h);
            h.Dispose();
            throw;
        }

        if (!SamePath(facts.FinalPath, path) || facts.IsReparsePoint)
        {
            // 父目录在检查之后被偷换：把刚建的项删掉（它是 Guard 自己建的空项），报告竞态
            _ = Win32.MarkDelete(h);
            h.Dispose();
            throw new GuardIoException(IoCodes.Race, 0, "created item landed elsewhere");
        }

        return new VerifiedHandle(h, path, facts);
    }

    public byte[] Read(VerifiedHandle h, int maxBytes, out bool truncated)
    {
        var len = RandomAccess.GetLength(h.Handle);
        truncated = len > maxBytes;
        var n = (int)Math.Min(len, maxBytes);
        var buf = new byte[n];
        var read = 0;
        while (read < n)
        {
            var r = RandomAccess.Read(h.Handle, buf.AsSpan(read), read);
            if (r == 0)
            {
                break;
            }

            read += r;
        }

        return read == n ? buf : buf[..read];
    }

    public void Write(VerifiedHandle h, ReadOnlySpan<byte> data)
    {
        RandomAccess.SetLength(h.Handle, data.Length);
        RandomAccess.Write(h.Handle, data, 0);
        RandomAccess.FlushToDisk(h.Handle);
    }

    public string HashContent(VerifiedHandle h) => HashContent(h, CancellationToken.None);

    public string HashContent(VerifiedHandle h, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var len = RandomAccess.GetLength(h.Handle);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[262144];
        if (len <= FullHashLimit)
        {
            HashRange(h.Handle, 0, len, sha, buf, cancellationToken);
            return "full:" + Convert.ToHexStringLower(sha.GetHashAndReset());
        }

        // RT-07b：超过 64 MB 的文件优先用 NTFS USN（任何写入都会严格递增且用户态无法伪造）；
        // 若该卷未启用 USN 日志（usn == 0），退回全量 SHA-256，绝不退化为仅抽样首尾。
        if (Win32.TryReadUsn(h.Handle, out var usn) && usn > 0)
        {
            HashRange(h.Handle, 0, PartialChunk, sha, buf, cancellationToken);
            HashRange(h.Handle, len - PartialChunk, PartialChunk, sha, buf, cancellationToken);
            sha.AppendData(BitConverter.GetBytes(len));
            sha.AppendData(BitConverter.GetBytes(usn));
            return $"usn:{usn:x16}:{Convert.ToHexStringLower(sha.GetHashAndReset())}";
        }

        HashRange(h.Handle, 0, len, sha, buf, cancellationToken);
        return "full:" + Convert.ToHexStringLower(sha.GetHashAndReset());
    }

    private static void HashRange(SafeFileHandle h, long offset, long count, IncrementalHash sha, byte[] buf, CancellationToken cancellationToken)
    {
        var end = offset + count;
        while (offset < end)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var want = (int)Math.Min(buf.Length, end - offset);
            var r = RandomAccess.Read(h, buf.AsSpan(0, want), offset);
            if (r == 0)
            {
                break;
            }

            sha.AppendData(buf, 0, r);
            offset += r;
        }
    }

    public string HashDirectoryManifest(string dir, int maxEntries) =>
        HashDirectoryManifest(dir, maxEntries, CancellationToken.None);

    public string HashDirectoryManifest(string dir, int maxEntries, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var lines = new List<string>();
        Walk(dir, "", lines, maxEntries, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        lines.Sort(StringComparer.Ordinal);
        return "manifest:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', lines))));
    }

    private void Walk(string dir, string rel, List<string> lines, int max, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var opts = new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false, RecurseSubdirectories = false };
        foreach (var e in new DirectoryInfo(Win32.Long(dir)).EnumerateFileSystemInfos("*", opts))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (lines.Count >= max)
            {
                throw new GuardIoException(IoCodes.DirTooLarge);
            }

            if ((e.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new GuardIoException(IoCodes.DirHasReparse, 0, rel + e.Name);
            }

            var full = dir + "\\" + e.Name;
            var info = Probe(full);
            if (info.Status != ProbeStatus.Exists || info.IsReparsePoint)
            {
                throw new GuardIoException(IoCodes.DirHasReparse, 0, rel + e.Name);
            }

            if (info.IsDirectory)
            {
                lines.Add($"d|{rel}{e.Name}|{info.FileId}");
                Walk(full, rel + e.Name + "\\", lines, max, cancellationToken);
            }
            else
            {
                if (info.LinkCount > 1)
                {
                    throw new GuardIoException(IoCodes.DirHasHardLink, 0, rel + e.Name);
                }

                string fileHash;
                using (var fh = OpenVerified(full, info.FileId, HandleAccess.ReadShared))
                {
                    fileHash = HashContent(fh, cancellationToken);
                }

                lines.Add($"f|{rel}{e.Name}|{info.FileId}|{info.Size}|{info.LastWriteUtcTicks}|{fileHash}");
            }
        }
    }

    public void Rename(VerifiedHandle h, string newPath, bool replace)
    {
        // RT-10：改名前用不共享删除的句柄钉住目的地父目录，避免改名瞬间父目录或其上级被换成 Junction；
        // 并优先用 FILE_RENAME_INFO.RootDirectory + 相对叶子名改名。
        var dstParent = Path.GetDirectoryName(newPath)
            ?? throw new GuardIoException(IoCodes.Failed, 0, "missing destination parent");
        var leaf = Path.GetFileName(newPath);
        using var parentPin = OpenVerified(dstParent, null, HandleAccess.ReadShared);
        if (!parentPin.Facts.IsDirectory)
        {
            throw new GuardIoException(IoCodes.Failed, 0, "destination parent is not a directory");
        }

        var err = Win32.RenameRelative(h.Handle, parentPin.Handle, leaf, replace);
        if (err == 87 /* ERROR_INVALID_PARAMETER：部分文件系统驱动不支持非空 RootDirectory 时，仍在钉住父目录的前提下退回完整路径 */)
        {
            err = Win32.Rename(h.Handle, newPath, replace);
        }

        if (err != 0)
        {
            throw err switch
            {
                Win32.ERROR_FILE_EXISTS or Win32.ERROR_ALREADY_EXISTS => new GuardIoException(IoCodes.Exists, err),
                Win32.ERROR_NOT_SAME_DEVICE => new GuardIoException(IoCodes.CrossVolume, err),
                Win32.ERROR_ACCESS_DENIED => new GuardIoException(IoCodes.AccessDenied, err),
                Win32.ERROR_SHARING_VIOLATION or Win32.ERROR_LOCK_VIOLATION => new GuardIoException(IoCodes.InUse, err),
                Win32.ERROR_PATH_NOT_FOUND or Win32.ERROR_FILE_NOT_FOUND => new GuardIoException(IoCodes.NotFound, err),
                _ => new GuardIoException(IoCodes.Failed, err, Win32.Describe(err)),
            };
        }

        var facts = Win32.Facts(h.Handle);
        if (!SamePath(facts.FinalPath, newPath))
        {
            // 防御性兜底：落点仍不符则改回原处；改回失败在详情中记下当前真实位置以便告警
            var back = Win32.Rename(h.Handle, h.Path, false);
            throw new GuardIoException(IoCodes.Race, back, back == 0 ? "renamed back" : $"rename-back failed; current={facts.FinalPath}");
        }

        h.Update(newPath, facts);
    }

    public void MarkDelete(VerifiedHandle h)
    {
        var err = Win32.MarkDelete(h.Handle);
        if (err != 0)
        {
            throw new GuardIoException(err == Win32.ERROR_SHARING_VIOLATION ? IoCodes.InUse : IoCodes.Failed, err, Win32.Describe(err));
        }
    }

    public void CopyTo(VerifiedHandle src, string newPath) => CopyTo(src, newPath, CancellationToken.None);

    public void CopyTo(VerifiedHandle src, string newPath, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var dst = CreateNew(newPath, directory: false);
        var completed = false;
        try
        {
            var len = RandomAccess.GetLength(src.Handle);
            var buf = new byte[81920];
            long off = 0;
            while (off < len)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var r = RandomAccess.Read(src.Handle, buf, off);
                if (r == 0)
                {
                    break;
                }

                cancellationToken.ThrowIfCancellationRequested();
                RandomAccess.Write(dst.Handle, buf.AsSpan(0, r), off);
                off += r;
            }

            cancellationToken.ThrowIfCancellationRequested();
            RandomAccess.FlushToDisk(dst.Handle);
            completed = true;
        }
        finally
        {
            if (!completed)
            {
                try
                {
                    _ = Win32.MarkDelete(dst.Handle);
                }
                catch
                {
                }
            }
        }
    }

    private static void Check(string path, string? expectedFileId, HandleFacts f)
    {
        if (f.IsReparsePoint || !SamePath(f.FinalPath, path))
        {
            throw new GuardIoException(IoCodes.Race, 0, "final path differs");
        }

        if (expectedFileId != null && !string.Equals(expectedFileId, f.FileId, StringComparison.Ordinal))
        {
            throw new GuardIoException(IoCodes.Race, 0, "file identity changed");
        }

        if (!f.IsDirectory && f.LinkCount > 1)
        {
            throw new GuardIoException(RejectCodes.HardLink);
        }
    }

    internal static bool SamePath(string finalPath, string path) =>
        PathSyntax.FromFinalPath(finalPath, out var lp) == null
        && string.Equals(lp!.ToString(), path, StringComparison.OrdinalIgnoreCase);

    private static GuardIoException MapOpenError(int err) => err switch
    {
        Win32.ERROR_FILE_NOT_FOUND or Win32.ERROR_PATH_NOT_FOUND => new GuardIoException(IoCodes.NotFound, err),
        Win32.ERROR_SHARING_VIOLATION or Win32.ERROR_LOCK_VIOLATION => new GuardIoException(IoCodes.InUse, err),
        Win32.ERROR_ACCESS_DENIED => new GuardIoException(IoCodes.AccessDenied, err),
        _ => new GuardIoException(IoCodes.Failed, err, Win32.Describe(err)),
    };

    private static GuardIoException MapCreateError(int err) => err switch
    {
        Win32.ERROR_FILE_EXISTS or Win32.ERROR_ALREADY_EXISTS => new GuardIoException(IoCodes.Exists, err),
        _ => MapOpenError(err),
    };
}
