using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.JobObjects;
using Windows.Win32.UI.Shell;

namespace Xiansi.Guard.Platform;

/// <summary>回收站预检输入快照（纯数据结构，便于单元测试覆盖所有组策略、容量公式、余量与卷类型分支）。</summary>
internal sealed record RecycleVolumeFacts
{
    public required bool PolicyNoRecycleFiles { get; init; }
    public required int? PolicyRecycleBinSizePercent { get; init; }
    public required bool VolumeKeyExists { get; init; }
    public required bool NukeOnDelete { get; init; }
    public required int? MaxCapacityMb { get; init; }
    public required long VolumeTotalBytes { get; init; }
    public required string DriveFormat { get; init; }
    public required bool IsFixedDrive { get; init; }
}

/// <summary>
/// 真实回收站（RT-01～RT-03，红队报告第 4.3 节）：
/// 1) 完整预检：组策略 NoRecycleFiles / RecycleBinSize、缺失 MaxCapacity 时的默认容量公式、90% 余量、
///    非 NTFS/ReFS 且无注册表配置项的卷拒绝、回收站内完整路径长度 &lt; 260、遍历子项不忽略无权限目录；
/// 2) 经短命辅助进程（Xiansi.Guard.exe recycle-helper，放进 Job 对象、STA 线程）执行 IFileOperation +
///    IFileOperationProgressSink，刷新 Shell 容量缓存并隔离第三方 Shell 扩展；
/// 3) 事后解析 $I/$R 凭据；拿不到凭据返回 null（绝不当作已回收）；
/// 4) Contains 扫描 $Recycle.Bin\&lt;SID&gt;\$I* 解析原路径并核对 $R 存在。
/// </summary>
public sealed unsafe class ShellRecycleBin : IRecycleBin
{
    public const int MaxRecyclePathChars = 259; // 必须严格小于 260
    private readonly string? _helperExeOverride;
    private readonly TimeSpan _timeout;

    public ShellRecycleBin(string? helperExePath = null, TimeSpan? timeout = null)
    {
        _helperExeOverride = helperExePath;
        _timeout = timeout ?? TimeSpan.FromSeconds(60);
    }

    public void Recycle(string path)
    {
        var receipt = RecycleVerified(path, null);
        if (receipt == null)
        {
            throw new GuardIoException(IoCodes.RecycleUnverified, 0, "item removed but recycle receipt could not be verified");
        }
    }

    public RecycleReceipt? RecycleVerified(string path, string? expectedFileId = null) =>
        RecycleVerifiedCancellable(path, expectedFileId, CancellationToken.None);

    public RecycleReceipt? RecycleVerifiedCancellable(string path, string? expectedFileId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        EnsureRecyclable(path);
        cancellationToken.ThrowIfCancellationRequested();
        return InvokeHelperCancellable(path, expectedFileId, skipPrecheck: false, cancellationToken);
    }

    /// <summary>只诊断、不回收的 COM 自检（验证子进程 STA、IFileOperation、ComWrappers/QI、Advise/Unadvise 与 vtable 回调）。</summary>
    internal JsonDocument RunHelperSelfTest()
    {
        var req = JsonSerializer.Serialize(new { mode = "self-test" });
        var (exitCode, stdout, stderr) = RunHelperRaw(req);
        var line = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault(l => l.StartsWith('{'));
        if (line == null)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, exitCode, "recycle helper self-test returned no json: " + stderr);
        }

        return JsonDocument.Parse(line);
    }

    /// <summary>仅用于经用户同意后的真实回收站集成测试（报告 4.4 节第 2～4 步观察 Shell 实际行为）。</summary>
    internal RecycleReceipt? InvokeHelper(string path, string? expectedFileId, bool skipPrecheck) =>
        InvokeHelperCancellable(path, expectedFileId, skipPrecheck, CancellationToken.None);

    internal RecycleReceipt? InvokeHelperCancellable(string path, string? expectedFileId, bool skipPrecheck, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var req = JsonSerializer.Serialize(new
        {
            path,
            expected_file_id = expectedFileId,
            skip_precheck = skipPrecheck,
        });
        var (exitCode, stdout, stderr) = RunHelperRaw(req, cancellationToken);
        var line = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault(l => l.StartsWith('{'));
        if (line == null)
        {
            if (!File.Exists(Win32.Long(path)) && !Directory.Exists(Win32.Long(path)))
            {
                return null;
            }

            throw new GuardIoException(IoCodes.RecycleUnavailable, exitCode, "recycle helper returned no json: " + stderr);
        }

        using var doc = JsonDocument.Parse(line);
        var root = doc.RootElement;
        var outcome = root.GetProperty("outcome").GetString();
        var reason = root.TryGetProperty("reason", out var rv) ? rv.GetString() : null;
        var code = root.TryGetProperty("code", out var cv) ? cv.GetString() : null;
        var hr = root.TryGetProperty("hr", out var hv) && hv.ValueKind == JsonValueKind.Number ? hv.GetInt32() : 0;

        return outcome switch
        {
            "recycled" => new RecycleReceipt(
                root.GetProperty("bin_item").GetString()!,
                root.GetProperty("info_file").GetString()!,
                root.GetProperty("original_path").GetString()!,
                root.GetProperty("original_size").GetInt64()),
            "deleted_unverified" => null,
            "vetoed" => throw new GuardIoException(IoCodes.RecycleUnavailable, hr, reason ?? "recycle vetoed by PreDeleteItem"),
            "precheck_failed" => throw new GuardIoException(code ?? IoCodes.RecycleUnavailable, hr, reason ?? "recycle precheck failed"),
            _ => (!File.Exists(Win32.Long(path)) && !Directory.Exists(Win32.Long(path)))
                ? null
                : throw new GuardIoException(code ?? IoCodes.RecycleUnavailable, hr, reason ?? "recycle failed"),
        };
    }

    private (int ExitCode, string Stdout, string Stderr) RunHelperRaw(string requestLine, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var exe = ResolveHelperExe();
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        psi.ArgumentList.Add("recycle-helper");

        using var job = CreateKillOnCloseJob();
        using var proc = Process.Start(psi) ?? throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "failed to launch recycle helper");
        Task<string>? stdoutTask = null;
        Task<string>? stderrTask = null;
        try
        {
            if (job != null)
            {
                _ = PInvoke.AssignProcessToJobObject(job, proc.SafeHandle);
            }

            cancellationToken.ThrowIfCancellationRequested();
            proc.StandardInput.WriteLine(requestLine);
            proc.StandardInput.Flush();
            proc.StandardInput.Close();

            stdoutTask = proc.StandardOutput.ReadToEndAsync();
            stderrTask = proc.StandardError.ReadToEndAsync();
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            linkedCts.CancelAfter(_timeout);
            try
            {
                proc.WaitForExitAsync(linkedCts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    throw new OperationCanceledException("recycle helper cancelled", cancellationToken);
                }

                throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "recycle helper timed out");
            }

            return (proc.ExitCode, stdoutTask.GetAwaiter().GetResult().Trim(), stderrTask.GetAwaiter().GetResult().Trim());
        }
        finally
        {
            if (!proc.HasExited)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
            }

            if (stdoutTask != null)
            {
                _ = stdoutTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            }

            if (stderrTask != null)
            {
                _ = stderrTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            }
        }
    }

    public bool? Contains(string originalPath)
    {
        if (string.IsNullOrEmpty(originalPath) || originalPath.Length < 3 || originalPath[1] != ':')
        {
            return null;
        }

        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (string.IsNullOrEmpty(sid))
        {
            return null;
        }

        var drive = char.ToUpperInvariant(originalPath[0]);
        var binDir = $@"{drive}:\$Recycle.Bin\{sid}";
        return RecycleBinInfoParser.ContainsInDirectory(binDir, originalPath);
    }

    /// <summary>只读查询指定卷当前回收站项数与字节数（供集成测试前后记录使用）。</summary>
    internal static (long Items, long Bytes)? QueryRecycleBin(string rootPath)
    {
        SHQUERYRBINFO info = default;
        info.cbSize = (uint)sizeof(SHQUERYRBINFO);
        var hr = PInvoke.SHQueryRecycleBin(rootPath, ref info);
        return hr.Succeeded ? (info.i64NumItems, info.i64Size) : null;
    }

    /// <summary>Windows Vista+ 默认回收站容量公式：前 40 GiB 的 10% + 其余部分的 5%。</summary>
    internal static long DefaultCapacityBytes(long volumeTotalBytes)
    {
        const long fortyGiB = 40L * 1024 * 1024 * 1024;
        if (volumeTotalBytes <= 0)
        {
            return 0;
        }

        var first = Math.Min(volumeTotalBytes, fortyGiB);
        var rest = Math.Max(0L, volumeTotalBytes - fortyGiB);
        return (first / 10) + (rest / 20);
    }

    /// <summary>纯逻辑容量与策略评估（90% 余量）：返回允许移入的最大字节数，不可回收时抛 <see cref="GuardIoException"/>。</summary>
    internal static long EvaluateVolumeLimitBytes(RecycleVolumeFacts f)
    {
        if (f.PolicyNoRecycleFiles)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "group policy NoRecycleFiles enabled");
        }

        if (!f.IsFixedDrive)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "volume is not a fixed drive");
        }

        if (!f.VolumeKeyExists
            && !string.Equals(f.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(f.DriveFormat, "ReFS", StringComparison.OrdinalIgnoreCase))
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, $"volume without BitBucket key and unsupported fs ({f.DriveFormat})");
        }

        if (f.NukeOnDelete)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "recycle bin disabled on this volume (NukeOnDelete)");
        }

        long capBytes;
        if (f.MaxCapacityMb is { } maxMb)
        {
            if (maxMb <= 0)
            {
                throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "recycle bin MaxCapacity is zero");
            }

            capBytes = (long)maxMb * 1024L * 1024L;
        }
        else
        {
            capBytes = DefaultCapacityBytes(f.VolumeTotalBytes);
        }

        if (f.PolicyRecycleBinSizePercent is { } pct)
        {
            if (pct <= 0)
            {
                throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "group policy RecycleBinSize is zero");
            }

            var clamped = Math.Min(pct, 100);
            var policyBytes = (long)((decimal)f.VolumeTotalBytes * clamped / 100m);
            capBytes = Math.Min(capBytes, policyBytes);
        }

        if (capBytes <= 0)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "effective recycle bin capacity is zero");
        }

        // 留出 10% 余量（超过容量的 90% 即拒绝）
        return (long)((decimal)capBytes * 0.90m);
    }

    /// <summary>
    /// 回收前完整预检（保持 private static 签名以兼容既有反射调用）。
    /// 只读查询注册表与磁盘元数据，不修改任何文件或注册表项。
    /// </summary>
    private static void EnsureRecyclable(string path)
    {
        var (mountPoint, volumeGuid) = VolumeInfo(path);
        if (mountPoint == null || volumeGuid == null)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "volume unknown");
        }

        var facts = ReadVolumeFacts(mountPoint, volumeGuid);
        var limitBytes = EvaluateVolumeLimitBytes(facts);

        var sid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "user sid unknown");
        var volRoot = mountPoint.TrimEnd('\\') + "\\";
        var ext = Path.GetExtension(path);
        // 回收站项名形如 X:\$Recycle.Bin\<SID>\$Rxxxxxx<ext>（以及同长的 $Ixxxxxx<ext>）
        var binItemPrefix = $"{volRoot}$Recycle.Bin\\{sid}\\$RXXXXXX{ext}";
        if (binItemPrefix.Length > MaxRecyclePathChars)
        {
            throw new GuardIoException(IoCodes.RecyclePathTooLong, 0, $"recycle path length {binItemPrefix.Length} > {MaxRecyclePathChars}");
        }

        var totalSize = MeasureAndCheckPathDepth(path, binItemPrefix);
        if (totalSize > limitBytes)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, $"item logical size {totalSize} exceeds 90% recycle limit {limitBytes}");
        }
    }

    internal static void RunPrecheck(string path) => EnsureRecyclable(path);

    internal static RecycleVolumeFacts ReadVolumeFacts(string mountPoint, string volumeGuid)
    {
        var noRecycle = ReadPolicyDword("NoRecycleFiles") is int nr && nr != 0;
        var policySize = ReadMinPolicyDword("RecycleBinSize");

        using var key = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{volumeGuid}");
        var nuke = key?.GetValue("NukeOnDelete") is int nk && nk != 0;
        int? maxCap = key?.GetValue("MaxCapacity") is int mc ? mc : null;

        var di = new DriveInfo(mountPoint);
        var isFixed = di.DriveType == DriveType.Fixed;
        long totalBytes = 0;
        var format = "";
        try
        {
            totalBytes = di.TotalSize;
            format = di.DriveFormat;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DriveNotFoundException)
        {
        }

        return new RecycleVolumeFacts
        {
            PolicyNoRecycleFiles = noRecycle,
            PolicyRecycleBinSizePercent = policySize,
            VolumeKeyExists = key != null,
            NukeOnDelete = nuke,
            MaxCapacityMb = maxCap,
            VolumeTotalBytes = totalBytes,
            DriveFormat = format,
            IsFixedDrive = isFixed,
        };
    }

    private static int? ReadPolicyDword(string valueName)
    {
        const string subKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        using var cu = Registry.CurrentUser.OpenSubKey(subKey);
        if (cu?.GetValue(valueName) is int v1 && v1 != 0)
        {
            return v1;
        }

        using var lm = Registry.LocalMachine.OpenSubKey(subKey);
        if (lm?.GetValue(valueName) is int v2 && v2 != 0)
        {
            return v2;
        }

        return null;
    }

    private static int? ReadMinPolicyDword(string valueName)
    {
        const string subKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        int? result = null;
        foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            using var k = root.OpenSubKey(subKey);
            if (k?.GetValue(valueName) is int v)
            {
                result = result is { } cur ? Math.Min(cur, v) : v;
            }
        }

        return result;
    }

    private static long MeasureAndCheckPathDepth(string path, string binItemPrefix)
    {
        var longPath = Win32.Long(path);
        var attrs = File.GetAttributes(longPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            throw new GuardIoException(IoCodes.DirHasReparse, 0, path);
        }

        if ((attrs & FileAttributes.Directory) == 0)
        {
            return new FileInfo(longPath).Length;
        }

        long total = 0;
        WalkForPrecheck(path, "", binItemPrefix.Length, ref total);
        return total;
    }

    private static void WalkForPrecheck(string dir, string relPrefix, int binBaseLen, ref long total)
    {
        var opts = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            AttributesToSkip = 0,
            IgnoreInaccessible = false,
            ReturnSpecialDirectories = false,
        };
        try
        {
            foreach (var e in new DirectoryInfo(Win32.Long(dir)).EnumerateFileSystemInfos("*", opts))
            {
                if ((e.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new GuardIoException(IoCodes.DirHasReparse, 0, relPrefix + e.Name);
                }

                var rel = relPrefix.Length == 0 ? e.Name : relPrefix + "\\" + e.Name;
                var inBinLen = binBaseLen + 1 + rel.Length;
                if (inBinLen > MaxRecyclePathChars)
                {
                    throw new GuardIoException(IoCodes.RecyclePathTooLong, 0, $"{rel} (in-bin length {inBinLen} > {MaxRecyclePathChars})");
                }

                if ((e.Attributes & FileAttributes.Directory) != 0)
                {
                    WalkForPrecheck(dir + "\\" + e.Name, rel, binBaseLen, ref total);
                }
                else
                {
                    total = checked(total + ((FileInfo)e).Length);
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "inaccessible entry during recycle precheck: " + ex.Message);
        }
    }

    internal static (string? MountPoint, string? VolumeGuid) VolumeInfo(string path)
    {
        Span<char> mount = stackalloc char[300];
        if (!PInvoke.GetVolumePathName(path, mount))
        {
            return (null, null);
        }

        var mp = new string(mount.TrimEnd('\0'));
        Span<char> name = stackalloc char[100];
        if (!PInvoke.GetVolumeNameForVolumeMountPoint(mp, name))
        {
            return (mp, null);
        }

        // \\?\Volume{GUID}\ → {GUID}
        var s = new string(name.TrimEnd('\0'));
        var i = s.IndexOf('{');
        var j = s.IndexOf('}');
        return (mp, i >= 0 && j > i ? s[i..(j + 1)] : null);
    }

    private string ResolveHelperExe()
    {
        if (!string.IsNullOrEmpty(_helperExeOverride))
        {
            return _helperExeOverride;
        }

        var candidate = Path.Combine(AppContext.BaseDirectory, "Xiansi.Guard.exe");
        if (File.Exists(candidate))
        {
            return candidate;
        }

        if (Environment.ProcessPath is { } procPath
            && string.Equals(Path.GetFileName(procPath), "Xiansi.Guard.exe", StringComparison.OrdinalIgnoreCase))
        {
            return procPath;
        }

        throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "Xiansi.Guard.exe helper not found");
    }

    private static CloseHandleSafeHandle? CreateKillOnCloseJob()
    {
        var job = PInvoke.CreateJobObject(null, (string?)null);
        if (job.IsInvalid)
        {
            return null;
        }

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = default;
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!PInvoke.SetInformationJobObject(new HANDLE((void*)job.DangerousGetHandle()), JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation, &info, (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
        {
            job.Dispose();
            return null;
        }

        return new CloseHandleSafeHandle(job);
    }

    private sealed class CloseHandleSafeHandle(Microsoft.Win32.SafeHandles.SafeHandleZeroOrMinusOneIsInvalid inner) : IDisposable
    {
        public static implicit operator SafeHandle(CloseHandleSafeHandle w) => w._inner;
        private readonly Microsoft.Win32.SafeHandles.SafeHandleZeroOrMinusOneIsInvalid _inner = inner;
        public void Dispose() => _inner.Dispose();
    }
}
