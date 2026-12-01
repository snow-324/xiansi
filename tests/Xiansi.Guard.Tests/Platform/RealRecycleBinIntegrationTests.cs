using System.Security.Principal;
using Microsoft.Win32;
using Xiansi.Guard.Platform;

namespace Xiansi.Guard.Tests.Platform;

/// <summary>
/// 真实回收站集成测试（红队报告第 4.4 节）：
/// <list type="bullet">
/// <item>默认跳过！只有经用户明确同意并设置环境变量 <c>XIANSI_REAL_RECYCLE=1</c> 才会运行第 1、3 步；</item>
/// <item>涉及临时修改 D 盘注册表值（<c>NukeOnDelete</c> / <c>MaxCapacity</c>）的第 2、4、5 步需额外设置 <c>XIANSI_REAL_RECYCLE_ALLOW_REG=1</c>，且在 finally 中无条件恢复原值；</item>
/// <item>所有测试文件均只放在 <c>D:\Xiansi\_spike\m1-fix\</c>，测完只删除测试自己放进回收站的那几项（按 $R IShellItem），绝不清空回收站。</item>
/// </list>
/// </summary>
public sealed class RealRecycleBinIntegrationTests : IDisposable
{
    private const string EnvGate = "XIANSI_REAL_RECYCLE";
    private const string EnvRegGate = "XIANSI_REAL_RECYCLE_ALLOW_REG";
    private const string EnvObserveLong = "XIANSI_REAL_RECYCLE_OBSERVE_LONG";
    private const string SpikeRoot = @"D:\Xiansi\_spike\m1-fix\real-recycle";

    private readonly ITestOutputHelper _output;
    private readonly string _workDir = Path.Combine(SpikeRoot, Guid.NewGuid().ToString("N")[..8]);

    public RealRecycleBinIntegrationTests(ITestOutputHelper output) => _output = output;

    public void Dispose()
    {
        if (Directory.Exists(_workDir))
        {
            try
            {
                Directory.Delete(@"\\?\" + _workDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    private static void RequireRealRecycle(bool needsRegistryEdit = false)
    {
        Assert.SkipWhen(Environment.GetEnvironmentVariable(EnvGate) != "1",
            $"真实回收站集成测试默认跳过；经用户同意后设 {EnvGate}=1 运行（绝不清空回收站）");
        if (needsRegistryEdit)
        {
            Assert.SkipWhen(Environment.GetEnvironmentVariable(EnvRegGate) != "1",
                $"本步会临时修改并恢复 D 盘回收站注册表值；经用户同意后同时设 {EnvGate}=1 与 {EnvRegGate}=1 运行");
        }
    }

    private static string ResolveGuardExe()
    {
        var host = Chaos.KillTests.HostExe();
        var config = new DirectoryInfo(Path.GetDirectoryName(host)!).Parent!.Name;
        var testsDir = new DirectoryInfo(host).Parent!.Parent!.Parent!.Parent!.Parent!.FullName;
        return Path.Combine(Path.GetDirectoryName(testsDir)!, "src", "Xiansi.Guard", "bin", config, "net10.0-windows", "Xiansi.Guard.exe");
    }

    private void LogState(string label)
    {
        var q = ShellRecycleBin.QueryRecycleBin(@"D:\");
        var (_, guid) = ShellRecycleBin.VolumeInfo(@"D:\");
        object? nuke = null;
        object? maxCap = null;
        if (guid != null)
        {
            using var k = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}");
            nuke = k?.GetValue("NukeOnDelete");
            maxCap = k?.GetValue("MaxCapacity");
        }

        _output.WriteLine($"[{label}] SHQueryRecycleBin(D:\\)={q?.Items} items / {q?.Bytes} bytes; Volume={guid}; NukeOnDelete={nuke ?? "<null>"}; MaxCapacity={maxCap ?? "<null>"}");
    }

    /// <summary>第 1 步（报告 4.4 #1）：正常回收 16 字节标记文件，校验 $I/$R 凭据与 Contains，最后只删除回收站里的这一项。</summary>
    [Fact]
    public void Step1_normal_recycle_produces_verified_receipt_and_cleans_only_marker()
    {
        RequireRealRecycle();
        Directory.CreateDirectory(_workDir);
        var marker = Path.Combine(_workDir, "marker.txt");
        File.WriteAllBytes(marker, "XIANSI-MARKER-16"u8.ToArray());
        var bin = new ShellRecycleBin(ResolveGuardExe());

        LogState("Step1-before");
        var before = ShellRecycleBin.QueryRecycleBin(@"D:\");

        var receipt = bin.RecycleVerified(marker);
        try
        {
            LogState("Step1-after-recycle");
            Assert.NotNull(receipt);
            Assert.False(File.Exists(marker));
            Assert.True(File.Exists(receipt!.BinItemPath));
            Assert.True(File.Exists(receipt.InfoFilePath));
            Assert.True(RecycleBinInfoParser.TryParseFile(receipt.InfoFilePath, out var hdr));
            Assert.Equal(marker, hdr!.OriginalPath, StringComparer.OrdinalIgnoreCase);
            Assert.Equal(16, hdr.OriginalSize);
            Assert.Equal(true, bin.Contains(marker));

            var mid = ShellRecycleBin.QueryRecycleBin(@"D:\");
            if (before != null && mid != null)
            {
                Assert.Equal(before.Value.Items + 1, mid.Value.Items);
            }
        }
        finally
        {
            if (receipt != null)
            {
                Assert.True(RecycleHelper.DeleteSingleRecycledItemForTestCleanup(receipt.BinItemPath),
                    "未能清理测试标记项：" + receipt.BinItemPath);
                Assert.False(File.Exists(receipt.BinItemPath));
                Assert.False(File.Exists(receipt.InfoFilePath));
                Assert.Equal(false, bin.Contains(marker));
            }

            LogState("Step1-after-cleanup");
            var after = ShellRecycleBin.QueryRecycleBin(@"D:\");
            if (before != null && after != null)
            {
                Assert.Equal(before.Value.Items, after.Value.Items);
            }
        }
    }

    /// <summary>第 2 步（报告 4.4 #2）：临时把 D 盘 NukeOnDelete 设为 1，断言预检拒绝且跳过预检时 PreDeleteItem 也否决；最后恢复原值。</summary>
    [Fact]
    public void Step2_nuke_on_delete_precheck_and_sink_veto()
    {
        RequireRealRecycle(needsRegistryEdit: true);
        Directory.CreateDirectory(_workDir);
        var marker = Path.Combine(_workDir, "nuke-marker.txt");
        File.WriteAllText(marker, "keep-me-intact");
        var (_, guid) = ShellRecycleBin.VolumeInfo(@"D:\");
        Assert.NotNull(guid);
        var regPath = $@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}";
        var bin = new ShellRecycleBin(ResolveGuardExe());

        LogState("Step2-before");
        object? prevValue;
        using (var k = Registry.CurrentUser.OpenSubKey(regPath, writable: true)!)
        {
            prevValue = k.GetValue("NukeOnDelete");
            k.SetValue("NukeOnDelete", 1, RegistryValueKind.DWord);
        }

        try
        {
            Assert.Equal(IoCodes.RecycleUnavailable, Assert.Throws<GuardIoException>(() => ShellRecycleBin.RunPrecheck(marker)).Code);
            // 跳过预检直接交给子进程：PreDeleteItem 看到缺少 0x80 标志位必须否决，文件留在原处
            Assert.Throws<GuardIoException>(() => bin.InvokeHelper(marker, null, skipPrecheck: true));
            Assert.True(File.Exists(marker));
        }
        finally
        {
            using (var k = Registry.CurrentUser.OpenSubKey(regPath, writable: true)!)
            {
                if (prevValue == null)
                {
                    k.DeleteValue("NukeOnDelete", throwOnMissingValue: false);
                }
                else
                {
                    k.SetValue("NukeOnDelete", prevValue, RegistryValueKind.DWord);
                }
            }

            LogState("Step2-after-restore");
        }
    }

    /// <summary>第 3 步（报告 4.4 #3）：原路径 &lt; 260、进回收站后 &gt;= 260 的深目录标记测试。</summary>
    [Fact]
    public void Step3_overlong_in_bin_path_precheck_and_optional_observation()
    {
        RequireRealRecycle();
        Directory.CreateDirectory(_workDir);
        var sid = WindowsIdentity.GetCurrent().User!.Value;
        var binPrefix = $@"D:\$Recycle.Bin\{sid}\$RABC123";
        var folder = Path.Combine(_workDir, "deep-marker");
        var rel = "node_modules";
        while (Path.Combine(folder, rel).Length < 230)
        {
            rel += @"\pkg-" + (rel.Length % 10);
        }

        var file = Path.Combine(folder, rel, "index.js");
        file = file.Length < 255 ? file[..^"index.js".Length] + new string('x', 255 - file.Length) + "index.js" : file;
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "1;");
        Assert.True(file.Length < 260);
        Assert.True((binPrefix + file[folder.Length..]).Length >= 260);

        LogState("Step3-before");
        var ex = Assert.Throws<GuardIoException>(() => ShellRecycleBin.RunPrecheck(folder));
        Assert.Equal(IoCodes.RecyclePathTooLong, ex.Code);

        if (Environment.GetEnvironmentVariable(EnvObserveLong) == "1")
        {
            var bin = new ShellRecycleBin(ResolveGuardExe());
            RecycleReceipt? receipt = null;
            try
            {
                receipt = bin.InvokeHelper(folder, null, skipPrecheck: true);
                _output.WriteLine($"Step3-observed: receipt={(receipt == null ? "null (unverified/permanently deleted)" : receipt.BinItemPath)}; folderStillExists={Directory.Exists(folder)}");
            }
            catch (GuardIoException obs)
            {
                _output.WriteLine($"Step3-observed: exception={obs.Code} ({obs.Message}); folderStillExists={Directory.Exists(folder)}");
            }
            finally
            {
                if (receipt != null)
                {
                    RecycleHelper.DeleteSingleRecycledItemForTestCleanup(receipt.BinItemPath);
                }
            }
        }

        LogState("Step3-after");
    }

    /// <summary>第 4 步（报告 4.4 #4）：临时把 D 盘 MaxCapacity 设为 1 MB，用 2 MB 标记文件测试预检拒绝与跳过预检时的事后识别，测完恢复原值。</summary>
    [Fact]
    public void Step4_over_capacity_precheck_and_unverified_detection()
    {
        RequireRealRecycle(needsRegistryEdit: true);
        Directory.CreateDirectory(_workDir);
        var marker = Path.Combine(_workDir, "overcap-2mb.bin");
        File.WriteAllBytes(marker, new byte[2 * 1024 * 1024]);
        var (_, guid) = ShellRecycleBin.VolumeInfo(@"D:\");
        Assert.NotNull(guid);
        var regPath = $@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}";
        var bin = new ShellRecycleBin(ResolveGuardExe());

        LogState("Step4-before");
        object? prevValue;
        using (var k = Registry.CurrentUser.OpenSubKey(regPath, writable: true)!)
        {
            prevValue = k.GetValue("MaxCapacity");
            k.SetValue("MaxCapacity", 1, RegistryValueKind.DWord);
        }

        RecycleReceipt? unexpectedReceipt = null;
        try
        {
            Assert.Equal(IoCodes.RecycleUnavailable, Assert.Throws<GuardIoException>(() => ShellRecycleBin.RunPrecheck(marker)).Code);
            unexpectedReceipt = bin.InvokeHelper(marker, null, skipPrecheck: true);
            // 超过容量时 Shell 直接永久删除，PostDeleteItem 拿到 NULL → 子进程识别为 deleted_unverified（返回 null）
            Assert.Null(unexpectedReceipt);
        }
        finally
        {
            if (unexpectedReceipt != null)
            {
                RecycleHelper.DeleteSingleRecycledItemForTestCleanup(unexpectedReceipt.BinItemPath);
            }

            using (var k = Registry.CurrentUser.OpenSubKey(regPath, writable: true)!)
            {
                if (prevValue == null)
                {
                    k.DeleteValue("MaxCapacity", throwOnMissingValue: false);
                }
                else
                {
                    k.SetValue("MaxCapacity", prevValue, RegistryValueKind.DWord);
                }
            }

            LogState("Step4-after-restore");
        }
    }

    /// <summary>第 5 步（报告 4.4 #5）：临时删除 D 盘 MaxCapacity，验证预检仍按 Windows 默认容量公式生效，测完恢复原值。</summary>
    [Fact]
    public void Step5_missing_max_capacity_uses_default_formula()
    {
        RequireRealRecycle(needsRegistryEdit: true);
        Directory.CreateDirectory(_workDir);
        var small = Path.Combine(_workDir, "small.txt");
        File.WriteAllText(small, "tiny");
        var (_, guid) = ShellRecycleBin.VolumeInfo(@"D:\");
        Assert.NotNull(guid);
        var regPath = $@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}";

        LogState("Step5-before");
        object? prevValue;
        using (var k = Registry.CurrentUser.OpenSubKey(regPath, writable: true)!)
        {
            prevValue = k.GetValue("MaxCapacity");
            k.DeleteValue("MaxCapacity", throwOnMissingValue: false);
        }

        try
        {
            var facts = ShellRecycleBin.ReadVolumeFacts(@"D:\", guid!);
            Assert.Null(facts.MaxCapacityMb);
            var limit = ShellRecycleBin.EvaluateVolumeLimitBytes(facts);
            Assert.Equal((long)((decimal)ShellRecycleBin.DefaultCapacityBytes(facts.VolumeTotalBytes) * 0.90m), limit);
            ShellRecycleBin.RunPrecheck(small);
        }
        finally
        {
            using (var k = Registry.CurrentUser.OpenSubKey(regPath, writable: true)!)
            {
                if (prevValue != null)
                {
                    k.SetValue("MaxCapacity", prevValue, RegistryValueKind.DWord);
                }
            }

            LogState("Step5-after-restore");
        }
    }
}
