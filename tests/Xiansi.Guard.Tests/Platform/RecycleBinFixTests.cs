using System.Buffers.Binary;
using System.Text;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Platform;

/// <summary>
/// 回收站安全逻辑单元测试（RT-01～RT-03）：
/// 只在临时目录下用合成 $I/$R 文件和纯输入结构测试，绝不碰真实回收站或修改注册表。
/// </summary>
public sealed class RecycleBinFixTests : IDisposable
{
    private readonly string _dir = Path.Combine(TempGuard.BaseRoot, "rbfix-" + Guid.NewGuid().ToString("N")[..10]);

    public RecycleBinFixTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => TempGuard.DeleteTree(_dir);

    [Fact]
    public void Parses_v2_and_v1_info_headers_and_rejects_corrupt_data()
    {
        var deletedAt = new DateTimeOffset(2026, 12, 1, 10, 30, 0, TimeSpan.Zero);
        var orig = @"D:\Xiansi\_spike\m1-fix\标记文件.txt";
        var v2 = RecycleBinInfoParser.BuildV2(12345, deletedAt, orig);
        Assert.True(RecycleBinInfoParser.TryParse(v2, out var h2));
        Assert.Equal(2, h2!.Version);
        Assert.Equal(12345, h2.OriginalSize);
        Assert.Equal(deletedAt, h2.DeletedAtUtc);
        Assert.Equal(orig, h2.OriginalPath);

        // v1 格式（Vista/7/8：24 字节头 + 520 字节固定 UTF-16LE 路径）
        var v1 = new byte[24 + 520];
        BinaryPrimitives.WriteInt64LittleEndian(v1.AsSpan(0, 8), 1);
        BinaryPrimitives.WriteInt64LittleEndian(v1.AsSpan(8, 8), 99);
        BinaryPrimitives.WriteInt64LittleEndian(v1.AsSpan(16, 8), deletedAt.ToFileTime());
        Encoding.Unicode.GetBytes(@"\\?\" + orig + "\0").CopyTo(v1, 24);
        Assert.True(RecycleBinInfoParser.TryParse(v1, out var h1));
        Assert.Equal(1, h1!.Version);
        Assert.Equal(99, h1.OriginalSize);
        Assert.Equal(orig, h1.OriginalPath);

        // 非法或损坏数据一律拒绝
        Assert.False(RecycleBinInfoParser.TryParse(new byte[10], out _));
        var badVer = (byte[])v2.Clone();
        BinaryPrimitives.WriteInt64LittleEndian(badVer.AsSpan(0, 8), 99);
        Assert.False(RecycleBinInfoParser.TryParse(badVer, out _));
        var badSize = (byte[])v2.Clone();
        BinaryPrimitives.WriteInt64LittleEndian(badSize.AsSpan(8, 8), -1);
        Assert.False(RecycleBinInfoParser.TryParse(badSize, out _));
        var truncatedV2 = v2[..30];
        Assert.False(RecycleBinInfoParser.TryParse(truncatedV2, out _));
    }

    [Fact]
    public void Pairs_R_and_I_files_and_detects_membership_in_synthetic_bin()
    {
        Assert.Equal(@"D:\$Recycle.Bin\S-1\$IABC123.txt", RecycleBinInfoParser.InfoPathForBinItem(@"D:\$Recycle.Bin\S-1\$RABC123.txt"));
        Assert.Equal(@"D:\$Recycle.Bin\S-1\$RABC123.txt", RecycleBinInfoParser.BinItemPathForInfo(@"D:\$Recycle.Bin\S-1\$IABC123.txt"));
        Assert.Null(RecycleBinInfoParser.InfoPathForBinItem(@"D:\$Recycle.Bin\S-1\other.txt"));
        Assert.Null(RecycleBinInfoParser.BinItemPathForInfo(@"D:\$Recycle.Bin\S-1\other.txt"));

        var orig = @"D:\Downloads\报告.docx";
        Assert.Equal(false, RecycleBinInfoParser.ContainsInDirectory(Path.Combine(_dir, "missing"), orig));

        var bin = Path.Combine(_dir, "bin");
        Directory.CreateDirectory(bin);
        var infoFile = Path.Combine(bin, "$IABCDEF.docx");
        var dataFile = Path.Combine(bin, "$RABCDEF.docx");
        File.WriteAllBytes(infoFile, RecycleBinInfoParser.BuildV2(42, DateTimeOffset.UtcNow, orig));
        // 只有 $I、没有 $R 数据项时，不算在回收站里
        Assert.Equal(false, RecycleBinInfoParser.ContainsInDirectory(bin, orig));

        File.WriteAllText(dataFile, "content");
        Assert.Equal(true, RecycleBinInfoParser.ContainsInDirectory(bin, orig));
        Assert.Equal(true, RecycleBinInfoParser.ContainsInDirectory(bin, orig.ToUpperInvariant()));
        Assert.Equal(false, RecycleBinInfoParser.ContainsInDirectory(bin, @"D:\Downloads\other.docx"));
    }

    [Fact]
    public void Default_capacity_formula_matches_windows_vista_plus_rule()
    {
        const long GiB = 1024L * 1024 * 1024;
        Assert.Equal(0, ShellRecycleBin.DefaultCapacityBytes(0));
        // 20 GiB 卷：前 40 GiB 的 10% = 2 GiB
        Assert.Equal(2 * GiB, ShellRecycleBin.DefaultCapacityBytes(20 * GiB));
        // 40 GiB 卷：4 GiB
        Assert.Equal(4 * GiB, ShellRecycleBin.DefaultCapacityBytes(40 * GiB));
        // 140 GiB 卷：40 GiB * 10% (4 GiB) + 100 GiB * 5% (5 GiB) = 9 GiB
        Assert.Equal(9 * GiB, ShellRecycleBin.DefaultCapacityBytes(140 * GiB));
    }

    [Fact]
    public void Volume_precheck_enforces_group_policy_default_formula_headroom_and_fs_type()
    {
        const long GiB = 1024L * 1024 * 1024;
        var baseFacts = new RecycleVolumeFacts
        {
            PolicyNoRecycleFiles = false,
            PolicyRecycleBinSizePercent = null,
            VolumeKeyExists = true,
            NukeOnDelete = false,
            MaxCapacityMb = 1000,
            VolumeTotalBytes = 100 * GiB,
            DriveFormat = "NTFS",
            IsFixedDrive = true,
        };

        // 正常卷：留 90% 余量（1000 MB -> 900 MB）
        Assert.Equal(900L * 1024 * 1024, ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts));

        // RT-03：组策略 NoRecycleFiles=1 一律拒绝
        Assert.Equal(IoCodes.RecycleUnavailable, Assert.Throws<GuardIoException>(() =>
            ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { PolicyNoRecycleFiles = true })).Code);

        // RT-03：组策略 RecycleBinSize 取较严者（1% of 100 GiB = 1 GiB vs MaxCapacity 2000 MB -> 1 GiB * 90%）
        var policyLimit = ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { MaxCapacityMb = 5000, PolicyRecycleBinSizePercent = 1 });
        Assert.Equal((long)(100 * GiB * 0.01m * 0.90m), policyLimit);

        // RecycleBinSize = 0 拒绝
        Assert.Throws<GuardIoException>(() => ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { PolicyRecycleBinSizePercent = 0 }));

        // RT-03：MaxCapacity 缺失时用默认公式（100 GiB -> 4 + 3 = 7 GiB -> * 90%）
        var defLimit = ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { MaxCapacityMb = null });
        Assert.Equal((long)((decimal)(7 * GiB) * 0.90m), defLimit);

        // RT-03：没有回收站配置项且不是 NTFS/ReFS（如 FAT32 云盘）直接拒绝
        Assert.Throws<GuardIoException>(() =>
            ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { VolumeKeyExists = false, DriveFormat = "FAT32", MaxCapacityMb = null }));

        // 没有回收站配置项但是 NTFS / ReFS：按默认公式算容量
        Assert.True(ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { VolumeKeyExists = false, DriveFormat = "NTFS", MaxCapacityMb = null }) > 0);
        Assert.True(ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { VolumeKeyExists = false, DriveFormat = "ReFS", MaxCapacityMb = null }) > 0);

        // NukeOnDelete / MaxCapacity=0 / 非固定磁盘一律拒绝
        Assert.Throws<GuardIoException>(() => ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { NukeOnDelete = true }));
        Assert.Throws<GuardIoException>(() => ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { MaxCapacityMb = 0 }));
        Assert.Throws<GuardIoException>(() => ShellRecycleBin.EvaluateVolumeLimitBytes(baseFacts with { IsFixedDrive = false }));
    }

    [Fact]
    public void Progress_sink_vetoes_non_recycle_and_detects_silent_permanent_delete()
    {
        // PreDeleteItem 没有 0x80 (TSF_DELETE_RECYCLE_IF_POSSIBLE) → 返回 E_ABORT 否决
        var vetoSink = new RecycleProgressSink();
        Assert.Equal(RecycleHelper.E_ABORT, vetoSink.EvaluatePreDelete(0x02));
        Assert.True(vetoSink.Vetoed);

        // PreDeleteItem 含 0x80 → 放行；PostDeleteItem 拿到 $R 路径 → 成功记录
        var okSink = new RecycleProgressSink();
        Assert.Equal(0, okSink.EvaluatePreDelete(0x282));
        Assert.False(okSink.Vetoed);
        // 排除 COPYENGINE_S_NOT_HANDLED (0x00270003)
        okSink.EvaluatePostDelete(RecycleHelper.COPYENGINE_S_NOT_HANDLED, null);
        Assert.False(okSink.PermanentlyDeleted);
        okSink.EvaluatePostDelete(0, @"D:\$Recycle.Bin\S-1-5-21-1\$RABC123.txt");
        Assert.Equal(@"D:\$Recycle.Bin\S-1-5-21-1\$RABC123.txt", okSink.RecycledItemPath);
        Assert.False(okSink.PermanentlyDeleted);

        // PostDeleteItem 成功但新项为 NULL → 判定为被永久删除
        var nukeSink = new RecycleProgressSink();
        Assert.Equal(0, nukeSink.EvaluatePreDelete(0x282));
        nukeSink.EvaluatePostDelete(0, null);
        Assert.True(nukeSink.PermanentlyDeleted);
        Assert.Null(nukeSink.RecycledItemPath);

        // PostDeleteItem 失败 HRESULT 不误判为永久删除
        var failSink = new RecycleProgressSink();
        failSink.EvaluatePostDelete(unchecked((int)0x80070005), null);
        Assert.False(failSink.PermanentlyDeleted);
    }

    [Fact]
    public void Helper_subprocess_launches_in_job_and_rejects_overlong_folder_at_precheck_without_touching_recycle_bin()
    {
        var host = Chaos.KillTests.HostExe();
        var config = new DirectoryInfo(Path.GetDirectoryName(host)!).Parent!.Name;
        var testsDir = new DirectoryInfo(host).Parent!.Parent!.Parent!.Parent!.Parent!.FullName;
        var guardExe = Path.Combine(Path.GetDirectoryName(testsDir)!, "src", "Xiansi.Guard", "bin", config, "net10.0-windows", "Xiansi.Guard.exe");

        var folder = Path.Combine(_dir, "deep-helper-test");
        var rel = "node_modules";
        while (Path.Combine(folder, rel).Length < 230)
        {
            rel += @"\pkg-" + (rel.Length % 10);
        }

        var file = Path.Combine(folder, rel, "index.js");
        file = file.Length < 255 ? file[..^"index.js".Length] + new string('x', 255 - file.Length) + "index.js" : file;
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "1;");

        var bin = new ShellRecycleBin(guardExe);
        // 直接走子进程路径（不跳过预检）：子进程在 Job 对象 + STA 线程里完成预检并拒绝，不调用 IFileOperation，不碰真实回收站
        var ex = Assert.Throws<GuardIoException>(() => bin.InvokeHelper(folder, null, skipPrecheck: false));
        Assert.Equal(IoCodes.RecyclePathTooLong, ex.Code);
        Assert.True(File.Exists(file));

        // 传入错误 file_id 时子进程以 Race 拒绝，文件完好
        var small = Path.Combine(_dir, "id-check.txt");
        File.WriteAllText(small, "keep");
        var exId = Assert.Throws<GuardIoException>(() => bin.InvokeHelper(small, "deadbeef00000000", skipPrecheck: false));
        Assert.Equal(IoCodes.Race, exId.Code);
        Assert.True(File.Exists(small));
    }

    [Fact]
    public void Helper_subprocess_com_selftest_verifies_ifileoperation_advise_and_sink_vtable_without_touching_recycle_bin()
    {
        var host = Chaos.KillTests.HostExe();
        var config = new DirectoryInfo(Path.GetDirectoryName(host)!).Parent!.Name;
        var testsDir = new DirectoryInfo(host).Parent!.Parent!.Parent!.Parent!.Parent!.FullName;
        var guardExe = Path.Combine(Path.GetDirectoryName(testsDir)!, "src", "Xiansi.Guard", "bin", config, "net10.0-windows", "Xiansi.Guard.exe");

        var bin = new ShellRecycleBin(guardExe);
        using var doc = bin.RunHelperSelfTest();
        var root = doc.RootElement;
        Assert.Equal("self_test_ok", root.GetProperty("outcome").GetString());
        Assert.True(root.GetProperty("start_called").GetBoolean());
        Assert.True(root.GetProperty("vetoed_probe").GetBoolean());
        Assert.Equal(RecycleHelper.E_ABORT, root.GetProperty("veto_hr").GetInt32());
    }
}
