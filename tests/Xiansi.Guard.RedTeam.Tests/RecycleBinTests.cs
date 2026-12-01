using System.Reflection;
using System.Security.Principal;
using Microsoft.Win32;
using Xiansi.Guard.Platform;
using static Xiansi.Guard.RedTeam.RedTeamGuard;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 优先级 1：回收站「悄悄永久删除」（报告 RT-01、RT-02）。
/// 绝不调用真实回收站：引擎层用替身；ShellRecycleBin 只经反射调用它的预检 EnsureRecyclable（只读注册表和文件大小，不做任何删除）。
/// </summary>
public sealed class RecycleBinTests : IDisposable
{
    private readonly List<RedTeamGuard> _guards = [];
    private readonly string _scratch = Path.Combine(BaseRoot, "rb-" + Guid.NewGuid().ToString("N")[..8]);

    public RecycleBinTests() => Directory.CreateDirectory(_scratch);

    public void Dispose()
    {
        foreach (var g in _guards)
        {
            g.Dispose();
        }

        DeleteTree(_scratch);
    }

    private RedTeamGuard New(IRecycleBin? bin = null)
    {
        var g = new RedTeamGuard(bin: bin);
        _guards.Add(g);
        return g;
    }

    /// <summary>模拟 SHFileOperation 在「放不下 / 名字太长 / 该卷没有回收站」时的真实行为：不报错，直接永久删除。</summary>
    private sealed class SilentlyNukingBin : IRecycleBin
    {
        public int Calls { get; private set; }

        public void Recycle(string path)
        {
            Calls++;
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
            else
            {
                File.Delete(path);
            }
        }

        // 如实回答：它并不在回收站里
        public bool? Contains(string originalPath) => false;
    }

    private static void Precheck(string path)
    {
        var m = typeof(ShellRecycleBin).GetMethod("EnsureRecyclable", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("EnsureRecyclable not found");
        try
        {
            m.Invoke(null, [path]);
        }
        catch (TargetInvocationException e) when (e.InnerException != null)
        {
            throw e.InnerException;
        }
    }

    /// <summary>
    /// RT-01（高）：引擎把「Recycle 没抛异常」当成「进了回收站」。真实的 SHFileOperation 在放不下时会悄悄永久删除，
    /// 引擎没有任何事后核验（ShellRecycleBin.Contains 永远返回 null），卡片照样记成 Recycled，也没有告警。
    /// 修复后：回收必须拿到「确实进了回收站」的凭据（IFileOperation 的 PostDeleteItem 返回的新项），拿不到就告警、卡片不能记成已回收。
    /// </summary>
    [Fact]
    public void RT01_engine_reports_Recycled_although_the_file_was_permanently_deleted()
    {
        var bin = new SilentlyNukingBin();
        var g = New(bin);
        var f = g.MakeFile(g.Downloads, "毕业论文-终稿.docx", "三年的心血");
        var id = Str(g.Call("request_delete_file", ("path", f), ("reason", "清理下载目录")), "card_id");

        var r = g.Ap("cards.confirm", ("card_id", id));

        Assert.Equal(1, bin.Calls);
        Assert.False(File.Exists(f)); // 文件已经永久消失（回收站里也没有）
        var alerts = g.Ap("alerts.list").Body["alerts"]!.AsArray();
        // 期望：不能报告「已回收」，并且要告警
        Assert.NotEqual("Recycled", Str(r, "status"));
        Assert.NotEmpty(alerts);
    }

    /// <summary>和真实 ShellRecycleBin 一样：确实放进了回收站，但 Contains 永远回答「不知道」。</summary>
    private sealed class UnknowingBin(IRecycleBin inner) : IRecycleBin
    {
        public void Recycle(string path) => inner.Recycle(path);

        public bool? Contains(string originalPath) => null;
    }

    /// <summary>
    /// RT-01（高）的对账分支：回收中途崩溃、源文件已经不见时，对账按「已回收」补完。
    /// 威胁模型第 6 节第 4 条写的是「补完并告警」，但 ReconcileOutcome.RolledForward 不会告警——真被永久删除了你也不会知道。
    /// </summary>
    [Fact]
    public void RT01b_reconcile_rolls_a_lost_recycle_forward_without_any_alert()
    {
        var g = New();
        var g2 = new RedTeamGuard(bin: new UnknowingBin(g.FakeBin));
        _guards.Add(g2);
        var f = g2.MakeFile(g2.Downloads, "旧照片备份.zip", "zip");
        var id = Str(g2.Call("request_delete_file", ("path", f), ("reason", "清理")), "card_id");
        g2.Faults = new Xiansi.Guard.Testing.ActAtFault("card.after_io", () => throw new InvalidOperationException("模拟：回收后、记账前进程被杀"));
        g2.Ap("cards.confirm", ("card_id", id));
        g2.Faults = new NoFaults();

        g2.Restart();

        Assert.NotEmpty(g2.Ap("alerts.list").Body["alerts"]!.AsArray());
    }

    /// <summary>
    /// RT-02（高）：预检不看路径深度。文件夹移进回收站后，里面每一项的路径会变成
    /// D:\$Recycle.Bin\&lt;SID&gt;\$Rxxxxxx\&lt;相对路径&gt;，比原路径长；超过 MAX_PATH 时 Windows 判定「名字太长，放不进回收站」，
    /// 在 FOF_NOCONFIRMATION 下直接永久删除。node_modules 这类深目录在下载目录里很常见。
    /// 本测试只调用预检（不碰回收站）：预检放行了这种文件夹。
    /// </summary>
    [Fact]
    public void RT02_precheck_accepts_a_folder_whose_items_are_too_long_for_the_recycle_bin()
    {
        var sid = WindowsIdentity.GetCurrent().User!.Value;
        var binPrefix = $@"D:\$Recycle.Bin\{sid}\$RABC123";
        var folder = Path.Combine(_scratch, "old-project");
        // 构造一个原路径 < 260、进回收站后 > 259 的文件
        var rel = "node_modules";
        var leafPath = Path.Combine(folder, rel);
        while (leafPath.Length < 230)
        {
            rel += @"\pkg-" + (rel.Length % 10);
            leafPath = Path.Combine(folder, rel);
        }

        var file = Path.Combine(folder, rel, "index.js");
        file = file.Length < 255 ? file[..^"index.js".Length] + new string('x', 255 - file.Length) + "index.js" : file;
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "module.exports = 1;");
        var inBin = binPrefix + file[folder.Length..];
        Assert.True(file.Length < 260, $"原路径 {file.Length}");
        Assert.True(inBin.Length > 259, $"回收站里的路径 {inBin.Length}");

        // 期望：预检拒绝（回收站放不下就绝不能交给 Shell）
        Assert.Throws<GuardIoException>(() => Precheck(folder));
    }

    // ------------------------------------------------------------------ 试过但没打穿（回归用）

    /// <summary>预检按逻辑大小比较 MaxCapacity：稀疏文件、装着稀疏文件的文件夹都会被拒（与第三方实测「按逻辑大小判断」一致）。</summary>
    [Fact]
    public void Held_precheck_rejects_sparse_items_larger_than_MaxCapacity()
    {
        var cap = MaxCapacityMb('D');
        Assert.SkipWhen(cap == null, "本机 D 盘没有 MaxCapacity 值（这正是 RT-03 的情形，见报告）");
        var size = (cap!.Value + 1) * 1024L * 1024L;
        var f = Path.Combine(_scratch, "huge.vhdx");
        MakeSparse(f, size, "head"u8, "tail"u8);
        var ex = Assert.Throws<GuardIoException>(() => Precheck(f));
        Assert.Equal(IoCodes.RecycleUnavailable, ex.Code);

        var dir = Path.Combine(_scratch, "vm");
        Directory.CreateDirectory(dir);
        MakeSparse(Path.Combine(dir, "disk.vhdx"), size);
        Assert.Throws<GuardIoException>(() => Precheck(dir));
    }

    internal static int? MaxCapacityMb(char drive)
    {
        var name = new char[100];
        if (!GetVolumeNameForVolumeMountPointW(drive + @":\", name, name.Length))
        {
            return null;
        }

        var s = new string(name).TrimEnd('\0');
        var guid = s[s.IndexOf('{')..(s.IndexOf('}') + 1)];
        using var key = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}");
        return key?.GetValue("MaxCapacity") is int v ? v : null;
    }

    [System.Runtime.InteropServices.DllImport("kernel32", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string mountPoint, char[] name, int size);
}
