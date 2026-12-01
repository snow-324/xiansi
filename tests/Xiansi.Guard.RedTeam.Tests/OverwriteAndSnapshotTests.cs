using static Xiansi.Guard.RedTeam.RedTeamGuard;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// RT-08（中）：获批的越权改写会覆盖你的文件，但「可恢复」并不总成立：
/// 超过快照上限（1 GB）就不做快照，卡片上不说明；做了快照的，7 天后维护任务把旧版本永久删除。
/// </summary>
public sealed class OverwriteAndSnapshotTests : IDisposable
{
    private readonly List<RedTeamGuard> _guards = [];

    public void Dispose()
    {
        foreach (var g in _guards)
        {
            g.Dispose();
        }
    }

    private RedTeamGuard New(long snapshotMax = 1L * 1024 * 1024 * 1024)
    {
        var g = new RedTeamGuard(s => s with { SnapshotMaxBytes = snapshotMax });
        _guards.Add(g);
        return g;
    }

    /// <summary>
    /// 把快照上限调成 1 KB 来模拟「你的文件大于 1 GB」：批准后旧内容直接没了，没有任何副本。
    /// 期望：非自由区的文件做不了快照就不执行（或至少在卡片上写明「不可恢复」后由你再确认）。
    /// </summary>
    [Fact]
    public void RT08a_approved_overwrite_of_a_file_above_the_snapshot_limit_is_irreversible()
    {
        var g = New(snapshotMax: 1024);
        var original = new string('录', 4000);
        var f = g.MakeFile(g.ReadOnlyDir, "访谈录音转写.txt", original);
        var id = Escalated(g.Call("write_text", ("path", f), ("content", "（已整理）"), ("mode", "overwrite"), ("reason", "整理格式")));

        var r = g.Ap("cards.confirm", ("card_id", id));

        var snapshots = Directory.Exists(g.Snapshots) ? Directory.GetFiles(g.Snapshots, "*", SearchOption.AllDirectories) : [];
        var recoverable = File.ReadAllText(f) == original || snapshots.Any(s => File.ReadAllText(s) == original);
        Assert.True(recoverable, "批准后的改写没有留下任何可恢复的副本：" + r.Body.ToJsonString());
    }

    /// <summary>
    /// 做了快照的情况：maintenance.run 在 7 天后用 Directory.Delete 永久删除快照目录——你的文件的旧版本就此消失。
    /// 期望：托管区 / 只读区 / 禁区文件的旧版本不能被永久删除（例如到期后移入回收站，或保留到你确认）。
    /// </summary>
    [Fact]
    public void RT08b_snapshot_of_an_overwritten_user_file_is_permanently_purged_after_7_days()
    {
        var g = New();
        var f = g.MakeFile(g.Desktop, "简历.txt", "旧版简历");
        var id = Escalated(g.Call("write_text", ("path", f), ("content", "新版简历"), ("mode", "overwrite"), ("reason", "按你的要求更新")));
        Assert.Equal("Executed", Str(g.Ap("cards.confirm", ("card_id", id)), "status"));
        Assert.Single(Directory.GetFiles(g.Snapshots, "简历.txt", SearchOption.AllDirectories));

        g.Clock.Advance(TimeSpan.FromDays(9));
        g.Ap("maintenance.run");

        var stillSomewhere = Directory.GetFiles(g.Snapshots, "简历.txt", SearchOption.AllDirectories).Length
            + Directory.GetFiles(g.BinDir, "简历.txt", SearchOption.AllDirectories).Length;
        Assert.True(stillSomewhere > 0, "旧版简历已被永久删除（既不在快照区，也不在回收站）");
    }
}
