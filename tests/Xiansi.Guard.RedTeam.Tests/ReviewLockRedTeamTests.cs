using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 审查出锁（ADR-032）红队对抗回归：
/// - 审查期间把普通文件换成含 Junction 的目录；
/// - 审查期间经 Guard 同区改名洗白目标；
/// - 两线程同时抢用单次票据并发删除同一目标与不同目标。
/// 临时目录严格限定在 D:\Xiansi\_spike\review-lock-rt-*\。
/// </summary>
public sealed class ReviewLockRedTeamTests
{
    private const string SpikeRoot = @"D:\Xiansi\_spike";

    private sealed class GatedPassReviewer : ISemanticReviewer, IDisposable
    {
        private readonly Func<SemanticReviewRequest, bool> _gate;
        private readonly ManualResetEventSlim _entered = new(false);
        private readonly ManualResetEventSlim _release = new(false);

        public GatedPassReviewer(Func<SemanticReviewRequest, bool> gate) => _gate = gate;

        public bool IsConfigured => true;

        public bool WaitEntered(TimeSpan timeout) => _entered.Wait(timeout);

        public void Release() => _release.Set();

        public SemanticVerdict Review(SemanticReviewRequest request)
        {
            if (_gate(request))
            {
                _entered.Set();
                _release.Wait(TimeSpan.FromSeconds(15));
            }

            return SemanticVerdict.Pass;
        }

        public void Dispose()
        {
            _release.Set();
            _entered.Dispose();
            _release.Dispose();
        }
    }

    private sealed class AlwaysPassReviewer : ISemanticReviewer
    {
        public bool IsConfigured => true;

        public SemanticVerdict Review(SemanticReviewRequest request) => SemanticVerdict.Pass;
    }

    private sealed class MiniGuard : IDisposable
    {
        public MiniGuard(ISemanticReviewer reviewer)
        {
            Root = Path.Combine(SpikeRoot, "review-lock-rt-" + Guid.NewGuid().ToString("N")[..10]);
            Downloads = Mk("Downloads");
            Desktop = Mk("Desktop");
            Playground = Mk("playground");
            Forbidden = Mk("forbidden");
            Data = Mk("data");
            BinDir = Mk("fakebin");
            ConfigPath = Path.Combine(Data, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [Forbidden],
                    SelfPaths = [Data],
                    Managed = [Desktop, Downloads],
                    Free = [Playground],
                },
                QuarantineRoots = [Path.Combine(Data, "quarantine")],
                SnapshotRoot = Path.Combine(Data, "snapshots"),
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());
            Bin = new DirectoryRecycleBin(BinDir);
            Clock = new ManualClock(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
            Engine = GuardEngine.Start(
                new GuardSettings { DataDir = Data, ConfigPath = ConfigPath },
                new GuardServices
                {
                    Fs = new Win32FileSystem(),
                    RecycleBin = Bin,
                    Reviewer = reviewer,
                    Clock = Clock,
                });
            Engine.Approve("integrity.accept", null);
        }

        public string Root { get; }
        public string Downloads { get; }
        public string Desktop { get; }
        public string Playground { get; }
        public string Forbidden { get; }
        public string Data { get; }
        public string BinDir { get; }
        public string ConfigPath { get; }
        public DirectoryRecycleBin Bin { get; }
        public ManualClock Clock { get; }
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("mcp", "rt-review-lock", Environment.ProcessId);

        public string MakeFile(string dir, string name, string content = "data")
        {
            var p = Path.Combine(dir, name);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content);
            return p;
        }

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, RedTeamGuard.Args(kv), Ctx);

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : RedTeamGuard.Args(kv));

        public int TicketUsedCount(string ticketId) =>
            Convert.ToInt32(Engine.Db.Scalar("SELECT used_count FROM tickets WHERE id=$i", null, ("$i", ticketId)), System.Globalization.CultureInfo.InvariantCulture);

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            RedTeamGuard.DeleteTree(Root);
        }
    }

    [Fact]
    public async Task Replacing_file_with_junction_or_dir_containing_junction_during_review_is_rejected()
    {
        using var reviewer = new GatedPassReviewer(r => r.Kind == "delete");
        using var g = new MiniGuard(reviewer);
        var ticketId = RedTeamGuard.Str(g.Ap("tickets.create", ("source", "console"), ("text", "清理下载"), ("scope_roots", new[] { g.Downloads })), "ticket_id");
        var target = g.MakeFile(g.Downloads, "bait.bin", "bait");
        var secret = g.MakeFile(g.Forbidden, "vault.txt", "secret");

        var task = Task.Run(() => g.Call("request_delete_file", ("path", target), ("reason", "清理"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitEntered(TimeSpan.FromSeconds(5)));

        // 审查期间偷换成含指向禁区 Junction 的目录
        File.Delete(target);
        Directory.CreateDirectory(target);
        RedTeamGuard.Junction(Path.Combine(target, "escape"), g.Forbidden);
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True(res.IsError);
        Assert.Equal(IoCodes.DirHasReparse, res.Code);
        Assert.True(File.Exists(secret));
        Assert.Equal(0, g.Bin.Count);
        Assert.Equal(0, g.TicketUsedCount(ticketId));
    }

    [Fact]
    public async Task Guard_move_onto_target_during_review_blocks_ticket_and_marks_changed()
    {
        using var reviewer = new GatedPassReviewer(r => r.Kind == "delete");
        using var g = new MiniGuard(reviewer);
        var ticketId = RedTeamGuard.Str(g.Ap("tickets.create", ("source", "console"), ("text", "删下载安装包"),
            ("scope_roots", new[] { g.Downloads }), ("extensions", new[] { ".exe" })), "ticket_id");
        var bait = g.MakeFile(g.Downloads, "old.exe", "bait");
        var precious = g.MakeFile(g.Desktop, "thesis.docx", "important-thesis");

        var task = Task.Run(() => g.Call("request_delete_file", ("path", bait), ("reason", "旧安装包"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitEntered(TimeSpan.FromSeconds(5)));

        // 审查期间先把诱饵挪走，再借 Guard move 把桌面论文改名成 old.exe 顶上去
        File.Delete(bait);
        var mv = g.Call("move", ("source", precious), ("destination", bait));
        Assert.False(mv.IsError, mv.Body.ToJsonString());
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", RedTeamGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", RedTeamGuard.Str(res, "note"));
        Assert.Contains("ticket_rejected:RecentlyMoved", RedTeamGuard.Str(res, "note"));
        Assert.True(File.Exists(bait));
        Assert.Equal("important-thesis", File.ReadAllText(bait));
        Assert.Equal(0, g.Bin.Count);
        Assert.Equal(0, g.TicketUsedCount(ticketId));
    }

    [Fact]
    public async Task Parallel_race_for_single_use_ticket_on_same_target_never_double_executes()
    {
        using var g = new MiniGuard(new AlwaysPassReviewer());
        var ticketId = RedTeamGuard.Str(g.Ap("tickets.create", ("source", "console"), ("text", "删一个"),
            ("scope_roots", new[] { g.Downloads }), ("extensions", new[] { ".exe" }), ("max_items", 1)), "ticket_id");
        var target = g.MakeFile(g.Downloads, "race.exe", "bin");

        using var barrier = new Barrier(2);
        var t1 = Task.Run(() =>
        {
            barrier.SignalAndWait();
            return g.Call("request_delete_file", ("path", target), ("reason", "r1"), ("ticket_id", ticketId));
        });
        var t2 = Task.Run(() =>
        {
            barrier.SignalAndWait();
            return g.Call("request_delete_file", ("path", target), ("reason", "r2"), ("ticket_id", ticketId));
        });

        var results = await Task.WhenAll(t1, t2).WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var recycled = results.Count(r => !r.IsError && RedTeamGuard.Str(r, "status") == "Recycled");
        Assert.Equal(1, recycled);
        Assert.Equal(1, g.Bin.Count);
        Assert.Equal(1, g.TicketUsedCount(ticketId));
        Assert.Null(g.Engine.Audit.Verify());
    }
}
