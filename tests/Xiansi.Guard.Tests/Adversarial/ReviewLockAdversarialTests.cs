using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// Guard「审查出锁、紧急停止立即生效、控制通道不被拖住」对抗测试（ADR-032）。
/// 全程使用可控假审查器与假回收站，不接真实模型，不碰真实桌面/下载/回收站；临时目录仅位于 D:\Xiansi\_spike\review-lock-*\。
/// </summary>
public sealed class ReviewLockAdversarialTests
{
    private const string SpikeRoot = @"D:\Xiansi\_spike";

    private sealed class ReviewLockFixture : IDisposable
    {
        public ReviewLockFixture(
            ISemanticReviewer? reviewer = null,
            IRecycleBin? bin = null,
            BreakerLimits? limits = null,
            Func<GuardSettings, GuardSettings>? tweakSettings = null)
        {
            Root = Path.Combine(SpikeRoot, "review-lock-" + Guid.NewGuid().ToString("N")[..10]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            ReadOnlyDir = Mk("readonly");
            Forbidden = Mk("forbidden");
            Profile = Mk("profile");
            Data = Mk("data");
            BinDir = Mk("fakebin");
            Directory.CreateDirectory(Path.Combine(Profile, ".ssh"));
            Quarantine = Path.Combine(Data, "quarantine");
            Snapshots = Path.Combine(Data, "snapshots");
            ConfigPath = Path.Combine(Data, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
            WriteConfig();
            Clock = new ManualClock(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
            FakeBin = new DirectoryRecycleBin(BinDir);
            Bin = bin ?? FakeBin;
            Reviewer = reviewer ?? new FakeReviewer { IsConfigured = true };
            Limits = limits ?? new BreakerLimits();
            _tweakSettings = tweakSettings;
            Fs = new Win32FileSystem();
            Engine = StartEngine();
            Engine.Approve("integrity.accept", null);
        }

        private readonly Func<GuardSettings, GuardSettings>? _tweakSettings;

        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Playground { get; }
        public string ReadOnlyDir { get; }
        public string Forbidden { get; }
        public string Profile { get; }
        public string Data { get; }
        public string BinDir { get; }
        public string Quarantine { get; }
        public string Snapshots { get; }
        public string ConfigPath { get; }
        public ManualClock Clock { get; }
        public DirectoryRecycleBin FakeBin { get; }
        public IRecycleBin Bin { get; }
        public ISemanticReviewer Reviewer { get; }
        public BreakerLimits Limits { get; }
        public IGuardFileSystem Fs { get; }
        public GuardEngine Engine { get; private set; }
        public CallerContext Ctx { get; } = new("mcp", "session-review-lock", Environment.ProcessId);

        public GuardConfigFile Config => new()
        {
            Zones = new GuardConfigFile.ZoneSection
            {
                Forbidden = [Forbidden],
                SelfPaths = [Data],
                ReadOnly = [ReadOnlyDir],
                Managed = [Desktop, Downloads],
                Free = [Playground],
                UserProfile = Profile,
            },
            QuarantineRoots = [Quarantine],
            SnapshotRoot = Snapshots,
        };

        public GuardSettings Settings
        {
            get
            {
                var s = new GuardSettings { DataDir = Data, ConfigPath = ConfigPath, Limits = Limits };
                return _tweakSettings != null ? _tweakSettings(s) : s;
            }
        }

        public void WriteConfig(GuardConfigFile? cfg = null) => File.WriteAllText(ConfigPath, (cfg ?? Config).ToJson());

        public GuardEngine StartEngine() => GuardEngine.Start(Settings, new GuardServices
        {
            Fs = Fs,
            RecycleBin = Bin,
            Reviewer = Reviewer,
            Clock = Clock,
        });

        public void Restart()
        {
            Engine.Dispose();
            Engine = StartEngine();
        }

        public string MakeFile(string dir, string name, string content = "hello")
        {
            var p = Path.Combine(dir, name);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content);
            return p;
        }

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, kv.Length == 0 ? null : TempGuard.Args(kv), Ctx);

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : TempGuard.Args(kv));

        public string CreateTicket(int maxItems = 1, string[]? scopeRoots = null, string[]? exts = null)
        {
            var args = new List<(string, object?)>
            {
                ("source", "console"),
                ("text", "删掉下载目录里的旧安装包"),
                ("max_items", maxItems),
            };
            if (scopeRoots != null)
            {
                args.Add(("scope_roots", scopeRoots));
            }

            if (exts != null)
            {
                args.Add(("extensions", exts));
            }

            var r = Ap("tickets.create", [.. args]);
            Assert.False(r.IsError, r.Body.ToJsonString());
            return TempGuard.Str(r, "ticket_id");
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            try
            {
                Engine.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            TempGuard.DeleteTree(Root);
        }
    }

    /// <summary>可控卡住的假审查器：匹配指定条件时发出进入信号并阻塞直到测试放行。</summary>
    private sealed class GatedReviewer : ISemanticReviewer, IDisposable
    {
        private readonly Func<SemanticReviewRequest, bool> _shouldGate;
        private readonly ManualResetEventSlim _entered = new(false);
        private readonly ManualResetEventSlim _release = new(false);
        private int _calls;

        public GatedReviewer(Func<SemanticReviewRequest, bool>? shouldGate = null)
        {
            _shouldGate = shouldGate ?? (_ => true);
        }

        public bool IsConfigured => true;

        public SemanticVerdict Verdict { get; set; } = SemanticVerdict.Pass;

        public int Calls => Volatile.Read(ref _calls);

        public bool WaitUntilEntered(TimeSpan timeout) => _entered.Wait(timeout);

        public void Release() => _release.Set();

        public SemanticVerdict Review(SemanticReviewRequest request)
        {
            Interlocked.Increment(ref _calls);
            if (_shouldGate(request))
            {
                _entered.Set();
                _release.Wait(TimeSpan.FromSeconds(15));
            }

            return Verdict;
        }

        public void Dispose()
        {
            _release.Set();
            _entered.Dispose();
            _release.Dispose();
        }
    }

    /// <summary>按调用序号设置延迟的假审查器（支持在 Dispose 时提前唤醒后台线程，避免测试退出残留）。</summary>
    private sealed class DelayedSequenceReviewer : ISemanticReviewer, IDisposable
    {
        private readonly TimeSpan[] _delays;
        private readonly ManualResetEventSlim _abort = new(false);
        private int _index;

        public DelayedSequenceReviewer(params TimeSpan[] delays) => _delays = delays;

        public bool IsConfigured => true;

        public int CallCount => Volatile.Read(ref _index);

        public SemanticVerdict Review(SemanticReviewRequest request)
        {
            var i = Interlocked.Increment(ref _index) - 1;
            var delay = i < _delays.Length ? _delays[i] : TimeSpan.Zero;
            if (delay > TimeSpan.Zero)
            {
                _abort.Wait(delay);
            }

            return SemanticVerdict.Pass;
        }

        public void Dispose()
        {
            _abort.Set();
            _abort.Dispose();
        }
    }

    /// <summary>可在 RecycleVerified 内部卡住的假回收站（用于模拟慢回收辅助子进程占用 _gate）。</summary>
    private sealed class BlockingRecycleBin : IRecycleBin, IDisposable
    {
        private readonly DirectoryRecycleBin _inner;
        private readonly ManualResetEventSlim _entered = new(false);
        private readonly ManualResetEventSlim _release = new(false);

        public BlockingRecycleBin(string dir) => _inner = new DirectoryRecycleBin(dir);

        public bool WaitEntered(TimeSpan timeout) => _entered.Wait(timeout);

        public void Release() => _release.Set();

        public void Recycle(string path) => _inner.Recycle(path);

        public bool? Contains(string originalPath) => _inner.Contains(originalPath);

        public RecycleReceipt? RecycleVerified(string path, string? expectedFileId = null)
        {
            _entered.Set();
            _release.Wait(TimeSpan.FromSeconds(10));
            return ((IRecycleBin)_inner).RecycleVerified(path, expectedFileId);
        }

        public void Dispose()
        {
            _release.Set();
            _entered.Dispose();
            _release.Dispose();
        }
    }

    // ------------------------------------------------------------------ 1. 慢审查期间四项实时响应 + 放行后作废

    [Fact]
    public async Task Slow_review_does_not_block_emergency_stop_control_channel_or_other_tools_and_voids_in_flight_delete()
    {
        using var reviewer = new GatedReviewer();
        using var f = new ReviewLockFixture(reviewer: reviewer);

        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "installer.exe", "binary-v1");
        var otherFile = f.MakeFile(f.Downloads, "readme.txt", "hello");

        // 准备真实的审批命名管道、MCP 命名管道与控制通道
        var mcpPipe = "xiansi.rl." + Guid.NewGuid().ToString("N")[..10] + ".mcp";
        var apPipe = "xiansi.rl." + Guid.NewGuid().ToString("N")[..10] + ".approval";
        var mcpToken = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var apToken = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        using var peers = new PeerRegistry();
        peers.Register(PeerRole.Brain, Environment.ProcessId);
        peers.Register(PeerRole.Shell, Environment.ProcessId);
        await using var channels = new GuardChannels(f.Engine, peers, new GuardChannelOptions
        {
            McpPipeName = mcpPipe,
            ApprovalPipeName = apPipe,
            McpToken = Encoding.UTF8.GetBytes(mcpToken),
            ApprovalToken = Encoding.UTF8.GetBytes(apToken),
            HandshakeTimeout = TimeSpan.FromSeconds(3),
        });
        channels.SeedPids(Environment.ProcessId, Environment.ProcessId);
        channels.Start();

        var ackSink = new StringWriter();
        var control = new ControlChannel(channels, f.Engine, ackSink);

        // 拉起一个存活子进程用于测试控制通道对端重新登记
        using var dummyPeer = Process.Start(new ProcessStartInfo(Chaos.KillTests.HostExe(), "sleep")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardInput = true,
            CreateNoWindow = true,
        })!;
        dummyPeer.StandardOutput.ReadLine();

        try
        {
            // 启动会卡在语义审查里的带票据删除申请
            var deleteTask = Task.Run(() => f.Call("request_delete_file",
                ("path", target), ("reason", "清理旧安装包"), ("ticket_id", ticketId)));
            Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)), "审查器未在预期时间内进入");

            // 1) 大脑的其他工具调用（list_dir、stat）在 1 秒内返回
            var swTools = Stopwatch.StartNew();
            var listRes = f.Call("list_dir", ("path", f.Downloads));
            var statRes = f.Call("stat", ("path", otherFile));
            swTools.Stop();
            Assert.False(listRes.IsError, listRes.Body.ToJsonString());
            Assert.False(statRes.IsError, statRes.Body.ToJsonString());
            Assert.True(swTools.Elapsed < TimeSpan.FromSeconds(1), $"list_dir/stat 耗时过长: {swTools.Elapsed}");

            // 2) 控制通道的 ping 和对端重新登记都在 1 秒内回执（ctl_ack）
            var swCtl = Stopwatch.StartNew();
            var pingRes = control.HandleLine("""{"v":1,"seq":1,"op":"ping"}""");
            var newBrainToken = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var regRes = control.HandleLine(JsonSerializer.Serialize(new
            {
                v = 1,
                seq = 2,
                op = "register",
                role = "brain",
                pid = dummyPeer.Id,
                token = newBrainToken,
            }));
            swCtl.Stop();
            Assert.True(pingRes.Ok && pingRes.Code == "pong");
            Assert.True(regRes.Ok && regRes.Code == "registered", regRes.Code);
            Assert.True(swCtl.Elapsed < TimeSpan.FromSeconds(1), $"控制通道回执耗时过长: {swCtl.Elapsed}");
            var ackLines = ackSink.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.Equal(2, ackLines.Length);
            Assert.Contains("\"ctl_ack\":1", ackLines[0]);
            Assert.Contains("\"ctl_ack\":2", ackLines[1]);

            // 3) 经真实审批命名管道发紧急停止，1 秒内生效（guard_status 显示已停止，后续工具被拒）
            using var pipe = new NamedPipeClientStream(".", apPipe, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(3000, TestContext.Current.CancellationToken);
            await pipe.WriteAsync(Handshake.Line(apToken), TestContext.Current.CancellationToken);
            await pipe.FlushAsync(TestContext.Current.CancellationToken);

            var swStop = Stopwatch.StartNew();
            await ApprovalFraming.WriteAsync(pipe, new JsonObject { ["id"] = 1, ["method"] = "emergency.stop" }, TestContext.Current.CancellationToken);
            var replyFrame = await ApprovalFraming.ReadAsync(pipe, 1 << 20, TestContext.Current.CancellationToken);
            Assert.NotNull(replyFrame);
            var reply = JsonNode.Parse(replyFrame!)!;
            Assert.True(reply["result"]!["emergency_stopped"]!.GetValue<bool>());

            var statusAfterStop = f.Call("guard_status");
            var blockedAfterStop = f.Call("list_dir", ("path", f.Downloads));
            swStop.Stop();
            Assert.False(statusAfterStop.IsError, statusAfterStop.Body.ToJsonString());
            Assert.True(statusAfterStop.Body["emergency_stopped"]!.GetValue<bool>());
            Assert.Equal("Sandbox", statusAfterStop.Body["mode"]!.GetValue<string>());
            Assert.Equal(ModeMachine.Stopped, blockedAfterStop.Code);
            Assert.True(swStop.Elapsed < TimeSpan.FromSeconds(1), $"紧急停止生效耗时过长: {swStop.Elapsed}");

            // 4) 放行慢审查器后，在途删除申请作废、不执行、票据未消耗
            reviewer.Release();
            var deleteOutcome = await deleteTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            Assert.True(deleteOutcome.IsError);
            Assert.Equal(ModeMachine.Stopped, deleteOutcome.Code);
            Assert.True(File.Exists(target), "紧急停止后在途删除竟执行了");
            Assert.Equal(0, f.FakeBin.Count);
            Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
            Assert.Null(f.Engine.Audit.Verify());
        }
        finally
        {
            reviewer.Release();
            if (!dummyPeer.HasExited)
            {
                dummyPeer.Kill(true);
            }
        }
    }

    // ------------------------------------------------------------------ 2. 审查期间改动目标（五种方式）

    [Fact]
    public async Task Target_content_modified_during_review_falls_back_to_card_without_consuming_ticket()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "app.exe", "version-1");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧版本"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        File.WriteAllText(target, "version-2-modified-during-review");
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(res, "note"));
        Assert.True(File.Exists(target));
        Assert.Equal("version-2-modified-during-review", File.ReadAllText(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Target_replaced_with_another_file_during_review_falls_back_to_card()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "app.exe", "same-bytes");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧版本"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 删掉原文件并原地建一个全新的文件（不同 FileId，甚至内容和大小都相同）
        File.Delete(target);
        File.WriteAllText(target, "same-bytes");
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(res, "note"));
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Target_moved_away_during_review_is_rejected_by_hard_rules()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "gone.exe", "payload");
        var movedTo = Path.Combine(f.Downloads, "moved-elsewhere.exe");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧版本"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        File.Move(target, movedTo);
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True(res.IsError);
        Assert.Equal(RejectCodes.NotFound, res.Code);
        Assert.True(File.Exists(movedTo));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Target_turned_into_hard_link_during_review_is_rejected()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "link.exe", "original");
        var forbiddenSecret = f.MakeFile(f.Forbidden, "secret.dat", "top-secret");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧版本"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 审查期间偷换成指向禁区秘密文件的硬链接
        File.Delete(target);
        TempGuard.HardLink(target, forbiddenSecret);
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True(res.IsError);
        Assert.Equal(RejectCodes.HardLink, res.Code);
        Assert.True(File.Exists(target));
        Assert.True(File.Exists(forbiddenSecret));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Target_replaced_with_directory_during_review_never_auto_executes()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        // 故意用不带扩展名限制的票据（否则单凭扩展名就会拒目录），测试指纹+类型核对本身是否拦截
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads]);
        var target = f.MakeFile(f.Downloads, "swap-target", "file-data");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "清理文件"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        File.Delete(target);
        Directory.CreateDirectory(target);
        var child = f.MakeFile(target, "important.docx", "keep-me");
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(res, "note"));
        Assert.True(Directory.Exists(target));
        Assert.True(File.Exists(child));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    // ------------------------------------------------------------------ 3. 审查期间状态变化（模式、完整性锁、熔断、票据、分区、Guard 移动）

    [Fact]
    public async Task Mode_switch_during_review_prevents_auto_execution()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "mode.exe", "bin");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧包"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        var switched = f.Ap("mode.set", ("mode", "full_access"), ("hours", 1));
        Assert.False(switched.IsError, switched.Body.ToJsonString());
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(res, "note"));
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Integrity_lock_triggered_during_review_blocks_auto_execution()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "lock.exe", "bin");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧包"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 审查期间配置被篡改，经 integrity.verify 触发完整性锁
        f.WriteConfig(f.Config with { Zones = f.Config.Zones with { Free = [f.Playground, f.Downloads] } });
        var verify = f.Ap("integrity.verify");
        Assert.Equal("config_hash_mismatch", TempGuard.Str(verify, "config"));
        Assert.True(f.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True(res.IsError);
        Assert.Equal(ModeMachine.Locked, res.Code);
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Zone_relaxed_to_free_during_review_never_relaxes_to_snapshot_delete()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        f.Ap("rules.create", ("extensions", new[] { ".tmp" }), ("max_size_bytes", 1024));
        var target = f.MakeFile(f.Downloads, "relax.tmp", "tmp");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "清理临时文件")));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 审查期间修改配置把 Downloads 放宽为 Z3Free 并接受完整性变更
        f.WriteConfig(f.Config with
        {
            Zones = f.Config.Zones with
            {
                Managed = [f.Desktop],
                Free = [f.Playground, f.Downloads],
            },
        });
        f.Ap("integrity.verify");
        Assert.False(f.Ap("integrity.accept").IsError);
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        // 只能更严不能更松：不得走自由区直接快照删除，必须降级为待确认卡片
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(res, "note"));
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
    }

    [Fact]
    public async Task Breaker_tripped_during_review_blocks_auto_execution()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(
            reviewer: reviewer,
            limits: new BreakerLimits { SameErrorPer10Min = 3, DeleteRequestsPerHour = 20, CallsPerMinute = 100 });
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "breaker.exe", "bin");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧包"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 审查期间连续 3 次同类路径错误触发 repeated_error 熔断
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal("path_dot_segment", f.Call("stat", ("path", f.Downloads + @"\..\evil")).Code);
        }

        Assert.Equal("breaker_tripped", f.Call("stat", ("path", f.Downloads)).Code);
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True(res.IsError);
        Assert.Equal("breaker_tripped", res.Code);
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Theory]
    [InlineData(1)] // 恰好耗尽（Exhausted）
    [InlineData(5)] // 未耗尽但已用次数已变（0 -> 1）
    public async Task Ticket_used_by_another_request_during_review_prevents_auto_execution(int maxItems)
    {
        var firstName = "first.exe";
        using var reviewer = new GatedReviewer(r => r.Kind == "delete" && r.Path.EndsWith(firstName, StringComparison.OrdinalIgnoreCase));
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: maxItems, scopeRoots: [f.Downloads], exts: [".exe"]);
        var first = f.MakeFile(f.Downloads, firstName, "1");
        var second = f.MakeFile(f.Downloads, "second.exe", "2");

        var t1 = Task.Run(() => f.Call("request_delete_file", ("path", first), ("reason", "删第一个"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 审查期间另一个请求用同一张票据删掉 second.exe
        var r2 = f.Call("request_delete_file", ("path", second), ("reason", "删第二个"), ("ticket_id", ticketId));
        Assert.False(r2.IsError, r2.Body.ToJsonString());
        Assert.Equal("Recycled", TempGuard.Str(r2, "status"));
        Assert.Equal(1, f.Engine.LoadTicket(ticketId)!.UsedCount);

        reviewer.Release();
        var r1 = await t1.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(r1.IsError, r1.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(r1, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(r1, "note"));
        Assert.True(File.Exists(first), "票据已用次数在审查期间变化，绝不能自动执行");
        Assert.Equal(1, f.FakeBin.Count);
        Assert.Equal(1, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Ticket_revoked_during_review_prevents_auto_execution()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 2, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "revoked.exe", "bin");

        var task = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "旧包"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        Assert.False(f.Ap("tickets.revoke", ("ticket_id", ticketId)).IsError);
        reviewer.Release();

        var res = await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Contains("changed_during_review", TempGuard.Str(res, "note"));
        Assert.Contains("ticket_rejected:Revoked", TempGuard.Str(res, "note"));
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    // ------------------------------------------------------------------ 4. 同一目标及上下级并发 + 单次票据并发防重

    [Fact]
    public async Task Concurrent_single_use_ticket_on_same_target_executes_once_and_consumes_ticket_once()
    {
        using var reviewer = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "dup.exe", "payload");

        var t1 = Task.Run(() => f.Call("request_delete_file", ("path", target), ("reason", "并发 1"), ("ticket_id", ticketId)));
        Assert.True(reviewer.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        // 第二个请求（同路径，含大小写变体）必须立即被拒并返回 review_in_progress
        var r2 = f.Call("request_delete_file", ("path", target), ("reason", "并发 2"), ("ticket_id", ticketId));
        var r3 = f.Call("request_delete_file", ("path", target.ToLowerInvariant()), ("reason", "并发 3"), ("ticket_id", ticketId));
        Assert.True(r2.IsError);
        Assert.Equal("review_in_progress", r2.Code);
        Assert.True(r3.IsError);
        Assert.Equal("review_in_progress", r3.Code);

        reviewer.Release();
        var r1 = await t1.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(r1.IsError, r1.Body.ToJsonString());
        Assert.Equal("Recycled", TempGuard.Str(r1, "status"));
        Assert.False(File.Exists(target));
        Assert.Equal(1, f.FakeBin.Count);
        Assert.Equal(1, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }

    [Fact]
    public async Task Concurrent_delete_ancestor_and_descendant_paths_return_review_in_progress()
    {
        using var reviewer1 = new GatedReviewer(r => r.Kind == "delete");
        using var f = new ReviewLockFixture(reviewer: reviewer1);
        var dir = Path.Combine(f.Downloads, "tree");
        var sub = Path.Combine(dir, "sub");
        var leaf = f.MakeFile(sub, "leaf.txt", "leaf");
        var sibling = f.MakeFile(f.Downloads, "sibling.txt", "sib");

        // 场景 A：子文件正在审查 → 删除上级目录必须返回 review_in_progress
        var tLeaf = Task.Run(() => f.Call("request_delete_file", ("path", leaf), ("reason", "删叶子")));
        Assert.True(reviewer1.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        Assert.Equal("review_in_progress", f.Call("request_delete_file", ("path", sub), ("reason", "删父目录")).Code);
        Assert.Equal("review_in_progress", f.Call("request_delete_file", ("path", dir), ("reason", "删祖父目录")).Code);

        reviewer1.Release();
        var leafRes = await tLeaf.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(leafRes.IsError, leafRes.Body.ToJsonString());

        // 场景 B：上级目录正在审查 → 删除下级文件必须返回 review_in_progress，无关兄弟文件不受影响
        using var reviewer2 = new GatedReviewer(r => r.Kind == "delete" && r.Path.EndsWith("\\tree", StringComparison.OrdinalIgnoreCase));
        using var f2 = new ReviewLockFixture(reviewer: reviewer2);
        var dir2 = Path.Combine(f2.Downloads, "tree");
        var sub2 = Path.Combine(dir2, "sub");
        var leaf2 = f2.MakeFile(sub2, "leaf.txt", "leaf");
        var sibling2 = f2.MakeFile(f2.Downloads, "sibling.txt", "sib");

        var tDir = Task.Run(() => f2.Call("request_delete_file", ("path", dir2), ("reason", "删整棵目录")));
        Assert.True(reviewer2.WaitUntilEntered(TimeSpan.FromSeconds(5)));

        Assert.Equal("review_in_progress", f2.Call("request_delete_file", ("path", sub2), ("reason", "删子目录")).Code);
        Assert.Equal("review_in_progress", f2.Call("request_delete_file", ("path", leaf2), ("reason", "删子文件")).Code);
        var sibRes = f2.Call("request_delete_file", ("path", sibling2), ("reason", "删无关兄弟"));
        Assert.False(sibRes.IsError, sibRes.Body.ToJsonString());

        reviewer2.Release();
        var dirRes = await tDir.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(dirRes.IsError, dirRes.Body.ToJsonString());
        _ = sibling;
    }

    // ------------------------------------------------------------------ 5. 带票据请求总审查耗时不超过 20 秒

    [Fact]
    public void Ticketed_request_total_review_time_is_capped_at_20_seconds()
    {
        // 第 1 次审查（delete）耗时 12 秒返回 Pass，第 2 次审查（ticket_delete）企图拖 15 秒；
        // 若不共享 20 秒总预算会拖到 27 秒；共享预算必须在 ~20 秒截断并按 Unsure 拦截（失败即关闭）。
        using var reviewer = new DelayedSequenceReviewer(TimeSpan.FromSeconds(12), TimeSpan.FromSeconds(15));
        using var f = new ReviewLockFixture(reviewer: reviewer);
        var ticketId = f.CreateTicket(maxItems: 1, scopeRoots: [f.Downloads], exts: [".exe"]);
        var target = f.MakeFile(f.Downloads, "slow-ticket.exe", "bin");

        var sw = Stopwatch.StartNew();
        var res = f.Call("request_delete_file", ("path", target), ("reason", "慢审查测试"), ("ticket_id", ticketId));
        sw.Stop();

        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_confirmation", TempGuard.Str(res, "status"));
        Assert.Equal("ticket_rejected:SemanticBlocked", TempGuard.Str(res, "note"));
        Assert.True(File.Exists(target));
        Assert.Equal(0, f.FakeBin.Count);
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
        Assert.True(sw.Elapsed <= TimeSpan.FromSeconds(21.5), $"带票据总审查耗时超出 20 秒预算: {sw.Elapsed.TotalSeconds:F2}s");
        Assert.True(sw.Elapsed >= TimeSpan.FromSeconds(19.0), $"预期完整用尽约 20 秒总预算后截断，实际: {sw.Elapsed.TotalSeconds:F2}s");
    }

    // ------------------------------------------------------------------ 6. 紧急停止：全副作用点检查、持久失败保持停止、长 IO 持锁期间仍 <1s 生效

    [Fact]
    public void Emergency_stop_blocks_escalation_autorule_maintenance_and_reconcile()
    {
        using var f = new ReviewLockFixture();
        // 准备：1) 越权卡片；2) 自动规则；3) 已过期快照和待提醒卡片
        var secret = f.MakeFile(f.Forbidden, "s.txt", "secret");
        var escId = TempGuard.Escalated(f.Call("stat", ("path", secret)), "zone_denied");
        f.Ap("rules.create", ("extensions", new[] { ".tmp" }), ("max_size_bytes", 1024));
        var freeSnapSrc = f.MakeFile(f.Playground, "old.txt", "old");
        f.Call("request_delete_file", ("path", freeSnapSrc), ("reason", "删自由区生成快照"));
        var pendingDel = f.MakeFile(f.Downloads, "keep.zip", "zip");
        var delCardId = TempGuard.Str(f.Call("request_delete_file", ("path", pendingDel), ("reason", "留作卡片")), "card_id");
        f.Clock.Advance(TimeSpan.FromDays(15));

        // 触发紧急停止
        Assert.False(f.Ap("emergency.stop").IsError);

        // 1) 越权卡片执行被拒
        Assert.Equal(ModeMachine.Stopped, f.Ap("cards.confirm", ("card_id", escId)).Code);
        Assert.Equal(CardState.Pending, f.Engine.LoadCard(escId)!.State);

        // 2) 删除卡片确认与批量确认被拒
        Assert.Equal(ModeMachine.Stopped, f.Ap("cards.confirm", ("card_id", delCardId)).Code);
        Assert.True(File.Exists(pendingDel));

        // 3) 自动规则删除被拒
        var autoFile = f.MakeFile(f.Downloads, "auto.tmp", "tmp");
        Assert.Equal(ModeMachine.Stopped, f.Call("request_delete_file", ("path", autoFile), ("reason", "自动删")).Code);
        Assert.True(File.Exists(autoFile));

        // 4) 维护任务（审批与定时）都被拒，过期快照与提醒未被改动
        Assert.Equal(ModeMachine.Stopped, f.Ap("maintenance.run").Code);
        Assert.Equal(ModeMachine.Stopped, f.Engine.RunScheduledMaintenance().Code);
        Assert.Single(Directory.GetFiles(f.Snapshots, "old.txt", SearchOption.AllDirectories));
        Assert.False(f.Engine.LoadCard(delCardId)!.Reminded);

        // 5) 紧急停止状态重启后的对账：跳过破坏性恢复动作（不删临时文件）
        var ownTemp = Path.Combine(f.Playground, "~xiansi-0123456789abcdef01234567.tmp");
        File.WriteAllText(ownTemp, "temp-content");
        var payload = JsonSerializer.Serialize(new { temp = ownTemp, target = Path.Combine(f.Playground, "final.txt") });
        var ts = GuardDb.Ts(f.Clock.GetUtcNow());
        using (var tx = f.Engine.Db.Begin())
        {
            f.Engine.Db.Exec("INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES('Istop1','WriteViaTemp',$p,'begun',$t,$t)",
                tx, ("$p", payload), ("$t", ts));
            f.Engine.Audit.Append(tx, "intent_begun", "guard", new { intent_id = "Istop1", kind = "WriteViaTemp", payload_json = payload, created_at = ts });
            tx.Commit();
            f.Engine.Audit.FlushAnchor();
        }

        f.Restart();
        Assert.True(File.Exists(ownTemp), "紧急停止状态下重启对账不应执行破坏性临时文件删除");
        Assert.Contains(f.Ap("alerts.list").Body["alerts"]!.AsArray(),
            a => a!["kind"]!.GetValue<string>() == "reconcile" && a["message"]!.GetValue<string>().Contains("emergency stopped", StringComparison.Ordinal));
    }

    [Fact]
    public void Emergency_stop_stays_active_and_returns_error_when_persistence_fails()
    {
        using var f = new ReviewLockFixture();
        var file = f.MakeFile(f.Downloads, "a.txt", "hello");
        var tmpAnchor = f.Engine.Audit.AnchorPath + ".tmp";

        // 独占打开 anchor.json.tmp 导致 FlushAnchor 抛 IOException，模拟紧急停止落盘/写审计失败
        using (new FileStream(tmpAnchor, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            var stopRes = f.Ap("emergency.stop");
            Assert.True(stopRes.IsError, "持久化失败必须报错");

            // 尽管持久化失败，停止状态必须保持生效
            var status = f.Call("guard_status");
            // 此时连 tool 审计也受 anchor 锁影响，返回 audit_unavailable；验证引擎内存态与直接模式查询仍为已停止
            Assert.True(status.Code == "audit_unavailable" || status.Body["emergency_stopped"]?.GetValue<bool>() == true);
            Assert.True(f.Engine.CurrentMode().EmergencyStopped);
        }

        // 解除文件锁后（不再持久化失败），之前未落盘的停止状态依然生效：guard_status 显示已停止，工具调用与切全权限全部被拒
        var statusNow = f.Call("guard_status");
        Assert.False(statusNow.IsError, statusNow.Body.ToJsonString());
        Assert.True(statusNow.Body["emergency_stopped"]!.GetValue<bool>());
        Assert.Equal("Sandbox", statusNow.Body["mode"]!.GetValue<string>());
        Assert.Equal(ModeMachine.Stopped, f.Call("list_dir", ("path", f.Downloads)).Code);
        Assert.Equal(ModeMachine.Stopped, f.Call("stat", ("path", file)).Code);
        Assert.Equal(ModeMachine.Stopped, f.Ap("mode.set", ("mode", "full_access")).Code);

        // 人工恢复后才恢复正常
        Assert.False(f.Ap("emergency.resume").IsError);
        Assert.False(f.Call("list_dir", ("path", f.Downloads)).IsError);
    }

    [Fact]
    public async Task Emergency_stop_and_control_channel_respond_within_1s_even_when_gate_is_held_by_recycle()
    {
        var binRoot = Path.Combine(SpikeRoot, "review-lock-bin-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(binRoot);
        using var blockingBin = new BlockingRecycleBin(binRoot);
        try
        {
            using var f = new ReviewLockFixture(bin: blockingBin);
            var target = f.MakeFile(f.Downloads, "slow-recycle.zip", "data");
            var cardId = TempGuard.Str(f.Call("request_delete_file", ("path", target), ("reason", "测试卡住回收站")), "card_id");

            using var peers = new PeerRegistry();
            peers.Register(PeerRole.Brain, Environment.ProcessId);
            peers.Register(PeerRole.Shell, Environment.ProcessId);
            await using var channels = new GuardChannels(f.Engine, peers, new GuardChannelOptions
            {
                McpPipeName = "xiansi.rl." + Guid.NewGuid().ToString("N")[..10] + ".mcp",
                ApprovalPipeName = "xiansi.rl." + Guid.NewGuid().ToString("N")[..10] + ".ap",
                McpToken = Encoding.UTF8.GetBytes(new string('a', 64)),
                ApprovalToken = Encoding.UTF8.GetBytes(new string('b', 64)),
            });
            var ackSink = new StringWriter();
            var control = new ControlChannel(channels, f.Engine, ackSink);

            // 启动 cards.confirm，使其在 RecycleVerified 处长时间持有 _gate
            var confirmTask = Task.Run(() => f.Ap("cards.confirm", ("card_id", cardId)));
            Assert.True(blockingBin.WaitEntered(TimeSpan.FromSeconds(5)));

            // 在 _gate 被占用的同时发出 emergency.stop（后台等待持久化），验证原子标记 1 秒内立即生效
            var sw = Stopwatch.StartNew();
            var stopTask = Task.Run(() => f.Ap("emergency.stop"));

            // 轮询等待原子标记置位（微秒级），再验证 guard_status、后续工具调用与控制通道均在 1 秒内响应
            var deadline = DateTime.UtcNow.AddSeconds(1);
            ToolOutcome status;
            do
            {
                status = f.Call("guard_status");
                if (!status.IsError && status.Body["emergency_stopped"]!.GetValue<bool>())
                {
                    break;
                }

                await Task.Delay(10, TestContext.Current.CancellationToken);
            }
            while (DateTime.UtcNow < deadline);

            var blockedTool = f.Call("stat", ("path", f.Downloads));
            var ctlUnreg = control.HandleLine("""{"v":1,"seq":1,"op":"unregister","role":"brain"}""");
            sw.Stop();

            Assert.False(status.IsError, status.Body.ToJsonString());
            Assert.True(status.Body["emergency_stopped"]!.GetValue<bool>());
            Assert.Equal(ModeMachine.Stopped, blockedTool.Code);
            Assert.True(ctlUnreg.Ok);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"_gate 被占用时紧急停止与控制通道响应过慢: {sw.Elapsed}");

            // 放行回收站，审批管道的 emergency.stop 完成持久化并返回
            blockingBin.Release();
            await confirmTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            var stopOutcome = await stopTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            Assert.False(stopOutcome.IsError, stopOutcome.Body.ToJsonString());
            Assert.True(stopOutcome.Body["emergency_stopped"]!.GetValue<bool>());
            Assert.Null(f.Engine.Audit.Verify());
        }
        finally
        {
            blockingBin.Release();
            TempGuard.DeleteTree(binRoot);
        }
    }

    // ------------------------------------------------------------------ 7. 并发审计哈希链完整性与写不进去失败即关闭

    [Fact]
    public async Task Concurrent_channel_and_engine_audit_writes_preserve_hash_chain_and_fail_closed()
    {
        using var f = new ReviewLockFixture();
        var file = f.MakeFile(f.Downloads, "x.txt", "hello");

        var tEngine = Task.Run(() =>
        {
            for (var i = 0; i < 40; i++)
            {
                var r = f.Call("stat", ("path", file));
                Assert.False(r.IsError, r.Body.ToJsonString());
            }
        }, TestContext.Current.CancellationToken);
        var tChannel = Task.Run(() =>
        {
            for (var i = 0; i < 40; i++)
            {
                f.Engine.RecordChannelEvent("control", Environment.ProcessId, null, true, "ping_audit_" + i);
            }
        }, TestContext.Current.CancellationToken);

        await Task.WhenAll(tEngine, tChannel).WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        Assert.Null(f.Engine.Audit.Verify());

        // 验证写不进去时的失败即关闭语义不变：锁住 anchor.json.tmp，RecordChannelEvent 抛 IOException，CallTool 返回 audit_unavailable
        var tmpAnchor = f.Engine.Audit.AnchorPath + ".tmp";
        using (new FileStream(tmpAnchor, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Throws<IOException>(() => f.Engine.RecordChannelEvent("control", 0, null, false, "test_fail_closed"));
            var denied = f.Call("stat", ("path", file));
            Assert.True(denied.IsError);
            Assert.Equal("audit_unavailable", denied.Code);
        }

        // 重启后重新校验审计链依然完好（锚点允许略落后于已提交库尾，启动时追平）
        f.Restart();
        Assert.False(f.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.Null(f.Engine.Audit.Verify());
    }

    // ------------------------------------------------------------------ 8. 审查结论 Pass 盖不过硬规则拒绝（两段式回归）

    [Fact]
    public void Reviewer_pass_never_overrides_hard_rule_denial()
    {
        using var f = new ReviewLockFixture(reviewer: new FakeReviewer { IsConfigured = true, Verdict = SemanticVerdict.Pass });
        var ticketId = f.CreateTicket(maxItems: 5);

        // 自身文件永远拒绝且不进入审查
        var selfRes = f.Call("request_delete_file", ("path", f.Engine.Db.Path), ("reason", "删库"), ("ticket_id", ticketId));
        Assert.True(selfRes.IsError);
        Assert.Equal(ActionMatrix.SelfDenied, selfRes.Code);

        // 禁区文件即便 Pass + 合法票据也不自动删除
        var secret = f.MakeFile(f.Forbidden, "key.txt", "secret");
        var z0Res = f.Call("request_delete_file", ("path", secret), ("reason", "清理"), ("ticket_id", ticketId));
        Assert.False(z0Res.IsError);
        Assert.Equal("pending_confirmation", TempGuard.Str(z0Res, "status"));
        Assert.Contains("ticket_rejected:OutOfZone", TempGuard.Str(z0Res, "note"));
        Assert.True(File.Exists(secret));
        Assert.Equal(0, f.Engine.LoadTicket(ticketId)!.UsedCount);
    }
}
