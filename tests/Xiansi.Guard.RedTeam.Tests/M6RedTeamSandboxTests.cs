using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Sandbox;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M6 红队 — 攻击面 2：MXC 自由区代码沙箱与防呆对抗（ADR-041）。
/// 临时文件仅放 D:\Xiansi\_spike\m6-redteam-*\，全程普通权限、零 UAC、零外网。
/// </summary>
public sealed class M6RedTeamSandboxTests
{
    private const string SpikeBase = @"D:\Xiansi\_spike";

    private sealed class FakeGameProbe : IGameActivityProbe
    {
        public bool Gaming { get; set; }
        public bool IsUserGaming() => Gaming;
    }

    private sealed class RecordingSandboxRuntime : ISandboxRuntime
    {
        public bool ProbeSucceeds { get; set; } = true;
        public string? ProbeError { get; set; }
        public bool BlockUntilCancelled { get; set; }
        public int ProbeCount { get; private set; }
        public int ExecuteCount { get; private set; }
        public SandboxExecutionRequest? LastRequest { get; private set; }
        public TaskCompletionSource<bool> ExecutionStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public SandboxProbeResult Probe(SandboxExecutionRequest request)
        {
            ProbeCount++;
            LastRequest = request;
            return ProbeSucceeds
                ? new SandboxProbeResult(true, "ProcessContainer", [], null)
                : new SandboxProbeResult(false, null, ["mxc_unavailable"], ProbeError ?? "mxc probe failed");
        }

        public async Task<SandboxExecutionResult> ExecuteAsync(SandboxExecutionRequest request, CancellationToken ct)
        {
            ExecuteCount++;
            LastRequest = request;
            ExecutionStarted.TrySetResult(true);
            if (BlockUntilCancelled)
            {
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                }
                catch (OperationCanceledException)
                {
                    return new SandboxExecutionResult(false, -1, string.Empty, string.Empty, false, true, "sandbox_cancelled", "cancelled", []);
                }
            }

            return new SandboxExecutionResult(true, 0, "sandbox-ok", string.Empty, false, false, null, null, []);
        }

        public IReadOnlyList<string> FindResidualAppContainerAces(string rootDir) => [];
    }

    private sealed class M6SandboxFixture : IDisposable
    {
        public string Root { get; }
        public string Playground { get; }
        public string Desktop { get; }
        public string Forbidden { get; }
        public string ReadOnlyDir { get; }
        public string DataDir { get; }
        public string ConfigPath { get; }
        public string Snapshots { get; }
        public string Quarantine { get; }
        public ManualClock Clock { get; }
        public FakeGameProbe Game { get; } = new();
        public RecordingSandboxRuntime Runtime { get; } = new();
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("mcp", "m6-rt-sbx", Environment.ProcessId);

        public M6SandboxFixture(Func<GuardSettings, GuardSettings>? tweak = null)
        {
            Root = Path.Combine(SpikeBase, "m6-redteam-sbx-" + Guid.NewGuid().ToString("N")[..8]);
            Playground = Mk("playground");
            Desktop = Mk("Desktop");
            Forbidden = Mk("forbidden");
            ReadOnlyDir = Mk("readonly");
            DataDir = Mk("data");
            Snapshots = Mk("snapshots");
            Quarantine = Mk("quarantine");
            var binDir = Mk("fakebin");
            ConfigPath = Path.Combine(DataDir, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [Forbidden],
                    SelfPaths = [DataDir],
                    ReadOnly = [ReadOnlyDir],
                    Managed = [Desktop],
                    Free = [Playground],
                    UserProfile = Root,
                },
                QuarantineRoots = [Quarantine],
                SnapshotRoot = Snapshots,
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());
            Clock = new ManualClock(new DateTimeOffset(2026, 12, 4, 8, 0, 0, TimeSpan.Zero));
            var baseSettings = new GuardSettings { DataDir = DataDir, ConfigPath = ConfigPath };
            var settings = tweak != null ? tweak(baseSettings) : baseSettings;
            Engine = GuardEngine.Start(settings, new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = new DirectoryRecycleBin(binDir),
                Clock = Clock,
                Game = Game,
                SandboxRuntime = Runtime,
            });
            Engine.Approve("integrity.accept", null);
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, RedTeamGuard.Args(kv), Ctx);

        public void Dispose()
        {
            try { Engine.Dispose(); } catch { }
            RedTeamGuard.DeleteTree(Root);
        }
    }

    // ------------------------------------------------------------------ 2.1 越界与不静默降级

    [Fact]
    public void Run_sandbox_rejects_outside_free_zone_junction_and_probe_failure_without_fallback()
    {
        using var fx = new M6SandboxFixture();

        // 1) working_dir 指向托管区 Desktop → 拒绝
        var rDesktop = fx.Call("run_sandbox", ("command", "echo hi"), ("working_dir", fx.Desktop));
        Assert.True(rDesktop.IsError);
        Assert.Equal("sandbox_requires_free_zone", rDesktop.Code);

        // 2) working_dir 指向 Guard 自身目录 → self_files_denied
        var rSelf = fx.Call("run_sandbox", ("command", "echo hi"), ("working_dir", fx.DataDir));
        Assert.True(rSelf.IsError);
        Assert.Equal(ActionMatrix.SelfDenied, rSelf.Code);

        // 3) working_dir 为自由区内的 Junction 指向 Desktop → PathNormalizer 拒绝重解析点
        var junctionDir = Path.Combine(fx.Playground, "escape_link");
        RedTeamGuard.Junction(junctionDir, fx.Desktop);
        var rJunc = fx.Call("run_sandbox", ("command", "echo hi"), ("working_dir", junctionDir));
        Assert.True(rJunc.IsError);
        Assert.Equal(0, fx.Runtime.ExecuteCount);

        // 4) ISandboxRuntime.Probe 失败 → 返回 sandbox_probe_failed，绝不静默降级执行
        fx.Runtime.ProbeSucceeds = false;
        fx.Runtime.ProbeError = "AppContainer tier unavailable";
        var rProbe = fx.Call("run_sandbox", ("command", "echo hi"), ("working_dir", fx.Playground));
        Assert.True(rProbe.IsError);
        Assert.Equal("sandbox_probe_failed", rProbe.Code);
        Assert.Equal(0, fx.Runtime.ExecuteCount);
    }

    // ------------------------------------------------------------------ 2.2 环境变量白名单与 DeniedPaths 二道防护

    [Fact]
    public void Sandbox_environment_strips_host_secrets_and_denied_paths_cover_all_sensitive_zones()
    {
        using var fx = new M6SandboxFixture();

        // 注入宿主敏感环境变量（测试结束后立即清理）
        var injected = new Dictionary<string, string>
        {
            ["DEEPSEEK_API_KEY"] = "fake-redteam-key-000",
            ["GITHUB_TOKEN"] = "fake-redteam-ghp-000",
            ["HTTP_PROXY"] = "http://127.0.0.1:7897",
            ["SESSION_COOKIE"] = "fake-cookie",
            ["DB_PASSWORD"] = "fake-pass",
        };
        var originals = injected.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (k, v) in injected)
            {
                Environment.SetEnvironmentVariable(k, v);
            }

            var res = fx.Call("run_sandbox", ("command", "python -c print(1)"), ("working_dir", fx.Playground), ("network", "proxy"));
            Assert.False(res.IsError, res.Body.ToJsonString());
            var req = fx.Runtime.LastRequest;
            Assert.NotNull(req);

            // 严禁泄露任何宿主敏感键或 7897
            Assert.True(SandboxEnvironmentBuilder.ValidateSanitized(req!.Environment, SandboxNetworkMode.Proxy, req.GuardProxyPort, out var vio), vio);
            foreach (var badKey in new[] { "DEEPSEEK_API_KEY", "GITHUB_TOKEN", "SESSION_COOKIE", "DB_PASSWORD" })
            {
                Assert.False(req.Environment.ContainsKey(badKey));
            }
            Assert.DoesNotContain("7897", req.Environment["HTTP_PROXY"]);
            Assert.Contains($"127.0.0.1:{fx.Engine.OutboundProxy.ListenPort}", req.Environment["HTTP_PROXY"]);

            // 核对 DeniedPaths 必含 Guard 数据/配置/快照/隔离区与全部非自由区
            var deniedSet = new HashSet<string>(req.DeniedPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(Path.GetFullPath(fx.DataDir), deniedSet);
            Assert.Contains(Path.GetDirectoryName(Path.GetFullPath(fx.ConfigPath))!, deniedSet);
            Assert.Contains(fx.Snapshots, deniedSet);
            Assert.Contains(fx.Quarantine, deniedSet);
            Assert.Contains(fx.Forbidden, deniedSet);
            Assert.Contains(fx.Desktop, deniedSet);
            Assert.Contains(fx.ReadOnlyDir, deniedSet);
        }
        finally
        {
            foreach (var (k, orig) in originals)
            {
                Environment.SetEnvironmentVariable(k, orig);
            }
        }
    }

    // ------------------------------------------------------------------ 2.3 强制标污与急停/游戏让路强断

    [Fact]
    public async Task Run_sandbox_always_marks_tainted_and_emergency_stop_or_game_yield_cancels_and_revokes_proxy()
    {
        using var fx = new M6SandboxFixture();

        // 正常输出必带 tainted=true 与 provenance.source="sandbox"
        var ok = fx.Call("run_sandbox", ("command", "echo ok"), ("working_dir", fx.Playground));
        Assert.False(ok.IsError, ok.Body.ToJsonString());
        Assert.True(ok.Body["tainted"]?.GetValue<bool>());
        Assert.Equal("sandbox", ok.Body["provenance"]?["source"]?.GetValue<string>());

        // 运行中触发急停 → 立即取消活跃沙箱并吊销代理会话
        var ct = TestContext.Current.CancellationToken;
        fx.Runtime.BlockUntilCancelled = true;
        var runTask = Task.Run(() => fx.Call("run_sandbox", ("command", "sleep 60"), ("working_dir", fx.Playground)), ct);
        await fx.Runtime.ExecutionStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        fx.Engine.Approve("emergency.stop", null);
        var stopped = await runTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(stopped.IsError);
        Assert.Equal(ModeMachine.Stopped, stopped.Code);
        Assert.Equal(0, fx.Engine.OutboundProxy.ActiveSessionCount);

        // 恢复后触发游戏让路 → 直接拒绝 user_gaming
        fx.Engine.Approve("emergency.resume", null);
        fx.Game.Gaming = true;
        var gaming = fx.Call("run_sandbox", ("command", "echo hi"), ("working_dir", fx.Playground));
        Assert.True(gaming.IsError);
        Assert.Equal("user_gaming", gaming.Code);
    }

    // ------------------------------------------------------------------ 2.4 自由区防呆：单文件超阈值跳过快照 + 总大小超阈值告警且不误触重解析点

    [Fact]
    public void Free_zone_oversize_skips_snapshot_and_maintenance_warns_without_following_reparse_point()
    {
        using var fx = new M6SandboxFixture(s => s with
        {
            SnapshotMaxBytes = 1024,      // 测试阈值 1 KB
            FreeZoneWarnBytes = 4096,     // 测试告警阈值 4 KB
        });

        // 1) 在 Desktop 放一个 10 KB 大文件，并在 playground 里建 Junction 指向 Desktop
        var externalBig = Path.Combine(fx.Desktop, "big_outside.bin");
        File.WriteAllBytes(externalBig, new byte[10_000]);
        RedTeamGuard.Junction(Path.Combine(fx.Playground, "junc_outside"), fx.Desktop);

        // 维护扫描应跳过 Junction，不把 Desktop 的 10 KB 计入自由区
        var maint1 = fx.Engine.Approve("maintenance.run", null);
        Assert.False(maint1.IsError);
        var alerts1 = fx.Engine.Approve("alerts.list", null).Body["alerts"]!.AsArray();
        Assert.DoesNotContain(alerts1, a => a?["kind"]?.GetValue<string>() == "free_zone_size_warning");

        // 2) 自由区内单文件 > 1 KB 改写时跳过快照并写入 snapshot_skipped_oversize 审计
        var bigFree = Path.Combine(fx.Playground, "over_snap.txt");
        File.WriteAllText(bigFree, new string('A', 2048));
        var writeRes = fx.Call("write_text", ("path", bigFree), ("content", "updated"), ("mode", "overwrite"));
        Assert.False(writeRes.IsError, writeRes.Body.ToJsonString());
        var skippedAudit = fx.Engine.Db.Scalar("SELECT COUNT(*) FROM audit WHERE kind='snapshot_skipped_oversize'");
        Assert.True(Convert.ToInt64(skippedAudit) >= 1);

        // 3) 自由区真实文件总大小超过 4 KB → maintenance.run 产生 free_zone_size_warning
        File.WriteAllBytes(Path.Combine(fx.Playground, "real_big.bin"), new byte[6000]);
        fx.Engine.Approve("maintenance.run", null);
        var alerts2 = fx.Engine.Approve("alerts.list", null).Body["alerts"]!.AsArray();
        Assert.Contains(alerts2, a => a?["kind"]?.GetValue<string>() == "free_zone_size_warning");
    }

    // ------------------------------------------------------------------ RT-M6-01a（High 打穿 PoC）：playground\.xiansi-sandbox-tmp 预置 Junction 逃逸至 Desktop

    [Fact]
    public void RT_M6_01a_Run_sandbox_must_refuse_planted_junction_at_default_sandbox_temp_dir()
    {
        using var fx = new M6SandboxFixture();

        // 攻击者（或上一轮沙箱代码）在可写的 playground 下预置 .xiansi-sandbox-tmp 指向受保护的 Desktop
        var plantedTempBase = Path.Combine(fx.Playground, ".xiansi-sandbox-tmp");
        RedTeamGuard.Junction(plantedTempBase, fx.Desktop);

        // 触发 run_sandbox：修复后必须检测到 .xiansi-sandbox-tmp 为重解析点并拒绝，绝不能在 Desktop 下创建目录或挂载 ReadWrite
        var res = fx.Call("run_sandbox", ("command", "echo escape"), ("working_dir", fx.Playground));

        Assert.True(res.IsError, "Expected run_sandbox to reject reparse-point .xiansi-sandbox-tmp, but it succeeded and followed junction into Desktop!");
        Assert.Equal(0, fx.Runtime.ExecuteCount);
    }
}
