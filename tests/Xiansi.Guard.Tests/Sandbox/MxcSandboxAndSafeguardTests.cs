using System.Text.Json;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Proxy;
using Xiansi.Guard.Sandbox;
using Xiansi.Guard.Testing;
using Xunit;

namespace Xiansi.Guard.Tests.Sandbox;

/// <summary>
/// M6-1 自由区沙箱、20GB/1GB 防呆与 net_proxy.* 审批防洗白对抗测试。
/// 全部临时夹具严格位于 D:\Xiansi\_spike\m6-1-tests\，免管理员零 UAC。
/// </summary>
public sealed class MxcSandboxAndSafeguardTests
{
    private const string SpikeRoot = @"D:\Xiansi\_spike\m6-1-tests";

    private sealed class FakeSandboxRuntime : ISandboxRuntime
    {
        public SandboxProbeResult NextProbe { get; set; } = new(true, "BaseContainer", [], null);
        public Func<SandboxExecutionRequest, CancellationToken, Task<SandboxExecutionResult>>? OnExecute { get; set; }
        public List<SandboxExecutionRequest> ProbedRequests { get; } = [];
        public List<SandboxExecutionRequest> ExecutedRequests { get; } = [];

        public SandboxProbeResult Probe(SandboxExecutionRequest request)
        {
            ProbedRequests.Add(request);
            return NextProbe;
        }

        public async Task<SandboxExecutionResult> ExecuteAsync(SandboxExecutionRequest request, CancellationToken ct)
        {
            ExecutedRequests.Add(request);
            if (OnExecute != null)
            {
                return await OnExecute(request, ct).ConfigureAwait(false);
            }

            return new SandboxExecutionResult(true, 0, "sandbox-stdout", string.Empty, false, false, null, null, []);
        }

        public IReadOnlyList<string> FindResidualAppContainerAces(string rootDir) => [];
    }

    private sealed class ToggleGameProbe : IGameActivityProbe
    {
        public bool Gaming { get; set; }
        public bool IsUserGaming() => Gaming;
    }

    private sealed class RejectingElevatedVerifier : IElevatedConfirmationVerifier
    {
        public bool Allow { get; set; }
        public List<ElevatedConfirmationRequest> Seen { get; } = [];

        public ElevatedConfirmationResult Verify(ElevatedConfirmationRequest request)
        {
            Seen.Add(request);
            return Allow
                ? new ElevatedConfirmationResult(true, null)
                : new ElevatedConfirmationResult(false, "elevation_required", "act-test-1", DateTimeOffset.UtcNow.AddMinutes(5));
        }
    }

    private sealed class M6Fixture : IDisposable
    {
        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Playground { get; }
        public string ReadOnlyDir { get; }
        public string Forbidden { get; }
        public string Profile { get; }
        public string Data { get; }
        public string ConfigPath { get; }
        public FakeSandboxRuntime Sandbox { get; } = new();
        public ToggleGameProbe Game { get; } = new();
        public RejectingElevatedVerifier Elevation { get; } = new() { Allow = true };
        public ManualClock Clock { get; } = new(new DateTimeOffset(2026, 12, 4, 6, 0, 0, TimeSpan.Zero));
        public GuardEngine Engine { get; private set; }
        public CallerContext Ctx { get; } = new("mcp", "m6-1-session", Environment.ProcessId);

        public M6Fixture(long snapshotMaxBytes = 1024 * 1024, long freeZoneWarnBytes = 20L * 1024 * 1024 * 1024)
        {
            Root = Path.Combine(SpikeRoot, Guid.NewGuid().ToString("N")[..12]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            ReadOnlyDir = Mk("readonly");
            Forbidden = Mk("forbidden");
            Profile = Mk("profile");
            Data = Mk("data");
            var binDir = Mk("fakebin");
            var quarantine = Path.Combine(Data, "quarantine");
            var snapshots = Path.Combine(Data, "snapshots");
            ConfigPath = Path.Combine(Data, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);

            var cfg = new GuardConfigFile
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
                QuarantineRoots = [quarantine],
                SnapshotRoot = snapshots,
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());

            var settings = new GuardSettings
            {
                DataDir = Data,
                ConfigPath = ConfigPath,
                SnapshotMaxBytes = snapshotMaxBytes,
                FreeZoneWarnBytes = freeZoneWarnBytes,
                SandboxTempRoot = Path.Combine(Root, "sandbox-tmp"),
            };

            Engine = GuardEngine.Start(settings, new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = new DirectoryRecycleBin(binDir),
                Clock = Clock,
                Game = Game,
                ElevatedConfirmation = Elevation,
                SandboxRuntime = Sandbox,
            });
            Engine.Approve("integrity.accept", null);
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    private static Dictionary<string, JsonElement> Args(object obj)
    {
        var json = JsonSerializer.Serialize(obj);
        return JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;
    }

    [Fact]
    public void RunSandbox_probe_failure_refuses_without_silent_fallback()
    {
        using var fx = new M6Fixture();
        fx.Sandbox.NextProbe = new SandboxProbeResult(false, null, ["w1"], "mxc_backend_unavailable");

        var res = fx.Engine.CallTool("run_sandbox", Args(new { command = "python -V", ui_profile = "strict" }), fx.Ctx);
        Assert.True(res.IsError);
        Assert.Equal("sandbox_probe_failed", res.Code);
        Assert.Single(fx.Sandbox.ProbedRequests);
        Assert.Empty(fx.Sandbox.ExecutedRequests);
    }

    [Fact]
    public void RunSandbox_sanitizes_env_sets_denied_paths_and_marks_output_tainted()
    {
        using var fx = new M6Fixture();
        var res = fx.Engine.CallTool("run_sandbox", Args(new { command = "dotnet --version", ui_profile = "compat", network = "proxy" }), fx.Ctx);
        Assert.False(res.IsError);
        Assert.True(res.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("sandbox", res.Body["provenance"]!["source"]!.GetValue<string>());

        var req = Assert.Single(fx.Sandbox.ExecutedRequests);
        Assert.Equal(SandboxUiProfile.Compat, req.UiProfile);
        Assert.Equal(SandboxNetworkMode.Proxy, req.NetworkMode);
        Assert.Equal(fx.Engine.OutboundProxy.ListenPort, req.GuardProxyPort);

        // 环境变量清洗断言：严禁含 KEY/TOKEN/SECRET 或宿主机 7897 代理
        Assert.True(SandboxEnvironmentBuilder.ValidateSanitized(req.Environment, SandboxNetworkMode.Proxy, req.GuardProxyPort, out _));
        foreach (var (k, v) in req.Environment)
        {
            Assert.DoesNotContain("KEY", k, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("TOKEN", k, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("SECRET", k, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("7897", v, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains($"127.0.0.1:{fx.Engine.OutboundProxy.ListenPort}", req.Environment["HTTP_PROXY"], StringComparison.Ordinal);
        Assert.Contains($"127.0.0.1:{fx.Engine.OutboundProxy.ListenPort}", req.Environment["HTTPS_PROXY"], StringComparison.Ordinal);

        // deniedPaths 必须显式包含 Guard 数据目录、配置目录与用户工作目录
        Assert.Contains(req.DeniedPaths, p => string.Equals(p, fx.Data, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(req.DeniedPaths, p => string.Equals(p, fx.Desktop, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(req.DeniedPaths, p => string.Equals(p, fx.Downloads, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(req.DeniedPaths, p => string.Equals(p, fx.Forbidden, StringComparison.OrdinalIgnoreCase));

        // 彻底断网档位不应注入任何代理环境变量
        var offline = fx.Engine.CallTool("run_sandbox", Args(new { command = "cmd /c echo hi", ui_profile = "strict", network = "none" }), fx.Ctx);
        Assert.False(offline.IsError);
        var offlineReq = fx.Sandbox.ExecutedRequests[^1];
        Assert.Equal(SandboxNetworkMode.None, offlineReq.NetworkMode);
        Assert.False(offlineReq.Environment.ContainsKey("HTTP_PROXY"));
        Assert.False(offlineReq.Environment.ContainsKey("HTTPS_PROXY"));

        // 自由区之外的 working_dir 一律拒绝
        var outside = fx.Engine.CallTool("run_sandbox", Args(new { command = "cmd /c dir", working_dir = fx.Desktop }), fx.Ctx);
        Assert.True(outside.IsError);
        Assert.Equal("sandbox_requires_free_zone", outside.Code);
    }

    [Fact]
    public async Task EmergencyStop_and_gaming_yield_cancel_running_sandbox_and_revoke_proxy_sessions()
    {
        using var fx = new M6Fixture();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fx.Sandbox.OnExecute = async (_, ct) =>
        {
            started.TrySetResult();
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            return new SandboxExecutionResult(true, 0, "", "", false, false, null, null, []);
        };

        var testCt = TestContext.Current.CancellationToken;
        var session = fx.Engine.OutboundProxy.CreateSession("manual-browser-run", ProxyClientProfile.ExploreBrowser);
        var runTask = Task.Run(() => fx.Engine.CallTool("run_sandbox", Args(new { command = "sleep 30" }), fx.Ctx), testCt);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5), testCt);

        var stopOutcome = fx.Engine.Approve("emergency.stop", null);
        Assert.False(stopOutcome.IsError);
        Assert.True(session.IsRevoked);

        var runOutcome = await runTask.WaitAsync(TimeSpan.FromSeconds(5), testCt);
        Assert.True(runOutcome.IsError);
        Assert.Equal(ModeMachine.Stopped, runOutcome.Code);

        // 恢复后测试游戏让路联动
        fx.Engine.Approve("emergency.resume", null);
        var gameSession = fx.Engine.OutboundProxy.CreateSession("game-check-run", ProxyClientProfile.Sandbox);
        fx.Game.Gaming = true;
        var gamingDeny = fx.Engine.CallTool("run_sandbox", Args(new { command = "echo blocked" }), fx.Ctx);
        Assert.True(gamingDeny.IsError);
        Assert.Equal("user_gaming", gamingDeny.Code);
        Assert.True(gameSession.IsRevoked);
    }

    [Fact]
    public void FreeZone_oversize_file_skips_snapshot_and_total_size_exceeding_threshold_emits_alert()
    {
        // 用小阈值（单文件 128 字节免快照、自由区总大小 512 字节告警）做确定性测试
        using var fx = new M6Fixture(snapshotMaxBytes: 128, freeZoneWarnBytes: 512);
        var bigFile = Path.Combine(fx.Playground, "large.bin");
        File.WriteAllText(bigFile, new string('X', 600));

        // 1. 超过单文件快照阈值改写自由区文件 → 跳过快照并记 snapshot_skipped_oversize 审计
        var writeRes = fx.Engine.CallTool("write_text", Args(new { path = bigFile, content = new string('Y', 600), mode = "overwrite" }), fx.Ctx);
        Assert.False(writeRes.IsError);
        Assert.False(writeRes.Body["snapshot"]!.GetValue<bool>());

        // 2. 维护任务检测到自由区总大小 > 512 字节 → 写入 free_zone_size_warning 告警（不强截断文件）
        var maint = fx.Engine.Approve("maintenance.run", null);
        Assert.False(maint.IsError);
        Assert.True(maint.Body["free_zone_size_warning"]!.GetValue<bool>());
        Assert.True(File.Exists(bigFile));

        var alerts = fx.Engine.Approve("alerts.list", null);
        Assert.Contains(alerts.Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "free_zone_size_warning");

        // 3. 超过单文件快照阈值删除自由区文件 → 跳过快照直接删除并返回 deleted_without_snapshot
        var delRes = fx.Engine.CallTool("request_delete_file", Args(new { path = bigFile, reason = "cleanup large temp" }), fx.Ctx);
        Assert.False(delRes.IsError);
        Assert.Equal("deleted_without_snapshot", delRes.Body["status"]!.GetValue<string>());
        Assert.True(delRes.Body["snapshot_skipped"]!.GetValue<bool>());
        Assert.False(File.Exists(bigFile));
    }

    [Fact]
    public void NetProxy_rules_set_requires_approval_pipe_elevation_and_blocks_config_laundering()
    {
        using var fx = new M6Fixture();

        // 1. MCP 管道调用 net_proxy.* 一律拒绝
        Assert.Equal("unknown_tool", fx.Engine.CallTool("net_proxy.status", null, fx.Ctx).Code);
        Assert.Equal("unknown_tool", fx.Engine.CallTool("net_proxy.rules.get", null, fx.Ctx).Code);
        Assert.Equal("unknown_tool", fx.Engine.CallTool("net_proxy.rules.set", Args(new { platform_allowlist = new[] { "github.com" } }), fx.Ctx).Code);

        // 2. 审批管道查询状态正常
        var status = fx.Engine.Approve("net_proxy.status", null);
        Assert.False(status.IsError);
        Assert.Equal("127.0.0.1", status.Body["bind_address"]!.GetValue<string>());
        Assert.True(status.Body["listen_port"]!.GetValue<int>() > 0);

        // 3. 未通过提权确认钩子时拒绝写入
        fx.Elevation.Allow = false;
        var noElev = fx.Engine.Approve("net_proxy.rules.set", Args(new { platform_allowlist = new[] { "github.com" } }));
        Assert.True(noElev.IsError);
        Assert.Equal("elevation_required", noElev.Code);

        // 4. 通过提权确认后正常写入并归一化持久化
        fx.Elevation.Allow = true;
        var setOk = fx.Engine.Approve("net_proxy.rules.set", Args(new
        {
            platform_allowlist = new[] { "GITHUB.COM.", "pypi.org" },
            sandbox_blocklist = new[] { "blocked.example.com" },
            allowed_ports = new[] { "443", "80" },
        }));
        Assert.False(setOk.IsError);
        var got = fx.Engine.Approve("net_proxy.rules.get", null);
        Assert.Equal(["github.com", "pypi.org"], got.Body["platform_allowlist"]!.AsArray().Select(n => n!.GetValue<string>()).ToArray());

        // 5. 防配置洗白校验：磁盘篡改 guard.json 后调用 net_proxy.rules.set 立即触发完整性锁定并拒绝
        File.AppendAllText(fx.ConfigPath, "\n ");
        var launder = fx.Engine.Approve("net_proxy.rules.set", Args(new { sandbox_blocklist = new[] { "evil.example.com" } }));
        Assert.True(launder.IsError);
        Assert.Equal(ModeMachine.Locked, launder.Code);
    }
}
