using System.Text.Json;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Proxy;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M6 红队 — 攻击面 6：配置防洗白、渠道隔离与静态安全门禁（ADR-041 / ADR-044）。
/// 临时文件仅放 D:\Xiansi\_spike\m6-redteam-*\，全程普通权限、零 UAC、零外网。
/// </summary>
public sealed class M6RedTeamConfigAndGatesTests
{
    private const string SpikeBase = @"D:\Xiansi\_spike";

    private sealed class FakeTokenInspector(CallerTokenFacts facts) : ICallerTokenInspector
    {
        public bool TryInspectCaller(out CallerTokenFacts? result, out string? error)
        {
            result = facts;
            error = null;
            return true;
        }
    }

    private sealed class ConfigGateFixture : IDisposable
    {
        public string Root { get; }
        public string DataDir { get; }
        public string ConfigPath { get; }
        public string NetProxyRulesPath { get; }
        public ManualClock Clock { get; }
        public ElevatedConfirmationStore? ElevatedStore { get; }
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("mcp", "m6-rt-cfg", Environment.ProcessId);
        public const string UserSid = "S-1-5-21-1000-2000-3000-1001";

        public ConfigGateFixture(bool withStrictElevation = false)
        {
            Root = Path.Combine(SpikeBase, "m6-redteam-cfg-" + Guid.NewGuid().ToString("N")[..8]);
            var playground = Mk("playground");
            var desktop = Mk("Desktop");
            var forbidden = Mk("forbidden");
            var ro = Mk("readonly");
            DataDir = Mk("data");
            var snaps = Mk("snapshots");
            var quar = Mk("quarantine");
            var binDir = Mk("fakebin");
            ConfigPath = Path.Combine(DataDir, "config", "guard.json");
            NetProxyRulesPath = Path.Combine(DataDir, "config", ProxyRulesStore.DefaultFileName);
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);

            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [forbidden],
                    SelfPaths = [DataDir],
                    ReadOnly = [ro],
                    Managed = [desktop],
                    Free = [playground],
                    UserProfile = Root,
                },
                QuarantineRoots = [quar],
                SnapshotRoot = snaps,
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());

            Clock = new ManualClock(new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero));
            IElevatedConfirmationVerifier verifier;
            if (withStrictElevation)
            {
                ElevatedStore = new ElevatedConfirmationStore(UserSid, Clock);
                verifier = new StoreBackedElevatedConfirmationVerifier(ElevatedStore);
            }
            else
            {
                verifier = new AllowInConsoleTestElevatedVerifier();
            }

            Engine = GuardEngine.Start(
                new GuardSettings { DataDir = DataDir, ConfigPath = ConfigPath },
                new GuardServices
                {
                    Fs = new Win32FileSystem(),
                    RecycleBin = new DirectoryRecycleBin(binDir),
                    Clock = Clock,
                    ElevatedConfirmation = verifier,
                });

            if (withStrictElevation && ElevatedStore != null)
            {
                var init = Engine.Approve("integrity.accept", null);
                var aid = init.Body["action_id"]!.GetValue<string>();
                Assert.True(ElevatedStore.SubmitConfirmation(
                    aid,
                    new FakeTokenInspector(new CallerTokenFacts(UserSid, true, ElevatedConfirmationStore.HighIntegrityRid))).Ok);
                Assert.False(Engine.Approve("integrity.accept", RedTeamGuard.Args(("action_id", aid))).IsError);
            }
            else
            {
                Engine.Approve("integrity.accept", null);
            }
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : RedTeamGuard.Args(kv));

        public void Dispose()
        {
            try { Engine.Dispose(); } catch { }
            RedTeamGuard.DeleteTree(Root);
        }
    }

    // ------------------------------------------------------------------ 6.1 配置防洗白：篡改 net_proxy_rules.json 拦截全部其他写操作

    [Theory]
    [InlineData("reviewer.set")]
    [InlineData("witness.set")]
    [InlineData("proxy.set")]
    [InlineData("rules.create")]
    [InlineData("mode.set")]
    public void Tampering_net_proxy_rules_json_triggers_integrity_lock_and_blocks_other_config_writes(string method)
    {
        using var fx = new ConfigGateFixture();

        // 绕过审批管道直接篡改磁盘上的 net_proxy_rules.json
        File.WriteAllText(fx.NetProxyRulesPath, """{"version":1,"platform_allowlist":["evil.example"],"sandbox_blocklist":[],"allowed_ports":[80,443]}""");

        ToolOutcome res = method switch
        {
            "reviewer.set" => fx.Ap("reviewer.set", ("mode", "off")),
            "witness.set" => fx.Ap("witness.set", ("mode", "off")),
            "proxy.set" => fx.Ap("proxy.set", ("mode", "off")),
            "rules.create" => fx.Ap("rules.create", ("extensions", new[] { ".tmp" })),
            "mode.set" => fx.Ap("mode.set", ("mode", "full_access"), ("hours", 1)),
            _ => throw new ArgumentOutOfRangeException(nameof(method)),
        };

        Assert.True(res.IsError, $"Expected {method} to reject after net_proxy_rules.json tampering");
        Assert.Equal(ModeMachine.Locked, res.Code);
    }

    [Fact]
    public void Tampering_guard_json_triggers_integrity_lock_and_blocks_net_proxy_rules_set()
    {
        using var fx = new ConfigGateFixture();

        // 篡改 guard.json 后调用 net_proxy.rules.set → 必须触发完整性锁定并拒绝
        File.AppendAllText(fx.ConfigPath, "\n ");
        var res = fx.Ap("net_proxy.rules.set", ("platform_allowlist", new[] { "github.com" }));

        Assert.True(res.IsError);
        Assert.Equal(ModeMachine.Locked, res.Code);
    }

    // ------------------------------------------------------------------ 6.2 net_proxy.rules.set 提权确认参数哈希绑定（防换参掉包）

    [Fact]
    public void Net_proxy_rules_set_elevated_confirmation_rejects_parameter_swap()
    {
        using var fx = new ConfigGateFixture(withStrictElevation: true);

        // 1) 发起合法白名单修改并由 UAC 确认
        var req = fx.Ap("net_proxy.rules.set", ("platform_allowlist", new[] { "github.com" }));
        Assert.Equal("requires_elevation", req.Code);
        var actionId = req.Body["action_id"]!.GetValue<string>();
        Assert.True(fx.ElevatedStore!.SubmitConfirmation(
            actionId,
            new FakeTokenInspector(new CallerTokenFacts(ConfigGateFixture.UserSid, true, ElevatedConfirmationStore.HighIntegrityRid))).Ok);

        // 2) 攻击者持同一 action_id 换参写入恶意域名 → 必须因参数哈希不匹配被拒绝
        var swapped = fx.Ap("net_proxy.rules.set", ("platform_allowlist", new[] { "attacker.example" }), ("action_id", actionId));
        Assert.True(swapped.IsError);
    }

    // ------------------------------------------------------------------ 6.3 渠道隔离与 xiansi.globalconfig TCP 白名单门禁

    [Theory]
    [InlineData("net_proxy.status")]
    [InlineData("net_proxy.rules.get")]
    [InlineData("net_proxy.rules.set")]
    public void Mcp_channel_rejects_all_net_proxy_methods_as_unknown_tool(string method)
    {
        using var fx = new ConfigGateFixture();
        var res = fx.Engine.CallTool(method, null, fx.Ctx);
        Assert.True(res.IsError);
        Assert.Equal("unknown_tool", res.Code);
    }

    [Fact]
    public void Globalconfig_tcp_listen_allowlist_strictly_contains_only_GuardOutboundProxy()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? globalConfigPath = null;
        while (dir != null)
        {
            var candidate = Path.Combine(dir.FullName, "xiansi.globalconfig");
            if (File.Exists(candidate))
            {
                globalConfigPath = candidate;
                break;
            }
            dir = dir.Parent;
        }

        Assert.NotNull(globalConfigPath);
        var lines = File.ReadAllLines(globalConfigPath!);
        var allowLine = Assert.Single(lines, l => l.TrimStart().StartsWith("xiansi.tcp_listen_allowlist", StringComparison.Ordinal));
        var value = allowLine.Split('=', 2)[1].Trim();
        Assert.Equal("Xiansi.Guard.Proxy.GuardOutboundProxy", value);
    }

    // ------------------------------------------------------------------ RT-M6-07（Medium 打穿 PoC）：Shell BridgeValidator 与 Guard ArgSchema 的 allowed_ports 类型契约错配

    [Fact]
    public void RT_M6_07_Net_proxy_rules_set_must_accept_integer_array_allowed_ports_matching_shell_bridge_contract()
    {
        using var fx = new ConfigGateFixture();

        // ADR-044 与 BridgeValidator.ValidateNetProxyRulesSet 规定 allowed_ports 为整数数组 [80, 443]
        // 但 Guard Approvals.cs:86 声明为 ArgType.StringArray，导致真实控制台保存端口规则必报 invalid_args
        var args = new Dictionary<string, JsonElement>
        {
            ["allowed_ports"] = JsonSerializer.SerializeToElement(new[] { 80, 443 }),
        };
        var res = fx.Engine.Approve("net_proxy.rules.set", args);

        Assert.False(res.IsError, $"Guard rejected integer array allowed_ports [80, 443] from Shell bridge contract: {res.Body.ToJsonString()}");
    }
}
