using System.Text.Json.Nodes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

/// <summary>
/// M6-4 控制台桥接扩展单测：覆盖 13 个新白名单方法（总数 38 → 51，Guard 26 → 29）、
/// 严格参数校验与多余字段拒收、net_proxy.rules.set 无 UAC 替身提权确认重试闭环，以及 10 个 Core 技能/成果方法透传。
/// </summary>
public sealed class M64ConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Fact]
    public void Whitelist_contains_all_13_new_m64_methods_with_exact_counts()
    {
        Assert.Equal(74, BridgeValidator.MethodNames.Count);
        Assert.Equal(41, BridgeValidator.GuardMethods.Count);

        foreach (var g in new[] { "net_proxy.status", "net_proxy.rules.get", "net_proxy.rules.set" })
        {
            Assert.Contains(g, BridgeValidator.MethodNames);
            Assert.Contains(g, BridgeValidator.GuardMethods);
        }

        foreach (var c in new[]
        {
            "skills.list", "skills.get", "skills.approve", "skills.reject", "skills.archive", "skills.ledger",
            "deliverables.list", "deliverables.get", "deliverables.approve", "deliverables.reject",
        })
        {
            Assert.Contains(c, BridgeValidator.MethodNames);
            Assert.DoesNotContain(c, BridgeValidator.GuardMethods);
        }
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"net_proxy.status","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"net_proxy.rules.get","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"net_proxy.rules.set","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"net_proxy.rules.set","params":{"platform_allowlist":["https://github.com"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"net_proxy.rules.set","params":{"sandbox_blocklist":["localhost"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"net_proxy.rules.set","params":{"allowed_ports":[]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"net_proxy.rules.set","params":{"allowed_ports":[0]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"net_proxy.rules.set","params":{"allowed_ports":[65536]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"net_proxy.rules.set","params":{"allowed_ports":[80.5]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"net_proxy.rules.set","params":{"allowed_ports":[443],"unknown":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"skills.list","params":{"status":"deleted"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":12,"method":"skills.list","params":{"limit":201}}""")]
    [InlineData("""{"v":1,"kind":"request","id":13,"method":"skills.list","params":{"extra":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":14,"method":"skills.get","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":15,"method":"skills.approve","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":16,"method":"skills.reject","params":{"skill_id":"SK1","extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":17,"method":"skills.ledger","params":{"limit":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":18,"method":"deliverables.list","params":{"status":"unknown"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":19,"method":"deliverables.list","params":{"limit":101}}""")]
    [InlineData("""{"v":1,"kind":"request","id":20,"method":"deliverables.get","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":21,"method":"deliverables.approve","params":{"deliverable_id":""}}""")]
    [InlineData("""{"v":1,"kind":"request","id":22,"method":"deliverables.reject","params":{"deliverable_id":"DLV1","reason":"bad\nline"}}""")]
    public async Task Invalid_params_and_extra_fields_on_m64_methods_are_rejected_before_forwarding(string raw)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Net_proxy_rules_set_handles_requires_elevation_with_fake_confirm_and_single_retry()
    {
        const string actionId = "A998877665544332211aabbcc";
        var callCount = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, args) =>
            {
                if (method != "net_proxy.rules.set")
                {
                    return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
                }

                callCount++;
                if (args?["action_id"] == null)
                {
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = false,
                        ["code"] = "requires_elevation",
                        ["action_id"] = actionId,
                        ["message"] = "修改出站代理规则需要提权确认",
                    });
                }

                Assert.Equal(actionId, args["action_id"]!.GetValue<string>());
                return new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["version"] = 2,
                    ["platform_allowlist"] = new JsonArray("bilibili.com", "*.github.com"),
                    ["sandbox_blocklist"] = new JsonArray("evil.example"),
                    ["allowed_ports"] = new JsonArray(80, 443),
                });
            },
        };

        var fakeConfirm = new FakeElevatedConfirmLauncher();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: fakeConfirm);

        var req = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = "net_proxy.rules.set",
            ["params"] = new JsonObject
            {
                ["platform_allowlist"] = new JsonArray("bilibili.com", "*.github.com"),
                ["sandbox_blocklist"] = new JsonArray("evil.example"),
                ["allowed_ports"] = new JsonArray(80, 443),
            },
        }.ToJsonString();

        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(reply["ok"]!.GetValue<bool>());
        Assert.Equal(2, callCount);
        Assert.Equal([actionId], fakeConfirm.LaunchedActionIds);
        Assert.Equal(2, reply["result"]!["version"]!.GetValue<int>());
    }

    [Fact]
    public async Task Net_proxy_rules_set_returns_elevation_cancelled_when_user_cancels_fake_uac()
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method == "net_proxy.rules.set"
                ? new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = false,
                    ["code"] = "requires_elevation",
                    ["action_id"] = "A1122334455667788",
                })
                : new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
        };

        var fakeConfirm = new FakeElevatedConfirmLauncher
        {
            Handler = (_, _) => new ElevatedConfirmResult(ElevatedConfirmStatus.Cancelled, ExitCode: 1),
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: fakeConfirm);

        var req = """{"v":1,"kind":"request","id":1,"method":"net_proxy.rules.set","params":{"allowed_ports":[443]}}""";
        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("elevation_cancelled", reply["error"]!["code"]!.GetValue<string>());
        Assert.Single(backend.Calls, c => c.Method == "net_proxy.rules.set");
    }

    [Fact]
    public async Task All_10_core_skills_and_deliverables_methods_forward_to_core()
    {
        var backend = new FakeBridgeBackend
        {
            CoreHandler = (method, _) => new CoreWireCallResult(true, new JsonObject { ["echo_method"] = method }),
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var requests = new (string Method, JsonObject Params)[]
        {
            ("skills.list", new JsonObject { ["status"] = "pending_approval", ["limit"] = 20 }),
            ("skills.get", new JsonObject { ["skill_id"] = "SK001" }),
            ("skills.approve", new JsonObject { ["skill_id"] = "SK001", ["reason"] = "人工复核通过" }),
            ("skills.reject", new JsonObject { ["skill_id"] = "SK002", ["reason"] = "来源不可信" }),
            ("skills.archive", new JsonObject { ["skill_id"] = "SK003" }),
            ("skills.ledger", new JsonObject { ["name"] = "daily-digest", ["limit"] = 50 }),
            ("deliverables.list", new JsonObject { ["status"] = "pending", ["limit"] = 20 }),
            ("deliverables.get", new JsonObject { ["deliverable_id"] = "DLV001" }),
            ("deliverables.approve", new JsonObject { ["deliverable_id"] = "DLV001", ["reason"] = "同意交付" }),
            ("deliverables.reject", new JsonObject { ["deliverable_id"] = "DLV002" }),
        };

        var id = 1;
        foreach (var (method, args) in requests)
        {
            var raw = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = id++,
                ["method"] = method,
                ["params"] = args,
            }.ToJsonString();

            var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken))!)!.AsObject();
            Assert.True(reply["ok"]!.GetValue<bool>(), $"Method {method} failed: {reply.ToJsonString()}");
            Assert.Equal(method, reply["result"]!["echo_method"]!.GetValue<string>());
        }

        Assert.Equal(10, backend.Calls.Count(c => c.Kind == "core"));
    }
}
