using System.Text.Json.Nodes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

/// <summary>
/// M9-QQ-UI 控制台桥接扩展单测：覆盖 8 个 QQ 控制面方法（总数 76 → 84，Guard 41 → 49）：
/// qq.channel.status / config_get / config_set / generate_token / connect / disconnect / reset_circuit / friend_request_decide，
/// 含白名单拒收（如 qq.channel.inbox_wait）、非法 ws_url 拒收、零多余字段、ADR-036 提权解除熔断与好友申请审批事件推送。
/// </summary>
public sealed class M9QqConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    private static readonly string[] ExpectedQqMethods =
    [
        "qq.channel.status",
        "qq.channel.config_get",
        "qq.channel.config_set",
        "qq.channel.generate_token",
        "qq.channel.connect",
        "qq.channel.disconnect",
        "qq.channel.reset_circuit",
        "qq.channel.friend_request_decide",
    ];

    [Fact]
    public void Whitelist_contains_all_8_m9_qq_guard_methods_and_blocks_core_only_inbox_wait()
    {
        Assert.Equal(84, BridgeValidator.MethodNames.Count);
        Assert.Equal(49, BridgeValidator.GuardMethods.Count);

        foreach (var m in ExpectedQqMethods)
        {
            Assert.Contains(m, BridgeValidator.MethodNames);
            Assert.Contains(m, BridgeValidator.GuardMethods);
        }

        Assert.DoesNotContain("qq.channel.inbox_wait", BridgeValidator.MethodNames);
        Assert.DoesNotContain("qq.channel.inbox_wait", BridgeValidator.GuardMethods);
    }

    [Fact]
    public async Task Core_only_qq_inbox_wait_is_rejected_with_unknown_method()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var raw = """{"v":1,"kind":"request","id":1,"method":"qq.channel.inbox_wait","params":{"after_seq":0}}""";
        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken);
        Assert.NotNull(replyRaw);

        var reply = JsonNode.Parse(replyRaw!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("unknown_method", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"qq.channel.status","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"qq.channel.config_get","params":{"show_token":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"qq.channel.generate_token","params":{"length":32}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"qq.channel.connect","params":{"force":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"qq.channel.disconnect","params":{"reason":"x"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"qq.channel.config_set","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"qq.channel.config_set","params":{"bot_qq":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"qq.channel.config_set","params":{"bot_qq":"123456"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"qq.channel.config_set","params":{"owner_qq":-1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"qq.channel.config_set","params":{"ws_url":"ws://localhost:3001"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"qq.channel.config_set","params":{"ws_url":"wss://127.0.0.1:3001"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":12,"method":"qq.channel.config_set","params":{"ws_url":"ws://192.168.1.10:3001"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":13,"method":"qq.channel.config_set","params":{"ws_url":"ws://0.0.0.0:3001"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":14,"method":"qq.channel.config_set","params":{"ws_url":"ws://127.0.0.1"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":15,"method":"qq.channel.config_set","params":{"ws_url":"ws://user:pass@127.0.0.1:3001"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":16,"method":"qq.channel.config_set","params":{"ws_url":"ws://127.0.0.1:3001#frag"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":17,"method":"qq.channel.config_set","params":{"ws_url":"http://127.0.0.1:3001"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":18,"method":"qq.channel.config_set","params":{"token":"abc\ndef"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":19,"method":"qq.channel.config_set","params":{"allowed_groups":"123456"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":20,"method":"qq.channel.config_set","params":{"allowed_groups":[0]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":21,"method":"qq.channel.config_set","params":{"allowed_groups":["abc"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":22,"method":"qq.channel.config_set","params":{"friend_request_policy":"auto"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":23,"method":"qq.channel.reset_circuit","params":{"action_id":"bad id!"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":24,"method":"qq.channel.reset_circuit","params":{"force":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":25,"method":"qq.channel.friend_request_decide","params":{"request_id":"FR-1"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":26,"method":"qq.channel.friend_request_decide","params":{"approve":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":27,"method":"qq.channel.friend_request_decide","params":{"request_id":"","approve":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":28,"method":"qq.channel.friend_request_decide","params":{"request_id":"FR-1","approve":"yes"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":29,"method":"qq.channel.friend_request_decide","params":{"request_id":"FR-1","approve":true,"extra":1}}""")]
    public async Task Invalid_m9_qq_params_are_rejected_without_calling_backend(string rawJson)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, rawJson, TestContext.Current.CancellationToken);
        Assert.NotNull(replyRaw);

        var reply = JsonNode.Parse(replyRaw!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Theory]
    [InlineData("ws://127.0.0.1:3001")]
    [InlineData("ws://127.0.0.1:6700/onebot")]
    [InlineData("ws://[::1]:3001")]
    public async Task Valid_loopback_ws_url_is_accepted_and_forwarded(string wsUrl)
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, args) =>
            {
                if (method == "qq.channel.config_set")
                {
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = true,
                        ["bot_qq"] = 10001L,
                        ["owner_qq"] = 20002L,
                        ["ws_url"] = args?["ws_url"]?.GetValue<string>() ?? string.Empty,
                        ["token_configured"] = true,
                        ["allowed_groups"] = new JsonArray(90001L),
                        ["friend_request_policy"] = "card",
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
            },
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var req = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = "qq.channel.config_set",
            ["params"] = new JsonObject
            {
                ["bot_qq"] = 10001L,
                ["owner_qq"] = 20002L,
                ["ws_url"] = wsUrl,
                ["allowed_groups"] = new JsonArray(90001L, "90002"),
                ["friend_request_policy"] = "card",
            },
        }.ToJsonString();

        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken);
        Assert.NotNull(replyRaw);

        var reply = JsonNode.Parse(replyRaw!)!.AsObject();
        Assert.True(reply["ok"]!.GetValue<bool>());
        Assert.Equal(wsUrl, reply["result"]!["ws_url"]!.GetValue<string>());
        Assert.DoesNotContain("\"token\"", replyRaw!, StringComparison.Ordinal);
        Assert.Contains(backend.Calls, c => c.Kind == "guard" && c.Method == "qq.channel.config_set");
    }

    [Fact]
    public async Task Reset_circuit_triggers_adr036_elevated_confirmation_and_emits_overview_changed()
    {
        var guardCalls = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, args) =>
            {
                if (method == "qq.channel.reset_circuit")
                {
                    guardCalls++;
                    if (args == null || !args.ContainsKey("action_id"))
                    {
                        return new GuardPipeCallResult(true, new JsonObject
                        {
                            ["ok"] = false,
                            ["code"] = "requires_elevation",
                            ["action_id"] = "elev-qq-reset-01",
                            ["message"] = "需要提权确认",
                        });
                    }

                    Assert.Equal("elev-qq-reset-01", args["action_id"]!.GetValue<string>());
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = true,
                        ["state"] = "connected",
                        ["connected"] = true,
                        ["circuit_open"] = false,
                        ["circuit_reason"] = null,
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
            },
        };

        var launcher = new FakeElevatedConfirmLauncher
        {
            Handler = (_, _) => new ElevatedConfirmResult(ElevatedConfirmStatus.Completed, ExitCode: 0),
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: launcher);

        var events = new List<string>();
        bridge.EventEmitted += json =>
        {
            var ev = JsonNode.Parse(json)?["event"]?.GetValue<string>();
            if (ev != null) events.Add(ev);
        };

        var raw = """{"v":1,"kind":"request","id":10,"method":"qq.channel.reset_circuit","params":{}}""";
        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken);
        Assert.NotNull(replyRaw);

        var reply = JsonNode.Parse(replyRaw!)!.AsObject();
        Assert.True(reply["ok"]!.GetValue<bool>());
        Assert.False(reply["result"]!["circuit_open"]!.GetValue<bool>());
        Assert.Equal(2, guardCalls);
        Assert.Equal(["elev-qq-reset-01"], launcher.LaunchedActionIds);
        Assert.Contains("overview.changed", events);
    }

    [Fact]
    public async Task Reset_circuit_returns_elevation_cancelled_when_user_cancels_confirm()
    {
        var guardCalls = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) =>
            {
                if (method == "qq.channel.reset_circuit")
                {
                    guardCalls++;
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = false,
                        ["code"] = "requires_elevation",
                        ["action_id"] = "elev-qq-reset-cancel",
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
            },
        };

        var launcher = new FakeElevatedConfirmLauncher
        {
            Handler = (_, _) => new ElevatedConfirmResult(ElevatedConfirmStatus.Cancelled, ExitCode: 1223),
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: launcher);

        var raw = """{"v":1,"kind":"request","id":11,"method":"qq.channel.reset_circuit","params":{}}""";
        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken);
        var reply = JsonNode.Parse(replyRaw!)!.AsObject();

        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("elevation_cancelled", reply["error"]!["code"]!.GetValue<string>());
        Assert.Equal(1, guardCalls);
    }

    [Fact]
    public async Task Friend_request_decide_forwards_to_guard_and_emits_cards_and_overview_changed()
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, args) =>
            {
                if (method == "qq.channel.friend_request_decide")
                {
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = true,
                        ["request_id"] = args!["request_id"]!.GetValue<string>(),
                        ["user_id"] = 334455L,
                        ["approve"] = args["approve"]!.GetValue<bool>(),
                        ["state"] = args["approve"]!.GetValue<bool>() ? "approved" : "rejected",
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
            },
        };

        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());
        var events = new List<string>();
        bridge.EventEmitted += json =>
        {
            var ev = JsonNode.Parse(json)?["event"]?.GetValue<string>();
            if (ev != null) events.Add(ev);
        };

        var raw = """{"v":1,"kind":"request","id":20,"method":"qq.channel.friend_request_decide","params":{"request_id":"FR-100","approve":true}}""";
        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken);
        var reply = JsonNode.Parse(replyRaw!)!.AsObject();

        Assert.True(reply["ok"]!.GetValue<bool>());
        Assert.Equal("approved", reply["result"]!["state"]!.GetValue<string>());
        Assert.Contains("cards.changed", events);
        Assert.Contains("overview.changed", events);
    }

    [Fact]
    public async Task Generate_token_returns_once_and_does_not_leak_to_bridge_logs()
    {
        const string fakeToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var logs = new List<string>();
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method switch
            {
                "qq.channel.generate_token" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["token"] = fakeToken,
                    ["token_configured"] = true,
                    ["note"] = "此 Token 仅显示一次，请立即复制到协议端配置。",
                }),
                "qq.channel.config_get" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["bot_qq"] = 10001L,
                    ["owner_qq"] = 20002L,
                    ["ws_url"] = "ws://127.0.0.1:3001",
                    ["token_configured"] = true,
                    ["allowed_groups"] = new JsonArray(),
                    ["friend_request_policy"] = "card",
                }),
                _ => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };

        using var bridge = new ConsoleBridge(backend, log: logs.Add, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var genRaw = await bridge.HandleMessageAsync(
            GoodOrigin,
            """{"v":1,"kind":"request","id":30,"method":"qq.channel.generate_token","params":{}}""",
            TestContext.Current.CancellationToken);
        var genReply = JsonNode.Parse(genRaw!)!.AsObject();
        Assert.True(genReply["ok"]!.GetValue<bool>());
        Assert.Equal(fakeToken, genReply["result"]!["token"]!.GetValue<string>());

        var cfgRaw = await bridge.HandleMessageAsync(
            GoodOrigin,
            """{"v":1,"kind":"request","id":31,"method":"qq.channel.config_get","params":{}}""",
            TestContext.Current.CancellationToken);
        Assert.DoesNotContain(fakeToken, cfgRaw!, StringComparison.Ordinal);
        Assert.All(logs, line => Assert.DoesNotContain(fakeToken, line, StringComparison.Ordinal));
    }
}
