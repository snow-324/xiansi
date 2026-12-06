using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Pipes;
using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

internal sealed class FakeBridgeBackend : IBridgeBackend
{
    public ShellView View { get; set; } = new(TrayState.Sleeping, false, null, null, true, null)
    {
        ActivityMode = "full_autonomous",
        CoreConnected = true,
    };

    public List<(string Kind, string Method, JsonObject? Args)> Calls { get; } = [];

    public List<(string Text, string? TicketId)> Commands { get; } = [];

    public List<string> ModeChanges { get; } = [];

    public Func<string, JsonObject?, GuardPipeCallResult>? GuardHandler { get; set; }

    public Func<string, JsonObject?, CoreWireCallResult>? CoreHandler { get; set; }

    public event Action<ShellView>? ViewChanged;

    public event Action<string>? Notice;

    public event Action<string>? JournalAppended;

    public event Action<JsonObject>? CycleStream;

    public void RaiseView(ShellView v)
    {
        View = v;
        ViewChanged?.Invoke(v);
    }

    public void RaiseNotice(string text) => Notice?.Invoke(text);

    public void RaiseJournal(string cycleId) => JournalAppended?.Invoke(cycleId);

    public void RaiseCycleStream(JsonObject payload) => CycleStream?.Invoke(payload);

    public Task<EmergencyResult> EmergencyStopAsync()
    {
        Calls.Add(("shell", "emergency.stop", null));
        return Task.FromResult(new EmergencyResult(true, "ok", true));
    }

    public Task<EmergencyResult> ResumeAsync()
    {
        Calls.Add(("shell", "emergency.resume", null));
        return Task.FromResult(new EmergencyResult(true, "ok", true));
    }

    public (string CommandId, bool Accepted) SendUserCommand(string text, string? ticketId)
    {
        Commands.Add((text, ticketId));
        Calls.Add(("shell", "command.send", new JsonObject { ["text"] = text, ["ticket_id"] = ticketId }));
        return ("cmd-1", true);
    }

    public bool SetActivityMode(string coreModeName)
    {
        ModeChanges.Add(coreModeName);
        Calls.Add(("core", "set_mode", new JsonObject { ["mode"] = coreModeName }));
        return true;
    }

    public Task<GuardPipeCallResult> CallGuardAsync(string method, JsonObject? args, CancellationToken ct)
    {
        Calls.Add(("guard", method, args?.DeepClone() as JsonObject));
        if (GuardHandler != null)
        {
            return Task.FromResult(GuardHandler(method, args));
        }

        return Task.FromResult(new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }));
    }

    public Task<CoreWireCallResult> CallCoreAsync(string method, JsonObject? args, TimeSpan timeout, CancellationToken ct)
    {
        Calls.Add(("core", method, args?.DeepClone() as JsonObject));
        if (CoreHandler != null)
        {
            return Task.FromResult(CoreHandler(method, args));
        }

        return Task.FromResult(new CoreWireCallResult(true, new JsonObject()));
    }
}

/// <summary>
/// <see cref="ConsoleBridge"/> 对抗测试：覆盖全部白名单校验、多余字段、类型越界、超大消息、坏 JSON、重复键、错误来源、id 重放、
/// 批量确认缺少 card_ids、审查模型校验与转发、模型地址收紧与零 Key 泄漏，全程脱离 WebView2 运行。
/// </summary>
public sealed class ConsoleBridgeAdversarialTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("about:blank")]
    [InlineData("file:///D:/Xiansi/ui/dist/index.html")]
    [InlineData("http://console.xiansi.example/index.html")]
    [InlineData("https://console.xiansi.example:8443/index.html")]
    [InlineData("https://console.xiansi.example.evil.com/index.html")]
    [InlineData("https://evil.example/index.html")]
    [InlineData("https://user@console.xiansi.example/index.html")]
    [InlineData("javascript:alert(1)")]
    public async Task Disallowed_origin_is_silently_dropped_and_never_forwarded(string? badOrigin)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);
        var req = """{"v":1,"kind":"request","id":1,"method":"mode.get","params":{}}""";

        var reply = await bridge.HandleMessageAsync(badOrigin, req, TestContext.Current.CancellationToken);
        Assert.Null(reply);
        Assert.Empty(backend.Calls);
    }

    [Theory]
    [InlineData("status")]
    [InlineData("rules.create")]
    [InlineData("rules.disable")]
    [InlineData("maintenance.run")]
    [InlineData("control.register")]
    [InlineData("keys.export")]
    [InlineData("shell.exec")]
    [InlineData("models.set_reviewer")]
    [InlineData("")]
    public async Task Non_whitelisted_methods_are_rejected_and_never_forwarded(string badMethod)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);
        var req = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = badMethod,
            ["params"] = new JsonObject(),
        }.ToJsonString();

        var reply = await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken);
        Assert.NotNull(reply);
        var obj = JsonNode.Parse(reply!)!.AsObject();
        Assert.False(obj["ok"]!.GetValue<bool>());
        Assert.Equal("unknown_method", obj["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public void Whitelist_has_exact_33_contract_methods()
    {
        Assert.Equal(76, BridgeValidator.MethodNames.Count);
        Assert.Equal(41, BridgeValidator.GuardMethods.Count);
        Assert.Contains("reviewer.get", BridgeValidator.MethodNames);
        Assert.Contains("reviewer.set", BridgeValidator.MethodNames);
        Assert.Contains("reviewer.get", BridgeValidator.GuardMethods);
        Assert.Contains("reviewer.set", BridgeValidator.GuardMethods);
        Assert.DoesNotContain("models.set_reviewer", BridgeValidator.MethodNames);
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"mode.get","params":{},"extra":123}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"mode.get","params":{"unused":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"mode.set","params":{"mode":"sandbox","extra":"x"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"cards.confirm","params":{"card_id":"D-1","force":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"batches.confirm_all","params":{"batch_id":"B-1","card_ids":["D-1"],"all":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"command.send","params":{"text":"hi","admin":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"spend.set_limits","params":{"limits":{"daily":{"enabled":true,"limit_cny":8,"x":1},"monthly":{"enabled":true,"limit_cny":60},"hourly":{"enabled":true,"limit_cny":5}}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"models.set","params":{"tier":"main","config":{"protocol":"openai_compatible","base_url":"https://a.invalid","model":"m","key":{"action":"keep","extra":"no"},"price":{"input_per_mtok_cny":1,"output_per_mtok_cny":2},"use_system_proxy":false}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"reviewer.get","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"reviewer.set","params":{"mode":"set","protocol":"openai_compatible","base_url":"https://a.invalid/v1","model":"m","key_action":"clear","extra_field":"nope"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"reviewer.set","params":{"mode":"off","protocol":"openai_compatible"}}""")]
    public async Task Extra_fields_in_envelope_or_params_are_rejected(string raw)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);

        var reply = await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken);
        var obj = JsonNode.Parse(reply!)!.AsObject();
        Assert.False(obj["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", obj["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"mode.set","params":{"mode":"full_access","hours":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"mode.set","params":{"mode":"full_access","hours":169}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"mode.set","params":{"mode":"full_access","hours":1.5}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"mode.set","params":{"mode":"sandbox","hours":2}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"cards.list","params":{"limit":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"cards.list","params":{"limit":1001}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"cards.list","params":{"state":"BogusState"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"alerts.ack","params":{"alert_id":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"alerts.ack","params":{"alert_id":"1"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"tickets.create","params":{"source":"owner_qq","text":"delete"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"spend.grant_override","params":{"reason":"no bounds"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":12,"method":"spend.grant_override","params":{"reason":"bad","hours":-1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":13,"method":"models.set","params":{"tier":"main","config":{"protocol":"openai_compatible","base_url":"file:///C:/etc","model":"m","key":{"action":"clear"},"price":{"input_per_mtok_cny":1,"output_per_mtok_cny":2},"use_system_proxy":false}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":14,"method":"models.set","params":{"tier":"main","config":{"protocol":"openai_compatible","base_url":"https://a.invalid","model":"m","key":{"action":"env","env_var":"BAD-NAME!"},"price":{"input_per_mtok_cny":1,"output_per_mtok_cny":2},"use_system_proxy":false}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":21,"method":"models.set","params":{"tier":"main","config":{"protocol":"openai_compatible","base_url":"http://api.example.com/v1","model":"m","key":{"action":"clear"},"price":{"input_per_mtok_cny":1,"output_per_mtok_cny":2},"use_system_proxy":false}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":22,"method":"models.set","params":{"tier":"main","config":{"protocol":"openai_compatible","base_url":"http://192.168.1.5:8080/v1","model":"m","key":{"action":"clear"},"price":{"input_per_mtok_cny":1,"output_per_mtok_cny":2},"use_system_proxy":false}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":23,"method":"models.set","params":{"tier":"main","config":{"protocol":"openai_compatible","base_url":"https://user:pass@api.example.com/v1","model":"m","key":{"action":"clear"},"price":{"input_per_mtok_cny":1,"output_per_mtok_cny":2},"use_system_proxy":false}}}""")]
    [InlineData("""{"v":1,"kind":"request","id":24,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"http://api.example.com/v1","model":"m","key_action":"clear"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":25,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"file:///C:/Windows/win.ini","model":"m","key_action":"clear"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":26,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"ftp://example.com/v1","model":"m","key_action":"clear"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":27,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1#frag","model":"m","key_action":"clear"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":28,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"m","key_action":"set"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":29,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"m","key_action":"set","api_key":"k","key_env_var":"ENV_A"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":30,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"m","key_action":"env","key_env_var":"BAD-NAME"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":31,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"m","key_action":"keep","api_key":"k"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":32,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"m","key_action":"clear","timeout_seconds":21}}""")]
    [InlineData("""{"v":1,"kind":"request","id":33,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"m","key_action":"clear","timeout_seconds":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":34,"method":"reviewer.set","params":{"protocol":"openai_compatible","base_url":"https://api.example.com/v1","model":"bad\nmodel","key_action":"clear"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":15,"method":"batches.confirm_all","params":{"batch_id":"B-1"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":16,"method":"batches.confirm_all","params":{"batch_id":"B-1","card_ids":[]}}""")]
    [InlineData("""{"v":2,"kind":"request","id":17,"method":"mode.get","params":{}}""")]
    [InlineData("""{"v":1,"kind":"event","id":18,"method":"mode.get","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":0,"method":"mode.get","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":-5,"method":"mode.get","params":{}}""")]
    public async Task Wrong_types_and_out_of_range_params_are_rejected(string raw)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);

        var reply = await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken);
        var obj = JsonNode.Parse(reply!)!.AsObject();
        Assert.False(obj["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", obj["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("[]")]
    [InlineData("\"hello\"")]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"mode.get","params":{},}""")]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"mode.get","method":"cards.list","params":{}}""")]
    [InlineData("""/* comment */{"v":1,"kind":"request","id":1,"method":"mode.get","params":{}}""")]
    public async Task Broken_json_and_duplicate_keys_are_rejected(string broken)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);

        var reply = await bridge.HandleMessageAsync(GoodOrigin, broken, TestContext.Current.CancellationToken);
        var obj = JsonNode.Parse(reply!)!.AsObject();
        Assert.False(obj["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", obj["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Oversized_message_above_1mb_is_rejected()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);
        var huge = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = "command.send",
            ["params"] = new JsonObject { ["text"] = new string('A', BridgeValidator.MaxMessageBytes + 1024) },
        }.ToJsonString();

        var reply = await bridge.HandleMessageAsync(GoodOrigin, huge, TestContext.Current.CancellationToken);
        var obj = JsonNode.Parse(reply!)!.AsObject();
        Assert.False(obj["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", obj["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Replaying_the_same_request_id_is_rejected_until_session_reset()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);
        var req = """{"v":1,"kind":"request","id":42,"method":"mode.get","params":{}}""";

        var first = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(first["ok"]!.GetValue<bool>());
        Assert.Single(backend.Calls);

        // 重放同一个 id
        var replay = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(replay["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", replay["error"]!["code"]!.GetValue<string>());
        Assert.Single(backend.Calls);

        // 页面重载重置会话后可重新使用
        bridge.ResetSession();
        var afterReset = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(afterReset["ok"]!.GetValue<bool>());
        Assert.Equal(2, backend.Calls.Count);
    }

    [Fact]
    public async Task Reviewer_get_and_set_forward_valid_params_verbatim_to_guard_and_return_result_verbatim()
    {
        var guardView = new JsonObject
        {
            ["ok"] = true,
            ["configured"] = true,
            ["protocol"] = "anthropic",
            ["base_url"] = "http://127.0.0.1:11434/v1",
            ["model"] = "claude-haiku",
            ["input_price_per_million_cny"] = 1.25m,
            ["output_price_per_million_cny"] = 2.5m,
            ["timeout_seconds"] = 15,
            ["use_system_proxy"] = true,
            ["key_status"] = "stored",
            ["key_env_var"] = null,
        };
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method switch
            {
                "reviewer.get" or "reviewer.set" => new GuardPipeCallResult(true, (JsonObject)guardView.DeepClone()),
                "status" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["mode"] = "Sandbox",
                    ["breaker"] = null,
                    ["breakers"] = new JsonArray(),
                    ["reviewer_configured"] = true,
                }),
                _ => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };
        var events = new List<JsonObject>();
        using var bridge = new ConsoleBridge(backend);
        bridge.EventEmitted += json => events.Add(JsonNode.Parse(json)!.AsObject());

        // 1) reviewer.get 原样转发与返回
        var getRaw = await bridge.HandleMessageAsync(GoodOrigin, """{"v":1,"kind":"request","id":1,"method":"reviewer.get","params":{}}""", TestContext.Current.CancellationToken);
        var getResp = JsonNode.Parse(getRaw!)!.AsObject();
        Assert.True(getResp["ok"]!.GetValue<bool>());
        Assert.Equal("http://127.0.0.1:11434/v1", getResp["result"]!["base_url"]!.GetValue<string>());
        Assert.Equal("stored", getResp["result"]!["key_status"]!.GetValue<string>());
        Assert.Equal(("guard", "reviewer.get"), (backend.Calls[0].Kind, backend.Calls[0].Method));
        Assert.Null(backend.Calls[0].Args);

        // 2) reviewer.set（带全量合法字段 + 本机回环 http）原样转发给 Guard 并触发 overview.changed
        var setParams = new JsonObject
        {
            ["mode"] = "set",
            ["protocol"] = "anthropic",
            ["base_url"] = "http://127.0.0.1:11434/v1",
            ["model"] = "claude-haiku",
            ["key_action"] = "set",
            ["api_key"] = "sk-fake-reviewer-pass-through",
            ["input_price_per_million_cny"] = 1.25m,
            ["output_price_per_million_cny"] = 2.5m,
            ["timeout_seconds"] = 15,
            ["use_system_proxy"] = true,
        };
        var setReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 2,
            ["method"] = "reviewer.set",
            ["params"] = setParams.DeepClone(),
        }.ToJsonString();
        var setRaw = await bridge.HandleMessageAsync(GoodOrigin, setReq, TestContext.Current.CancellationToken);
        var setResp = JsonNode.Parse(setRaw!)!.AsObject();
        Assert.True(setResp["ok"]!.GetValue<bool>());
        Assert.Equal(guardView.ToJsonString(), setResp["result"]!.ToJsonString());
        var forwarded = Assert.Single(backend.Calls, c => c.Kind == "guard" && c.Method == "reviewer.set");
        Assert.Equal(setParams.ToJsonString(), forwarded.Args!.ToJsonString());
        Assert.Contains(events, e => e["event"]!.GetValue<string>() == "overview.changed");

        // 3) reviewer.set 支持 localhost / [::1] / https 与 mode=off
        var id = 3;
        foreach (var url in new[] { "https://api.example.invalid/v1", "http://localhost:11434/v1", "http://[::1]:11434/v1" })
        {
            var r = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = id++,
                ["method"] = "reviewer.set",
                ["params"] = new JsonObject
                {
                    ["protocol"] = "openai_compatible",
                    ["base_url"] = url,
                    ["model"] = "m",
                    ["key_action"] = "clear",
                },
            }.ToJsonString();
            var resp = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, r, TestContext.Current.CancellationToken))!)!.AsObject();
            Assert.True(resp["ok"]!.GetValue<bool>());
        }

        var offReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = id++,
            ["method"] = "reviewer.set",
            ["params"] = new JsonObject { ["mode"] = "off" },
        }.ToJsonString();
        var offResp = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, offReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(offResp["ok"]!.GetValue<bool>());

        // 4) models.set 同样允许 https 与本机回环 http（localhost / 127.0.0.1 / [::1]）
        foreach (var url in new[] { "https://api.example.invalid/v1", "http://127.0.0.1:8080/v1", "http://localhost:8080/v1", "http://[::1]:8080/v1" })
        {
            var mReq = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = id++,
                ["method"] = "models.set",
                ["params"] = new JsonObject
                {
                    ["tier"] = "main",
                    ["config"] = new JsonObject
                    {
                        ["protocol"] = "openai_compatible",
                        ["base_url"] = url,
                        ["model"] = "m",
                        ["key"] = new JsonObject { ["action"] = "clear" },
                        ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                        ["use_system_proxy"] = false,
                    },
                },
            }.ToJsonString();
            var mResp = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, mReq, TestContext.Current.CancellationToken))!)!.AsObject();
            Assert.True(mResp["ok"]!.GetValue<bool>());
        }
    }

    [Fact]
    public async Task Responses_and_error_messages_never_contain_key_plaintext_or_ciphertext()
    {
        var fakeKey = "sk-adv-secret-" + Guid.NewGuid().ToString("N");
        var fakeCipher = "DPAPI_CIPHERTEXT_SAMPLE_XYZ";
        var backend = new FakeBridgeBackend
        {
            CoreHandler = (method, _) => new CoreWireCallResult(true, new JsonObject
            {
                ["tiers"] = new JsonObject
                {
                    ["main"] = new JsonObject
                    {
                        ["protocol"] = "openai_compatible",
                        ["base_url"] = "https://mock.invalid",
                        ["model"] = "m",
                        ["key_status"] = "stored",
                        ["key_env_var"] = null,
                        ["encrypted_api_key"] = fakeCipher, // 即使下层误带，桥接层也要防御剥离
                        ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                        ["use_system_proxy"] = false,
                    },
                },
                ["reviewer"] = "off",
            }),
        };
        using var bridge = new ConsoleBridge(backend);

        // 1) models.get 剥离密文
        var getReply = (await bridge.HandleMessageAsync(GoodOrigin, """{"v":1,"kind":"request","id":1,"method":"models.get","params":{}}""", TestContext.Current.CancellationToken))!;
        Assert.DoesNotContain(fakeCipher, getReply, StringComparison.Ordinal);
        Assert.DoesNotContain("encrypted_api_key", getReply, StringComparison.Ordinal);

        // 2) models.set 参数校验失败时，错误消息绝不回显假 Key
        var badSet = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 2,
            ["method"] = "models.set",
            ["params"] = new JsonObject
            {
                ["tier"] = "main",
                ["config"] = new JsonObject
                {
                    ["protocol"] = "openai_compatible",
                    ["base_url"] = "not-a-url",
                    ["model"] = "m",
                    ["key"] = new JsonObject { ["action"] = "set", ["value"] = fakeKey },
                    ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                    ["use_system_proxy"] = false,
                },
            },
        }.ToJsonString();
        var errReply = (await bridge.HandleMessageAsync(GoodOrigin, badSet, TestContext.Current.CancellationToken))!;
        Assert.DoesNotContain(fakeKey, errReply, StringComparison.Ordinal);

        // 3) reviewer.set 参数校验失败时，错误消息绝不回显假 Key
        var badReviewerSet = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 3,
            ["method"] = "reviewer.set",
            ["params"] = new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "http://remote.example.com/v1",
                ["model"] = "m",
                ["key_action"] = "set",
                ["api_key"] = fakeKey,
            },
        }.ToJsonString();
        var revErrReply = (await bridge.HandleMessageAsync(GoodOrigin, badReviewerSet, TestContext.Current.CancellationToken))!;
        Assert.DoesNotContain(fakeKey, revErrReply, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Command_send_forwards_ticket_id_and_activity_set_maps_enum_names()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);

        var r1 = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin,
            """{"v":1,"kind":"request","id":1,"method":"command.send","params":{"text":"删掉临时文件","ticket_id":"T-123"}}""",
            TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(r1["ok"]!.GetValue<bool>());
        Assert.Equal(("删掉临时文件", "T-123"), Assert.Single(backend.Commands));

        var r2 = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin,
            """{"v":1,"kind":"request","id":2,"method":"activity.set","params":{"mode":"paused"}}""",
            TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(r2["ok"]!.GetValue<bool>());
        Assert.Equal("Paused", Assert.Single(backend.ModeChanges));
    }

    [Fact]
    public async Task Polling_emits_cards_changed_new_and_alert_raised_and_overview_changed()
    {
        var pendingList = new JsonArray();
        var alertsList = new JsonArray();
        string? breakerName = null;
        var breakersList = new JsonArray();

        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method switch
            {
                "status" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["mode"] = "Sandbox",
                    ["breaker"] = breakerName,
                    ["breakers"] = breakersList.DeepClone(),
                    ["pre_quarantine"] = false,
                    ["pending_cards"] = pendingList.Count,
                    ["open_alerts"] = alertsList.Count,
                    ["reviewer_configured"] = false,
                }),
                "mode.get" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["mode"] = "Sandbox",
                    ["expires_at"] = null,
                    ["emergency_stopped"] = false,
                    ["integrity_locked"] = false,
                    ["lock_reason"] = null,
                }),
                "cards.list" => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true, ["cards"] = pendingList.DeepClone() }),
                "alerts.list" => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true, ["alerts"] = alertsList.DeepClone() }),
                _ => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };

        var events = new List<JsonObject>();
        using var bridge = new ConsoleBridge(backend);
        bridge.EventEmitted += json => events.Add(JsonNode.Parse(json)!.AsObject());

        // 首次轮询建立基线
        await bridge.PollOnceAsync(TestContext.Current.CancellationToken);
        Assert.Empty(events);

        // 新增卡片、新告警、熔断置位（按 Guard 新契约使用 reason 字段）
        pendingList.Add(new JsonObject { ["card_id"] = "D-NEW-1", ["kind"] = "delete", ["state"] = "Pending", ["batch_id"] = "B-9" });
        alertsList.Add(new JsonObject { ["id"] = 77L, ["at"] = "2026-12-02T12:00:00Z", ["kind"] = "breaker_tripped", ["message"] = "delete_flood" });
        breakerName = "delete_flood";
        breakersList.Add(new JsonObject
        {
            ["name"] = "delete_flood",
            ["tripped_at"] = "2026-12-02T12:00:00.0000000Z",
            ["reason"] = "bad⟦U+202E⟧tool|unknown_tool",
        });

        await bridge.PollOnceAsync(TestContext.Current.CancellationToken);

        var cardsEv = Assert.Single(events, e => e["event"]!.GetValue<string>() == "cards.changed");
        Assert.Equal("new", cardsEv["data"]!["reason"]!.GetValue<string>());
        Assert.Equal("B-9", cardsEv["data"]!["batch_id"]!.GetValue<string>());
        Assert.Contains("D-NEW-1", cardsEv["data"]!["card_ids"]!.AsArray().Select(x => x!.GetValue<string>()));

        var alertEv = Assert.Single(events, e => e["event"]!.GetValue<string>() == "alert.raised");
        Assert.Equal(77L, alertEv["data"]!["id"]!.GetValue<long>());

        var ovEv = Assert.Single(events, e => e["event"]!.GetValue<string>() == "overview.changed");
        var ovBreakers = ovEv["data"]!["breakers"]!.AsArray();
        Assert.Single(ovBreakers);
        var b0 = ovBreakers[0]!.AsObject();
        Assert.Equal("delete_flood", b0["name"]!.GetValue<string>());
        Assert.Equal("2026-12-02T12:00:00.0000000Z", b0["tripped_at"]!.GetValue<string>());
        Assert.Equal("bad⟦U+202E⟧tool|unknown_tool", b0["reason"]!.GetValue<string>());
        Assert.False(b0.ContainsKey("detail"));

        // 宿主事件 notice 与 journal_appended 也能正确推送
        backend.RaiseNotice("安全模式提醒");
        backend.RaiseJournal("C-123");
        Assert.Contains(events, e => e["event"]!.GetValue<string>() == "notice" && e["data"]!["level"]!.GetValue<string>() == "warning");
        Assert.Contains(events, e => e["event"]!.GetValue<string>() == "journal.appended" && e["data"]!["cycle_id"]!.GetValue<string>() == "C-123");
    }

    [Fact]
    public async Task Overview_get_propagates_next_alarm_set_at_and_cycle_id()
    {
        var backend = new FakeBridgeBackend
        {
            View = new ShellView(
                TrayState.Sleeping,
                false,
                null,
                "2026-12-06T04:12:00Z",
                true,
                null)
            {
                NextWakeReason = "午休后继续",
                NextWakeSetAt = "2026-12-06T03:05:00Z",
                NextWakeCycleId = "CYC-SET-1",
                ActivityMode = "full_autonomous",
                CoreConnected = true,
            },
        };
        using var bridge = new ConsoleBridge(backend);

        var resJson = await bridge.HandleMessageAsync(
            GoodOrigin,
            """{"v":1,"kind":"request","id":91,"method":"overview.get","params":{}}""",
            TestContext.Current.CancellationToken);
        var res = JsonNode.Parse(resJson!)!.AsObject();
        Assert.True(res["ok"]!.GetValue<bool>());

        var nextAlarm = res["result"]!["next_alarm"]!.AsObject();
        Assert.Equal("2026-12-06T04:12:00Z", nextAlarm["at"]!.GetValue<string>());
        Assert.Equal("2026-12-06T03:05:00Z", nextAlarm["set_at"]!.GetValue<string>());
        Assert.Equal("CYC-SET-1", nextAlarm["cycle_id"]!.GetValue<string>());
        Assert.Equal("午休后继续", nextAlarm["reason"]!.GetValue<string>());
    }
}

/// <summary>
/// 使用真实 <c>Xiansi.Guard.exe</c> 进程 + 真实审批管道 + 真实 <see cref="ShellHost"/> + <see cref="ConsoleBridge"/>
/// 在临时目录夹具上端到端验证控制台卡片、批次、票据、模式与紧急停止流程。
/// </summary>
public sealed class ConsoleBridgeRealGuardTests : IDisposable
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";
    private readonly ShellRig _s = new();
    private readonly GuardFixture _g;

    public ConsoleBridgeRealGuardTests() => _g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);

    public void Dispose()
    {
        _s.Dispose();
        _g.Dispose();
    }

    [Fact]
    public async Task Real_guard_card_batch_ticket_mode_and_overview_flow_end_to_end()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.GuardReady, ("guard_pid", _g.Pid), ("approval_pipe", _g.ApprovalPipe), ("token", _g.ApprovalToken)));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));

        // 在临时托管目录建两个测试文件（绝不碰真实桌面/下载）
        var f1 = Path.Combine(_g.Temp.Root, "Desktop", "bridge_card_1.txt");
        var f2 = Path.Combine(_g.Temp.Root, "Desktop", "bridge_card_2.txt");
        var forbiddenFile = Path.Combine(_g.Temp.Root, "forbidden", "secret_note.txt");
        File.WriteAllText(f1, "temp1");
        File.WriteAllText(f2, "temp2");
        File.WriteAllText(forbiddenFile, "forbidden");

        // 在同一条真实 Guard MCP 连接上申请删除（建 2 张同批次删除卡片）和读取禁区（建 1 张越权卡片）
        var mcpResults = await CallGuardMcpToolsOnSingleSessionAsync(
            ("request_delete_file", new JsonObject { ["path"] = f1, ["reason"] = "测试卡片1" }),
            ("request_delete_file", new JsonObject { ["path"] = f2, ["reason"] = "测试卡片2" }),
            ("read_text", new JsonObject { ["path"] = forbiddenFile }));
        var del1 = mcpResults[0];
        var del2 = mcpResults[1];
        var esc1 = mcpResults[2];
        var card1Id = del1["card_id"]!.GetValue<string>();
        var card2Id = del2["card_id"]!.GetValue<string>();
        var escId = esc1["card_id"]!.GetValue<string>();
        var batchId = del1["batch_id"]!.GetValue<string>();
        Assert.Equal(batchId, del2["batch_id"]!.GetValue<string>());

        using var bridge = new ConsoleBridge(new ShellBridgeBackend(_s.Host));
        var events = new List<JsonObject>();
        bridge.EventEmitted += j => events.Add(JsonNode.Parse(j)!.AsObject());

        long nextId = 1;
        async Task<JsonObject> CallAsync(string method, JsonObject? p = null)
        {
            var req = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = nextId++,
                ["method"] = method,
                ["params"] = p ?? new JsonObject(),
            }.ToJsonString();
            var raw = await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken);
            return JsonNode.Parse(raw!)!.AsObject();
        }

        // 1) overview.get 准确汇总待确认卡片数（delete=2, escalation=1）与 Guard 连接状态
        var ov = await CallAsync("overview.get");
        Assert.True(ov["ok"]!.GetValue<bool>());
        Assert.True(ov["result"]!["connections"]!["guard"]!.GetValue<bool>());
        Assert.Equal(2, ov["result"]!["pending"]!["delete"]!.GetValue<int>());
        Assert.Equal(1, ov["result"]!["pending"]!["escalation"]!.GetValue<int>());

        // 2) cards.list 原样返回真实 Guard 卡片（含越权卡片的 action 字段）
        var listed = await CallAsync("cards.list", new JsonObject { ["limit"] = 500 });
        Assert.True(listed["ok"]!.GetValue<bool>());
        var cards = listed["result"]!["cards"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(3, cards.Count);
        var escCard = Assert.Single(cards, c => c["card_id"]!.GetValue<string>() == escId);
        Assert.Equal("escalation", escCard["kind"]!.GetValue<string>());
        Assert.NotNull(escCard["action"]);

        // 3) 批量确认不带 card_ids 被拒绝，且绝不替它补上；两张卡都保持 Pending
        var badBatch = await CallAsync("batches.confirm_all", new JsonObject { ["batch_id"] = batchId });
        Assert.False(badBatch["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", badBatch["error"]!["code"]!.GetValue<string>());

        // 4) 批量拒绝只带 card1Id：只拒绝 card1Id，card2Id 仍是 Pending
        var rejBatch = await CallAsync("batches.reject_all", new JsonObject { ["batch_id"] = batchId, ["card_ids"] = new JsonArray(card1Id) });
        Assert.True(rejBatch["ok"]!.GetValue<bool>());
        var resArr = rejBatch["result"]!["results"]!.AsArray();
        Assert.Single(resArr);
        Assert.Equal(card1Id, resArr[0]!["card_id"]!.GetValue<string>());

        var afterBatch = await CallAsync("cards.list", new JsonObject { ["state"] = "Pending" });
        var stillPending = afterBatch["result"]!["cards"]!.AsArray().Select(c => c!["card_id"]!.GetValue<string>()).ToList();
        Assert.DoesNotContain(card1Id, stillPending);
        Assert.Contains(card2Id, stillPending);
        Assert.Contains(escId, stillPending);

        // 5) 单张拒绝 card2Id 与 escId，并验证推送 cards.changed
        var r2 = await CallAsync("cards.reject", new JsonObject { ["card_id"] = card2Id });
        Assert.True(r2["ok"]!.GetValue<bool>());
        Assert.Equal("Rejected", r2["result"]!["status"]!.GetValue<string>());
        var r3 = await CallAsync("cards.reject", new JsonObject { ["card_id"] = escId });
        Assert.True(r3["ok"]!.GetValue<bool>());
        Assert.Contains(events, e => e["event"]!.GetValue<string>() == "cards.changed");

        // 6) 票据创建与撤销、模式切换、完整性核对、预隔离开关、决策历史、紧急停止/恢复
        var ticket = await CallAsync("tickets.create", new JsonObject { ["source"] = "console", ["text"] = "清空临时测试文件" });
        Assert.True(ticket["ok"]!.GetValue<bool>());
        var tid = ticket["result"]!["ticket_id"]!.GetValue<string>();
        var revoked = await CallAsync("tickets.revoke", new JsonObject { ["ticket_id"] = tid });
        Assert.True(revoked["ok"]!.GetValue<bool>());

        var full = await CallAsync("mode.set", new JsonObject { ["mode"] = "full_access", ["hours"] = 2 });
        Assert.True(full["ok"]!.GetValue<bool>());
        Assert.Equal("FullAccess", full["result"]!["mode"]!.GetValue<string>());

        var stop = await CallAsync("emergency.stop");
        Assert.True(stop["ok"]!.GetValue<bool>());
        Assert.True(stop["result"]!["guard_ok"]!.GetValue<bool>());

        var modeAfterStop = await CallAsync("mode.get");
        Assert.Equal("Sandbox", modeAfterStop["result"]!["mode"]!.GetValue<string>());
        Assert.True(modeAfterStop["result"]!["emergency_stopped"]!.GetValue<bool>());

        var resume = await CallAsync("emergency.resume");
        Assert.True(resume["ok"]!.GetValue<bool>());
        Assert.True(resume["result"]!["guard_ok"]!.GetValue<bool>());

        var verify = await CallAsync("integrity.verify");
        Assert.True(verify["ok"]!.GetValue<bool>());
        Assert.Equal("ok", verify["result"]!["audit"]!.GetValue<string>());

        var preQ = await CallAsync("settings.set_pre_quarantine", new JsonObject { ["enabled"] = true });
        Assert.True(preQ["ok"]!.GetValue<bool>());
        Assert.True(preQ["result"]!["pre_quarantine"]!.GetValue<bool>());

        var decisions = await CallAsync("decisions.list", new JsonObject { ["limit"] = 10 });
        Assert.True(decisions["ok"]!.GetValue<bool>());
        Assert.NotEmpty(decisions["result"]!["decisions"]!.AsArray());

        // 7) 通过 ShellHost 发 models.set，确保 ShellHost 的日志里绝不出现假 Key 明文
        var fakeKey = "sk-shell-log-canary-" + Guid.NewGuid().ToString("N");
        var modelsSetTask = CallAsync("models.set", new JsonObject
        {
            ["tier"] = "main",
            ["config"] = new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://mock.shell.invalid/v1",
                ["model"] = "m",
                ["key"] = new JsonObject { ["action"] = "set", ["value"] = fakeKey },
                ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                ["use_system_proxy"] = false,
            },
        });
        Assert.True(await _s.WaitAsync(() => _s.Sent().Any(m => Wire.Type(m) == Wire.CoreRequest && m["method"]?.GetValue<string>() == "models.set")));
        var sentReq = _s.Sent().Last(m => Wire.Type(m) == Wire.CoreRequest && m["method"]?.GetValue<string>() == "models.set");
        _s.Send(Wire.Line(Wire.CoreResponse,
            ("id", sentReq["id"]!.GetValue<string>()),
            ("ok", true),
            ("result", new JsonObject
            {
                ["tiers"] = new JsonObject
                {
                    ["triage"] = null,
                    ["main"] = new JsonObject
                    {
                        ["protocol"] = "openai_compatible",
                        ["base_url"] = "https://mock.shell.invalid/v1",
                        ["model"] = "m",
                        ["key_status"] = "stored",
                        ["key_env_var"] = null,
                        ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                        ["use_system_proxy"] = false,
                    },
                    ["deep"] = null,
                },
                ["reviewer"] = "off",
            })));
        var modelsSetResp = await modelsSetTask;
        Assert.True(modelsSetResp["ok"]!.GetValue<bool>());
        Assert.DoesNotContain(fakeKey, modelsSetResp.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain(_s.Log, l => l.Contains(fakeKey, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Real_guard_reviewer_set_get_never_leaks_fake_key_and_overview_exposes_sanitized_breakers()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.GuardReady, ("guard_pid", _g.Pid), ("approval_pipe", _g.ApprovalPipe), ("token", _g.ApprovalToken)));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));

        using var bridge = new ConsoleBridge(new ShellBridgeBackend(_s.Host));
        long nextId = 1;
        async Task<JsonObject> CallAsync(string method, JsonObject? p = null)
        {
            var req = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = nextId++,
                ["method"] = method,
                ["params"] = p ?? new JsonObject(),
            }.ToJsonString();
            var raw = await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken);
            return JsonNode.Parse(raw!)!.AsObject();
        }

        // 1) 初始 reviewer.get：未配置，无 Key
        var initial = await CallAsync("reviewer.get");
        Assert.True(initial["ok"]!.GetValue<bool>());
        Assert.False(initial["result"]!["configured"]!.GetValue<bool>());
        Assert.Equal("none", initial["result"]!["key_status"]!.GetValue<string>());

        // 2) 经桥接调 reviewer.set 写入随机生成的假 Key
        var fakeKey = "sk-reviewer-e2e-canary-" + Guid.NewGuid().ToString("N") + "-" + Guid.NewGuid().ToString("N");
        var setResp = await CallAsync("reviewer.set", new JsonObject
        {
            ["mode"] = "set",
            ["protocol"] = "openai_compatible",
            ["base_url"] = "https://reviewer.example.invalid/v1",
            ["model"] = "reviewer-test-1",
            ["key_action"] = "set",
            ["api_key"] = fakeKey,
            ["input_price_per_million_cny"] = 1.5m,
            ["output_price_per_million_cny"] = 3.0m,
            ["timeout_seconds"] = 15,
            ["use_system_proxy"] = false,
        });
        Assert.True(setResp["ok"]!.GetValue<bool>());
        Assert.DoesNotContain(fakeKey, setResp.ToJsonString(), StringComparison.Ordinal);
        Assert.True(setResp["result"]!["configured"]!.GetValue<bool>());
        Assert.Equal("stored", setResp["result"]!["key_status"]!.GetValue<string>());

        // 3) reviewer.get 不带 Key 且字段与写入一致
        var gotResp = await CallAsync("reviewer.get");
        Assert.True(gotResp["ok"]!.GetValue<bool>());
        var gotJson = gotResp.ToJsonString();
        Assert.DoesNotContain(fakeKey, gotJson, StringComparison.Ordinal);
        Assert.DoesNotContain("encrypted_api_key", gotJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("api_key", gotJson, StringComparison.OrdinalIgnoreCase);
        Assert.True(gotResp["result"]!["configured"]!.GetValue<bool>());
        Assert.Equal("openai_compatible", gotResp["result"]!["protocol"]!.GetValue<string>());
        Assert.Equal("https://reviewer.example.invalid/v1", gotResp["result"]!["base_url"]!.GetValue<string>());
        Assert.Equal("reviewer-test-1", gotResp["result"]!["model"]!.GetValue<string>());
        Assert.Equal("stored", gotResp["result"]!["key_status"]!.GetValue<string>());

        // 4) 在真实 Guard MCP 上触发 repeated_error 熔断（默认阈值 SameErrorPer10Min = 20），验证 overview.get 原样带出 Guard 的 breakers（含 name/tripped_at/reason，无 detail）
        var missingPath = Path.Combine(_g.Temp.Root, "Desktop", "does_not_exist_trigger.txt");
        var mcpCalls = Enumerable.Range(0, 20)
            .Select(_ => ("read_text", new JsonObject { ["path"] = missingPath }))
            .ToArray();
        _ = await CallGuardMcpToolsOnSingleSessionAsync(mcpCalls);

        var ov = await CallAsync("overview.get");
        Assert.True(ov["ok"]!.GetValue<bool>());
        Assert.True(ov["result"]!["reviewer_configured"]!.GetValue<bool>());
        var breakers = ov["result"]!["breakers"]!.AsArray().OfType<JsonObject>().ToList();
        var rep = Assert.Single(breakers, b => b["name"]?.GetValue<string>() == "repeated_error");
        Assert.False(rep.ContainsKey("detail"));
        Assert.False(string.IsNullOrWhiteSpace(rep["tripped_at"]?.GetValue<string>()));
        var reason = rep["reason"]?.GetValue<string>();
        Assert.False(string.IsNullOrWhiteSpace(reason));
        Assert.Contains("read_text", reason!, StringComparison.Ordinal);

        // 复位熔断后 overview.get 的 breakers 变为空数组
        var resetResp = await CallAsync("breakers.reset", new JsonObject { ["name"] = "repeated_error" });
        Assert.True(resetResp["ok"]!.GetValue<bool>());
        var ovAfterReset = await CallAsync("overview.get");
        Assert.True(ovAfterReset["ok"]!.GetValue<bool>());
        Assert.Empty(ovAfterReset["result"]!["breakers"]!.AsArray());

        // 5) 关停宿主与真实 Guard 进程（保留临时目录以便全盘扫描），递归扫描测试数据目录与日志目录下的全部文件（UTF-8 与 UTF-16LE）以及进程日志，断言 0 处假 Key 明文
        var scanRoot = _g.Temp.Root;
        var shellLogs = _s.Log.ToList();
        _s.Dispose();
        _g.StopAndWait();

        Assert.DoesNotContain(shellLogs, l => l.Contains(fakeKey, StringComparison.Ordinal));
        Assert.DoesNotContain(_g.Output, l => l.Contains(fakeKey, StringComparison.Ordinal));
        var utf8Key = Encoding.UTF8.GetBytes(fakeKey);
        var utf16Key = Encoding.Unicode.GetBytes(fakeKey);
        var scannedCount = 0;
        foreach (var file in Directory.EnumerateFiles(scanRoot, "*", SearchOption.AllDirectories))
        {
            scannedCount++;
            byte[] bytes;
            using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                bytes = new byte[fs.Length];
                fs.ReadExactly(bytes);
            }

            Assert.True(bytes.AsSpan().IndexOf(utf8Key) < 0, $"在文件 {file} 中发现了 UTF-8 假 Key 明文");
            Assert.True(bytes.AsSpan().IndexOf(utf16Key) < 0, $"在文件 {file} 中发现了 UTF-16LE 假 Key 明文");
        }

        Assert.True(scannedCount > 0, "测试数据目录下应存在至少一个已落盘文件");
        Assert.True(File.Exists(Path.Combine(scanRoot, "guardcfg", "reviewer.json")), "Guard 应已落盘 reviewer.json");
    }

    private async Task<List<JsonObject>> CallGuardMcpToolsOnSingleSessionAsync(params (string Name, JsonObject Args)[] calls)
    {
        await using var pipe = await PipeServerVerifier.ConnectVerifiedAsync(_g.McpPipe, _g.Pid, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);

        await writer.WriteLineAsync("XIANSI/1 " + _g.McpToken);
        await writer.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}""");
        var initLine = await reader.ReadLineAsync(TestContext.Current.CancellationToken);
        Assert.NotNull(initLine);
        await writer.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}""");

        var results = new List<JsonObject>(calls.Length);
        var rpcId = 2;
        foreach (var (toolName, args) in calls)
        {
            var currentId = rpcId++;
            var callReq = new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = currentId,
                ["method"] = "tools/call",
                ["params"] = new JsonObject
                {
                    ["name"] = toolName,
                    ["arguments"] = args,
                },
            }.ToJsonString();
            await writer.WriteLineAsync(callReq);

            while (true)
            {
                var respLine = await reader.ReadLineAsync(TestContext.Current.CancellationToken);
                Assert.NotNull(respLine);
                var resp = JsonNode.Parse(respLine!)!.AsObject();
                if (resp["id"]?.GetValue<int>() != currentId)
                {
                    continue;
                }

                var text = resp["result"]?["content"]?[0]?["text"]?.GetValue<string>();
                results.Add(text != null ? JsonNode.Parse(text)!.AsObject() : resp);
                break;
            }
        }

        return results;
    }

    [Fact]
    public void CycleStream_Event_ForwardsToWebViewWithUnescapedChinese()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend);
        var events = new List<string>();
        bridge.EventEmitted += events.Add;

        backend.RaiseCycleStream(new JsonObject
        {
            ["cycle_id"] = "C-STREAM-9",
            ["seq"] = 1,
            ["kind"] = "reasoning",
            ["delta"] = "正在读取 闲思运维手册.md +08:00",
            ["turn"] = 0,
        });

        var raw = Assert.Single(events);
        Assert.Contains("闲思运维手册.md", raw, StringComparison.Ordinal);
        Assert.Contains("+08:00", raw, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\u95F2", raw, StringComparison.OrdinalIgnoreCase);

        var env = JsonNode.Parse(raw)!.AsObject();
        Assert.Equal("event", env["kind"]?.GetValue<string>());
        Assert.Equal("cycle.stream", env["event"]?.GetValue<string>());
        Assert.Equal("C-STREAM-9", env["data"]?["cycle_id"]?.GetValue<string>());
        Assert.Equal("reasoning", env["data"]?["kind"]?.GetValue<string>());
    }
}
