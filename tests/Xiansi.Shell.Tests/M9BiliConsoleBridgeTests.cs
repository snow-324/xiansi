using System.Text.Json.Nodes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

/// <summary>
/// M9 Phase 1 控制台桥接扩展单测：覆盖 8 个新白名单方法（总数 66 → 74，Guard 38 → 41）：
/// bili.status、bili.login.start、bili.video.publish（Guard）以及
/// memory.staged.list、memory.staged.approve、memory.staged.reject、persona.public.get、persona.public.set（Core），
/// 含反社工单条升格限制、严格参数校验、多余字段拒收与端到端转发。
/// </summary>
public sealed class M9BiliConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Fact]
    public void Whitelist_contains_all_8_m9_bili_methods_with_exact_counts()
    {
        Assert.Equal(76, BridgeValidator.MethodNames.Count);
        Assert.Equal(41, BridgeValidator.GuardMethods.Count);

        foreach (var g in new[] { "bili.status", "bili.login.start", "bili.video.publish" })
        {
            Assert.Contains(g, BridgeValidator.MethodNames);
            Assert.Contains(g, BridgeValidator.GuardMethods);
        }

        foreach (var c in new[]
        {
            "memory.staged.list",
            "memory.staged.approve",
            "memory.staged.reject",
            "persona.public.get",
            "persona.public.set",
        })
        {
            Assert.Contains(c, BridgeValidator.MethodNames);
            Assert.DoesNotContain(c, BridgeValidator.GuardMethods);
        }
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"bili.status","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"bili.login.start","params":{"force":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"bili.video.publish","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"bili.video.publish","params":{"card_id":""}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"bili.video.publish","params":{"card_id":"E-9\n","action":"approve"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"bili.video.publish","params":{"draft_id":"D-1","action":"force_publish"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"bili.video.publish","params":{"draft_id":"D-1","extra":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"memory.staged.list","params":{"limit":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"memory.staged.list","params":{"limit":101}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"memory.staged.list","params":{"status":"deleted"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"memory.staged.list","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":27,"method":"memory.staged.list","params":{"origin":"bogus"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":28,"method":"memory.staged.list","params":{"platform":""}}""")]
    [InlineData("""{"v":1,"kind":"request","id":29,"method":"memory.staged.list","params":{"platform":"bili\nbili"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":12,"method":"memory.staged.approve","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":13,"method":"memory.staged.approve","params":{"id":"S-1","ids":["S-1"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":14,"method":"memory.staged.approve","params":{"ids":[]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":15,"method":"memory.staged.approve","params":{"ids":["S-1","S-2"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":16,"method":"memory.staged.approve","params":{"id":"S-1\n"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":17,"method":"memory.staged.approve","params":{"id":"S-1","extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":18,"method":"memory.staged.reject","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":19,"method":"memory.staged.reject","params":{"id":"S-1","ids":["S-1"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":20,"method":"memory.staged.reject","params":{"ids":[]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":21,"method":"memory.staged.reject","params":{"id":"S-1","reason":"bad\nreason"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":22,"method":"persona.public.get","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":23,"method":"persona.public.set","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":24,"method":"persona.public.set","params":{"content":123}}""")]
    [InlineData("""{"v":1,"kind":"request","id":25,"method":"persona.public.set","params":{"content":"hello\u0000world"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":26,"method":"persona.public.set","params":{"content":"ok","extra":true}}""")]
    public async Task Invalid_m9_bili_params_are_rejected_without_calling_backend(string rawJson)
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

    [Fact]
    public async Task Persona_public_set_rejects_oversized_content()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var tooLong = new string('a', 32_769);
        var req = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = "persona.public.set",
            ["params"] = new JsonObject { ["content"] = tooLong },
        }.ToJsonString();

        var replyRaw = await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken);
        var reply = JsonNode.Parse(replyRaw!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task All_8_m9_bili_methods_forward_to_expected_backend()
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method switch
            {
                "bili.status" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["enabled"] = true,
                    ["logged_in"] = true,
                    ["account_name"] = "闲思小号",
                    ["uid"] = "12345678",
                    ["login_state"] = "logged_in",
                    ["cooldown_active"] = false,
                    ["cooldown_until"] = null,
                    ["cooldown_reason"] = null,
                }),
                "bili.login.start" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["started"] = true,
                    ["login_state"] = "logging_in",
                    ["message"] = "已在隔离平台浏览器打开 B 站扫码登录页",
                }),
                "bili.video.publish" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["status"] = "published",
                    ["bvid"] = "BV1xx411c7mD",
                    ["card_id"] = "E-bili-1",
                }),
                _ => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
            },
            CoreHandler = (method, _) => method switch
            {
                "memory.staged.list" => new CoreWireCallResult(true, new JsonObject
                {
                    ["total"] = 1,
                    ["items"] = new JsonArray(new JsonObject
                    {
                        ["id"] = "STG-1",
                        ["target_layer"] = "semantic",
                        ["content"] = "B 站评论区提到某种配色技巧",
                        ["source"] = "bilibili:comment",
                        ["tainted"] = true,
                        ["created_at"] = "2026-12-06T02:00:00+08:00",
                    }),
                }),
                "memory.staged.approve" => new CoreWireCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["approved_count"] = 1,
                    ["new_commit"] = "abc1234",
                }),
                "memory.staged.reject" => new CoreWireCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["rejected_count"] = 1,
                }),
                "persona.public.get" => new CoreWireCallResult(true, new JsonObject
                {
                    ["content"] = "# PUBLIC_PERSONA\n我是闲思，热爱设计与代码。",
                    ["path"] = "PUBLIC_PERSONA.md",
                    ["exists"] = true,
                    ["updated_at"] = "2026-12-06T01:30:00+08:00",
                }),
                "persona.public.set" => new CoreWireCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["updated_at"] = "2026-12-06T02:30:00+08:00",
                    ["bytes"] = 48,
                }),
                _ => new CoreWireCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };

        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var cases = new (int Id, string Method, string ExpectedTarget, JsonObject Params)[]
        {
            (1, "bili.status", "guard", new JsonObject()),
            (2, "bili.login.start", "guard", new JsonObject()),
            (3, "bili.video.publish", "guard", new JsonObject { ["card_id"] = "E-bili-1", ["draft_id"] = "DRAFT-1", ["action"] = "approve" }),
            (4, "memory.staged.list", "core", new JsonObject { ["limit"] = 50, ["status"] = "pending" }),
            (5, "memory.staged.approve", "core", new JsonObject { ["id"] = "STG-1", ["reason"] = "人工核对无误" }),
            (6, "memory.staged.reject", "core", new JsonObject { ["id"] = "STG-2", ["reason"] = "疑似社工注入" }),
            (7, "persona.public.get", "core", new JsonObject()),
            (8, "persona.public.set", "core", new JsonObject { ["content"] = "# PUBLIC_PERSONA\n更新后的公开人设", ["reason"] = "微调语气" }),
        };

        foreach (var (id, method, target, p) in cases)
        {
            var req = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = id,
                ["method"] = method,
                ["params"] = p,
            }.ToJsonString();

            var rawReply = await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken);
            Assert.NotNull(rawReply);

            var reply = JsonNode.Parse(rawReply!)!.AsObject();
            Assert.True(reply["ok"]!.GetValue<bool>());
            Assert.Equal(target, backend.Calls[id - 1].Kind);
            Assert.Equal(method, backend.Calls[id - 1].Method);
        }

        Assert.Equal(8, backend.Calls.Count);
    }

    [Fact]
    public async Task ConsoleBridge_VideoPublish_Emits_Changed_Events_Even_With_DraftId_Only_And_Rejects_Unknown_Methods()
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, p) =>
            {
                if (method == "bili.video.publish")
                {
                    if (p?["card_id"]?.GetValue<string>() == "E-bili-replayed")
                    {
                        return new GuardPipeCallResult(true, new JsonObject
                        {
                            ["ok"] = false,
                            ["code"] = "invalid_transition",
                            ["message"] = "Executed",
                        });
                    }

                    var cardId = p?["card_id"]?.GetValue<string>() ?? "E-bili-from-draft";
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = true,
                        ["card_id"] = cardId,
                        ["draft_id"] = p?["draft_id"]?.GetValue<string>() ?? "DRAFT-1",
                        ["status"] = p?["action"]?.GetValue<string>() == "reject" ? "rejected" : "published",
                    });
                }

                if (method == "bili.login.start")
                {
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = false,
                        ["code"] = "bili_risk_cooldown",
                        ["message"] = "当前处于风控冷却期",
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
            },
        };

        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());
        var emitted = new List<JsonObject>();
        bridge.EventEmitted += raw => emitted.Add(JsonNode.Parse(raw)!.AsObject());

        // 1. approve with explicit card_id emits cards.changed + overview.changed
        var approveReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 101,
            ["method"] = "bili.video.publish",
            ["params"] = new JsonObject { ["card_id"] = "E-bili-1", ["draft_id"] = "DRAFT-1", ["action"] = "approve" },
        }.ToJsonString();
        var approveReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, approveReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(approveReply["ok"]!.GetValue<bool>());
        Assert.Contains(emitted, e => e["event"]!.GetValue<string>() == "cards.changed");
        Assert.Contains(emitted, e => e["event"]!.GetValue<string>() == "overview.changed");
        var cardsEvt = emitted.First(e => e["event"]!.GetValue<string>() == "cards.changed");
        Assert.Contains("E-bili-1", cardsEvt["data"]!["card_ids"]!.AsArray().Select(n => n!.GetValue<string>()));

        emitted.Clear();

        // 2. reject with draft_id-only picks up card_id from guardResult["card_id"]
        var rejectReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 102,
            ["method"] = "bili.video.publish",
            ["params"] = new JsonObject { ["draft_id"] = "DRAFT-2", ["action"] = "reject", ["reason"] = "测试退回" },
        }.ToJsonString();
        var rejectReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, rejectReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(rejectReply["ok"]!.GetValue<bool>());
        var cardsEvt2 = emitted.First(e => e["event"]!.GetValue<string>() == "cards.changed");
        Assert.Contains("E-bili-from-draft", cardsEvt2["data"]!["card_ids"]!.AsArray().Select(n => n!.GetValue<string>()));
        Assert.Contains(emitted, e => e["event"]!.GetValue<string>() == "overview.changed");

        emitted.Clear();

        // 3. Guard failure propagates code/message without emitting events
        var cooldownReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 103,
            ["method"] = "bili.login.start",
            ["params"] = new JsonObject(),
        }.ToJsonString();
        var cooldownReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, cooldownReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(cooldownReply["ok"]!.GetValue<bool>());
        Assert.Equal("bili_risk_cooldown", cooldownReply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(emitted);

        var replayReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 104,
            ["method"] = "bili.video.publish",
            ["params"] = new JsonObject { ["card_id"] = "E-bili-replayed", ["action"] = "approve" },
        }.ToJsonString();
        var replayReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, replayReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(replayReply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_transition", replayReply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(emitted);

        // 4. Adversarial: non-whitelisted methods must be rejected with unknown_method before reaching backend
        var callsBefore = backend.Calls.Count;
        foreach (var badMethod in new[] { "bili.channel.reset_cooldown", "bili.channel.status", "bili.coin", "bili.dynamic.post" })
        {
            var badReq = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = 200,
                ["method"] = badMethod,
                ["params"] = new JsonObject(),
            }.ToJsonString();
            var badReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, badReq, TestContext.Current.CancellationToken))!)!.AsObject();
            Assert.False(badReply["ok"]!.GetValue<bool>());
            Assert.Equal("unknown_method", badReply["error"]!["code"]!.GetValue<string>());
        }
        Assert.Equal(callsBefore, backend.Calls.Count);
    }

    [Fact]
    public async Task Memory_staged_list_accepts_origin_and_platform_and_reject_supports_batch_while_approve_blocks_batch()
    {
        var backend = new FakeBridgeBackend
        {
            CoreHandler = (method, _) => method switch
            {
                "memory.staged.list" => new CoreWireCallResult(true, new JsonObject { ["total"] = 0, ["items"] = new JsonArray() }),
                "memory.staged.reject" => new CoreWireCallResult(true, new JsonObject { ["ok"] = true, ["rejected_count"] = 2 }),
                _ => new CoreWireCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());
        var ct = TestContext.Current.CancellationToken;

        var listReq = """{"v":1,"kind":"request","id":1,"method":"memory.staged.list","params":{"limit":50,"status":"pending","origin":"external_social","platform":"bilibili"}}""";
        var listReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, listReq, ct))!)!.AsObject();
        Assert.True(listReply["ok"]!.GetValue<bool>());

        var batchRejectReq = """{"v":1,"kind":"request","id":2,"method":"memory.staged.reject","params":{"ids":["STG-1","STG-2"],"reason":"批量清理低价值本地反思"}}""";
        var batchRejectReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, batchRejectReq, ct))!)!.AsObject();
        Assert.True(batchRejectReply["ok"]!.GetValue<bool>());
        Assert.Equal(2, batchRejectReply["result"]!["rejected_count"]!.GetValue<int>());

        var batchApproveReq = """{"v":1,"kind":"request","id":3,"method":"memory.staged.approve","params":{"ids":["STG-1","STG-2"]}}""";
        var batchApproveReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, batchApproveReq, ct))!)!.AsObject();
        Assert.False(batchApproveReply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", batchApproveReply["error"]!["code"]!.GetValue<string>());
    }

    [Fact]
    public void Bilibili_guard_methods_use_extended_35s_timeout_while_regular_methods_stay_12s()
    {
        Assert.Equal(TimeSpan.FromSeconds(35), ConsoleBridge.GetGuardRequestTimeout("bili.status"));
        Assert.Equal(TimeSpan.FromSeconds(35), ConsoleBridge.GetGuardRequestTimeout("bili.login.start"));
        Assert.Equal(TimeSpan.FromSeconds(35), ConsoleBridge.GetGuardRequestTimeout("bili.video.publish"));
        Assert.Equal(TimeSpan.FromSeconds(12), ConsoleBridge.GetGuardRequestTimeout("status"));
        Assert.Equal(TimeSpan.FromSeconds(12), ConsoleBridge.GetGuardRequestTimeout("mode.get"));
    }

    [Fact]
    public async Task Guard_timeout_returns_timeout_error_and_does_not_block_next_request()
    {
        var callCount = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) =>
            {
                callCount++;
                if (callCount == 1 && method == "bili.status")
                {
                    return new GuardPipeCallResult(false, null, "timeout", "Guard 请求超时");
                }

                return new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["logged_in"] = false,
                });
            },
        };

        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());
        var ct = TestContext.Current.CancellationToken;

        var firstReq = """{"v":1,"kind":"request","id":1,"method":"bili.status","params":{}}""";
        var firstReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, firstReq, ct))!)!.AsObject();
        Assert.False(firstReply["ok"]!.GetValue<bool>());
        Assert.Equal("timeout", firstReply["error"]!["code"]!.GetValue<string>());

        var secondReq = """{"v":1,"kind":"request","id":2,"method":"bili.status","params":{}}""";
        var secondReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, secondReq, ct))!)!.AsObject();
        Assert.True(secondReply["ok"]!.GetValue<bool>());
        Assert.False(secondReply["result"]!["logged_in"]!.GetValue<bool>());
    }
}
