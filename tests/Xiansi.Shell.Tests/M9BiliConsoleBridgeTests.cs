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
        Assert.Equal(74, BridgeValidator.MethodNames.Count);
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
}
