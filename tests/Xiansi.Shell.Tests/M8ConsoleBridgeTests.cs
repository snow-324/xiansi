using System.Text.Json.Nodes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

/// <summary>
/// M8-3 控制台桥接扩展单测：覆盖 9 个 M8 方法（总数 56 → 65，Guard 34 → 38）、
/// 严格参数校验与参数注入/越界/多余字段拒收、无 UAC 替身提权确认闭环、密钥防泄漏与正常转发。
/// </summary>
public sealed class M8ConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Fact]
    public void Whitelist_contains_all_9_m8_methods_with_exact_counts()
    {
        Assert.Equal(76, BridgeValidator.MethodNames.Count);
        Assert.Equal(41, BridgeValidator.GuardMethods.Count);

        foreach (var g in new[] { "audit.list", "rules.list", "rules.set_enabled", "rules.delete" })
        {
            Assert.Contains(g, BridgeValidator.MethodNames);
            Assert.Contains(g, BridgeValidator.GuardMethods);
        }

        foreach (var c in new[] { "memory.list", "memory.history", "memory.rollback", "games.list", "games.set" })
        {
            Assert.Contains(c, BridgeValidator.MethodNames);
            Assert.DoesNotContain(c, BridgeValidator.GuardMethods);
        }
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"audit.list","params":{"limit":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"audit.list","params":{"limit":201}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"audit.list","params":{"limit":10.5}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"audit.list","params":{"offset":-1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"audit.list","params":{"action":""}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"audit.list","params":{"action":"bad\nact"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"audit.list","params":{"outcome":"bad\u0000"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"audit.list","params":{"since":"not-a-date"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"audit.list","params":{"since":"2026-12-04"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"audit.list","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"rules.list","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":12,"method":"rules.set_enabled","params":{"enabled":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":13,"method":"rules.set_enabled","params":{"rule_id":"R-1"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":14,"method":"rules.set_enabled","params":{"rule_id":"R-1","enabled":"true"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":15,"method":"rules.set_enabled","params":{"rule_id":"R-1\n","enabled":false}}""")]
    [InlineData("""{"v":1,"kind":"request","id":16,"method":"rules.set_enabled","params":{"rule_id":"R-1","enabled":true,"action_id":"bad id!"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":17,"method":"rules.set_enabled","params":{"rule_id":"R-1","enabled":true,"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":18,"method":"rules.delete","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":19,"method":"rules.delete","params":{"rule_id":"   "}}""")]
    [InlineData("""{"v":1,"kind":"request","id":20,"method":"rules.delete","params":{"rule_id":"R-1","extra":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":21,"method":"memory.list","params":{"layer":"unknown"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":22,"method":"memory.list","params":{"tainted":"yes"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":23,"method":"memory.list","params":{"query":"bad\nquery"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":24,"method":"memory.list","params":{"limit":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":25,"method":"memory.list","params":{"limit":201}}""")]
    [InlineData("""{"v":1,"kind":"request","id":26,"method":"memory.list","params":{"offset":-1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":27,"method":"memory.list","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":28,"method":"memory.history","params":{"limit":0}}""")]
    [InlineData("""{"v":1,"kind":"request","id":29,"method":"memory.history","params":{"limit":51}}""")]
    [InlineData("""{"v":1,"kind":"request","id":30,"method":"memory.history","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":31,"method":"memory.rollback","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":32,"method":"memory.rollback","params":{"commit":"123456"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":33,"method":"memory.rollback","params":{"commit":"12345678901234567890123456789012345678901"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":34,"method":"memory.rollback","params":{"commit":"zzzzzzz"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":35,"method":"memory.rollback","params":{"commit":"abcdef1; rm -rf /"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":36,"method":"memory.rollback","params":{"commit":"abcdef1","reason":"bad\nline"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":37,"method":"memory.rollback","params":{"commit":"abcdef1","extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":38,"method":"games.list","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":39,"method":"games.set","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":40,"method":"games.set","params":{"custom_processes":"game.exe"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":41,"method":"games.set","params":{"custom_processes":["game.bat"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":42,"method":"games.set","params":{"custom_processes":["C:\\Games\\game.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":43,"method":"games.set","params":{"custom_processes":["../game.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":44,"method":"games.set","params":{"custom_processes":["game*.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":45,"method":"games.set","params":{"custom_processes":["game?.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":46,"method":"games.set","params":{"custom_processes":["explorer.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":47,"method":"games.set","params":{"custom_processes":["SVCHOST.EXE"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":48,"method":"games.set","params":{"custom_processes":["lsass.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":49,"method":"games.set","params":{"custom_processes":["Xiansi.Guard.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":50,"method":"games.set","params":{"custom_processes":[".exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":51,"method":"games.set","params":{"custom_processes":["a..b.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":52,"method":"games.set","params":{"custom_processes":["my game.exe"]}}""")]
    [InlineData("""{"v":1,"kind":"request","id":53,"method":"games.set","params":{"custom_processes":["game.exe"],"extra":1}}""")]
    public async Task Invalid_params_injection_and_extra_fields_on_m8_methods_are_rejected(string raw)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Overlong_texts_and_overlong_game_lists_are_rejected()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var tooLongQuery = new string('a', 201);
        var tooLongRuleId = new string('r', 129);
        var tooManyGames = new JsonArray();
        for (var i = 0; i < 101; i++)
        {
            tooManyGames.Add($"game_{i}.exe");
        }

        var cases = new (int Id, string Method, JsonObject Params)[]
        {
            (1, "memory.list", new JsonObject { ["query"] = tooLongQuery }),
            (2, "memory.rollback", new JsonObject { ["commit"] = "abcdef1", ["reason"] = tooLongQuery }),
            (3, "rules.set_enabled", new JsonObject { ["rule_id"] = tooLongRuleId, ["enabled"] = false }),
            (4, "rules.delete", new JsonObject { ["rule_id"] = tooLongRuleId }),
            (5, "games.set", new JsonObject { ["custom_processes"] = tooManyGames }),
        };

        foreach (var (id, method, p) in cases)
        {
            var req = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = id,
                ["method"] = method,
                ["params"] = p,
            }.ToJsonString();

            var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
            Assert.False(reply["ok"]!.GetValue<bool>());
            Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        }

        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Valid_m8_methods_forward_to_guard_and_core_and_strip_secret_fields()
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method switch
            {
                "audit.list" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["total"] = 1,
                    ["chain_head_seq"] = 42,
                    ["chain_head_hash"] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    ["chain_intact"] = true,
                    ["api_key"] = "sk-should-be-stripped",
                    ["items"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["seq"] = 42,
                            ["timestamp"] = "2026-12-04T10:00:00Z",
                            ["actor"] = "shell",
                            ["action"] = "rule_enabled_changed",
                            ["outcome"] = "ok",
                            ["detail_summary"] = "ok",
                            ["entry_hash"] = "abcdef1234567890",
                            ["secret"] = "leak-guard",
                        },
                    },
                }),
                "rules.list" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["items"] = new JsonArray(),
                }),
                "rules.set_enabled" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["rule_id"] = "R-01",
                    ["enabled"] = false,
                    ["updated_at"] = "2026-12-04T10:05:00Z",
                }),
                "rules.delete" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["rule_id"] = "R-01",
                    ["deleted"] = true,
                    ["updated_at"] = "2026-12-04T10:06:00Z",
                }),
                _ => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
            },
            CoreHandler = (method, _) => method switch
            {
                "memory.list" => new CoreWireCallResult(true, new JsonObject
                {
                    ["total"] = 1,
                    ["token"] = "tok-should-strip",
                    ["items"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["id"] = "M-1",
                            ["layer"] = "core",
                            ["title"] = "工作偏好",
                            ["preview"] = "用中文沟通",
                            ["source"] = "user",
                            ["tainted"] = false,
                            ["updated_at"] = "2026-12-04T09:00:00Z",
                            ["api_key"] = "sk-leak-core",
                        },
                    },
                }),
                "memory.history" => new CoreWireCallResult(true, new JsonObject
                {
                    ["current_commit"] = "a1b2c3d",
                    ["items"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["commit"] = "a1b2c3d",
                            ["timestamp"] = "2026-12-04T09:00:00Z",
                            ["message"] = "chore: update core memory",
                            ["files_changed"] = 1,
                        },
                    },
                }),
                "memory.rollback" => new CoreWireCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["rolled_back_to"] = "a1b2c3d",
                    ["new_commit"] = "f9e8d7c",
                    ["updated_at"] = "2026-12-04T10:10:00Z",
                }),
                "games.list" => new CoreWireCallResult(true, new JsonObject
                {
                    ["builtin_count"] = 24,
                    ["custom_processes"] = new JsonArray("MyIndieGame.exe"),
                    ["active_game"] = null,
                    ["updated_at"] = "2026-12-04T10:00:00Z",
                }),
                "games.set" => new CoreWireCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["custom_processes"] = new JsonArray("MyIndieGame.exe", "HollowKnight.exe"),
                    ["updated_at"] = "2026-12-04T10:12:00Z",
                }),
                _ => new CoreWireCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };

        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var cases = new (int Id, string Method, string ExpectedTarget, JsonObject Params)[]
        {
            (1, "audit.list", "guard", new JsonObject { ["limit"] = 50, ["offset"] = 0, ["action"] = "rule_enabled_changed", ["outcome"] = "ok", ["since"] = "2026-12-04T00:00:00Z" }),
            (2, "rules.list", "guard", new JsonObject()),
            (3, "rules.set_enabled", "guard", new JsonObject { ["rule_id"] = "R-01", ["enabled"] = false }),
            (4, "rules.delete", "guard", new JsonObject { ["rule_id"] = "R-01" }),
            (5, "memory.list", "core", new JsonObject { ["layer"] = "core", ["tainted"] = false, ["query"] = "偏好", ["limit"] = 50, ["offset"] = 0 }),
            (6, "memory.history", "core", new JsonObject { ["limit"] = 20 }),
            (7, "memory.rollback", "core", new JsonObject { ["commit"] = "a1b2c3d", ["reason"] = "恢复误写入" }),
            (8, "games.list", "core", new JsonObject()),
            (9, "games.set", "core", new JsonObject { ["custom_processes"] = new JsonArray("MyIndieGame.exe", "HollowKnight.exe") }),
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
            Assert.DoesNotContain("sk-should-be-stripped", rawReply, StringComparison.Ordinal);
            Assert.DoesNotContain("leak-guard", rawReply, StringComparison.Ordinal);
            Assert.DoesNotContain("sk-leak-core", rawReply, StringComparison.Ordinal);
            Assert.DoesNotContain("tok-should-strip", rawReply, StringComparison.Ordinal);

            var reply = JsonNode.Parse(rawReply!)!.AsObject();
            Assert.True(reply["ok"]!.GetValue<bool>());
            Assert.Equal(target, backend.Calls[id - 1].Kind);
            Assert.Equal(method, backend.Calls[id - 1].Method);
        }

        Assert.Equal(9, backend.Calls.Count);
    }

    [Fact]
    public async Task Rules_mutations_support_elevated_confirmation_retry_without_uac()
    {
        var attempts = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, args) =>
            {
                attempts++;
                if (args == null || !args.ContainsKey("action_id"))
                {
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = false,
                        ["code"] = "elevation_required",
                        ["action_id"] = "act_rule_01",
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["rule_id"] = "R-01",
                    ["deleted"] = true,
                    ["updated_at"] = "2026-12-04T10:15:00Z",
                });
            },
        };

        var launcher = new FakeElevatedConfirmLauncher();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: launcher);

        var req = """{"v":1,"kind":"request","id":1,"method":"rules.delete","params":{"rule_id":"R-01"}}""";
        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();

        Assert.True(reply["ok"]!.GetValue<bool>());
        Assert.Equal(2, attempts);
        Assert.Single(launcher.LaunchedActionIds);
        Assert.Equal("act_rule_01", launcher.LaunchedActionIds[0]);
    }
}
