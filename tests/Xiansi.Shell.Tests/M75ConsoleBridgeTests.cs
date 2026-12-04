using System.IO;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

internal sealed class FakeElevatedConfirmLauncher : IElevatedConfirmLauncher
{
    public List<string> LaunchedActionIds { get; } = [];

    public Func<string, TimeSpan, ElevatedConfirmResult> Handler { get; set; } =
        (_, _) => new ElevatedConfirmResult(ElevatedConfirmStatus.Completed, ExitCode: 0);

    public Task<ElevatedConfirmResult> LaunchAndWaitAsync(string actionId, TimeSpan timeout, CancellationToken ct)
    {
        LaunchedActionIds.Add(actionId);
        return Task.FromResult(Handler(actionId, timeout));
    }
}

/// <summary>
/// M7-5 控制台桥接扩展单测：覆盖 5 个新白名单方法、严格 URL 校验、见证响应防泄露、
/// 无 UAC 替身提权确认闭环（成功重试 / 取消 / 超时 / 启动失败 / 防无限重试）与总览安全状态透传。
/// </summary>
public sealed class M75ConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Fact]
    public void Whitelist_contains_all_5_new_m75_guard_methods()
    {
        foreach (var m in new[] { "witness.get", "witness.set", "witness.test", "proxy.get", "proxy.set" })
        {
            Assert.Contains(m, BridgeValidator.MethodNames);
            Assert.Contains(m, BridgeValidator.GuardMethods);
        }
    }

    [Theory]
    [InlineData("http://api.day.app/push")]
    [InlineData("http://192.168.1.10:7897")]
    [InlineData("http://127.0.0.2:7897")]
    [InlineData("http://127.1:7897")]
    [InlineData("http://0x7f000001:7897")]
    [InlineData("https://user:pass@api.day.app/push")]
    [InlineData("https://api.day.app/push#secret")]
    [InlineData("ftp://api.day.app/push")]
    [InlineData("file:///C:/secret")]
    [InlineData("https://api.day.app/push\\evil")]
    public async Task Witness_and_proxy_set_reject_disallowed_urls_before_forwarding(string badUrl)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var wReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = "witness.set",
            ["params"] = new JsonObject
            {
                ["mode"] = "set",
                ["url"] = badUrl,
                ["method"] = "POST",
                ["body"] = "json",
            },
        }.ToJsonString();

        var wReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, wReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(wReply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", wReply["error"]!["code"]!.GetValue<string>());

        var pReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 2,
            ["method"] = "proxy.set",
            ["params"] = new JsonObject
            {
                ["mode"] = "set",
                ["proxy_url"] = badUrl,
            },
        }.ToJsonString();

        var pReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, pReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(pReply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", pReply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Theory]
    [InlineData("https://api.day.app/token123/")]
    [InlineData("http://127.0.0.1:7897")]
    [InlineData("http://[::1]:7897")]
    [InlineData("http://localhost:7897")]
    public async Task Witness_and_proxy_set_accept_valid_https_and_strict_loopback_urls(string goodUrl)
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => new GuardPipeCallResult(true, new JsonObject
            {
                ["ok"] = true,
                ["configured"] = true,
                ["host"] = "example",
                ["url"] = "https://should-be-stripped.example/secret-token",
                ["proxy_url"] = goodUrl,
            }),
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var wReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 1,
            ["method"] = "witness.set",
            ["params"] = new JsonObject
            {
                ["mode"] = "set",
                ["url"] = goodUrl,
                ["method"] = "POST",
                ["body"] = "json",
            },
        }.ToJsonString();

        var wReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, wReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(wReply["ok"]!.GetValue<bool>());
        // 防御性剥离：witness.set 响应绝不回显 url 字段
        Assert.Null(wReply["result"]!["url"]);

        var pReq = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 2,
            ["method"] = "proxy.set",
            ["params"] = new JsonObject
            {
                ["mode"] = "set",
                ["proxy_url"] = goodUrl,
            },
        }.ToJsonString();

        var pReply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, pReq, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.True(pReply["ok"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"witness.set","params":{"mode":"off","url":"https://api.day.app/x"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"proxy.set","params":{"mode":"off","proxy_url":"http://127.0.0.1:7897"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"witness.get","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"witness.test","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"proxy.get","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"witness.set","params":{"mode":"set","url":"https://api.day.app/x","unknown":true}}""")]
    public async Task Extra_fields_on_witness_and_proxy_methods_are_rejected(string raw)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Requires_elevation_launches_fake_confirm_and_retries_once_with_action_id()
    {
        const string actionId = "A0123456789abcdef01234567";
        var callCount = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, args) =>
            {
                if (method != "mode.set")
                {
                    return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
                }

                callCount++;
                if (args?["action_id"]?.GetValue<string>() == actionId)
                {
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = true,
                        ["mode"] = "FullAccess",
                        ["warnings"] = new JsonArray("remote_witness_not_configured"),
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = false,
                    ["code"] = "requires_elevation",
                    ["action_id"] = actionId,
                    ["expires_at"] = "2026-12-03T12:02:00.0000000Z",
                });
            },
        };
        var launcher = new FakeElevatedConfirmLauncher();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: launcher);

        var req = """{"v":1,"kind":"request","id":10,"method":"mode.set","params":{"mode":"full_access","hours":2}}""";
        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();

        Assert.True(reply["ok"]!.GetValue<bool>());
        Assert.Equal("FullAccess", reply["result"]!["mode"]!.GetValue<string>());
        Assert.Equal("remote_witness_not_configured", reply["result"]!["warnings"]![0]!.GetValue<string>());
        Assert.Equal([actionId], launcher.LaunchedActionIds);
        Assert.Equal(2, callCount);
    }

    [Theory]
    [InlineData(ElevatedConfirmStatus.Cancelled, "elevation_cancelled")]
    [InlineData(ElevatedConfirmStatus.TimedOut, "elevation_timeout")]
    [InlineData(ElevatedConfirmStatus.LaunchFailed, "elevation_failed")]
    public async Task Requires_elevation_non_completed_outcomes_return_clear_error_without_retry(
        ElevatedConfirmStatus status,
        string expectedCode)
    {
        const string actionId = "A9999999999abcdef01234567";
        var guardCalls = 0;
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) =>
            {
                if (method == "integrity.accept")
                {
                    guardCalls++;
                    return new GuardPipeCallResult(true, new JsonObject
                    {
                        ["ok"] = false,
                        ["code"] = "requires_elevation",
                        ["action_id"] = actionId,
                    });
                }

                return new GuardPipeCallResult(true, new JsonObject { ["ok"] = true });
            },
        };
        var launcher = new FakeElevatedConfirmLauncher
        {
            Handler = (_, _) => new ElevatedConfirmResult(status, ExitCode: 1),
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: launcher);

        var req = """{"v":1,"kind":"request","id":11,"method":"integrity.accept","params":{}}""";
        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();

        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal(expectedCode, reply["error"]!["code"]!.GetValue<string>());
        Assert.False(string.IsNullOrWhiteSpace(reply["error"]!["message"]?.GetValue<string>()));
        Assert.Equal([actionId], launcher.LaunchedActionIds);
        Assert.Equal(1, guardCalls);
    }

    [Fact]
    public async Task Overview_forwards_m7_security_witness_uac_proxy_and_service_alert_fields()
    {
        var backend = new FakeBridgeBackend
        {
            View = new ShellView(TrayState.Sleeping, false, null, null, true, null)
            {
                ActivityMode = "full_autonomous",
                CoreConnected = true,
                GuardServiceAlert = "Guard 服务（XiansiGuard）已停止",
            },
            GuardHandler = (method, _) => method switch
            {
                "status" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["reviewer_configured"] = true,
                    ["pre_quarantine"] = true,
                    ["audit_head"] = new JsonObject { ["seq"] = 42, ["short_hash"] = "0123456789abcdef" },
                    ["witness"] = new JsonObject
                    {
                        ["event_log"] = "ok",
                        ["forged_detected"] = true,
                        ["remote"] = "not_configured",
                        ["remote_last_ok_at"] = null,
                        ["pending_count"] = 0,
                    },
                    ["full_access_witness_gap"] = true,
                    ["uac_baseline"] = new JsonObject
                    {
                        ["compliant"] = false,
                        ["enable_lua"] = 1,
                        ["consent_prompt_behavior_admin"] = 5,
                        ["prompt_on_secure_desktop"] = 0,
                        ["error"] = null,
                    },
                    ["outbound_proxy"] = new JsonObject
                    {
                        ["configured"] = true,
                        ["proxy_url"] = "http://127.0.0.1:7897",
                    },
                }),
                "mode.get" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["mode"] = "FullAccess",
                    ["expires_at"] = "2026-12-03T15:00:00Z",
                    ["emergency_stopped"] = false,
                    ["integrity_locked"] = false,
                    ["lock_reason"] = null,
                }),
                "cards.list" => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true, ["cards"] = new JsonArray() }),
                "alerts.list" => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true, ["alerts"] = new JsonArray() }),
                _ => new GuardPipeCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var ov = await bridge.BuildOverviewAsync(TestContext.Current.CancellationToken);
        Assert.Equal(42, ov["audit_head"]!["seq"]!.GetValue<int>());
        Assert.Equal("0123456789abcdef", ov["audit_head"]!["short_hash"]!.GetValue<string>());
        Assert.True(ov["witness"]!["forged_detected"]!.GetValue<bool>());
        Assert.True(ov["full_access_witness_gap"]!.GetValue<bool>());
        Assert.False(ov["uac_baseline"]!["compliant"]!.GetValue<bool>());
        Assert.Equal("http://127.0.0.1:7897", ov["outbound_proxy"]!["proxy_url"]!.GetValue<string>());
        Assert.Equal("Guard 服务（XiansiGuard）已停止", ov["guard_service_alert"]!.GetValue<string>());
    }

    [Fact]
    public async Task ShellHost_updates_and_clears_guard_service_alert_from_wire_status()
    {
        var inputLines =
            Wire.Line(Wire.Status, ("guard_mode", "service"), ("guard_service_alert", "Guard 服务（XiansiGuard）未运行")) + "\n" +
            Wire.Line(Wire.Status, ("guard_mode", "service"), ("guard_service_alert", null)) + "\n" +
            Wire.Line(Wire.Shutdown) + "\n";

        using var stdin = new MemoryStream(Encoding.UTF8.GetBytes(inputLines));
        using var stdout = new MemoryStream();
        var seenAlerts = new List<string?>();
        var host = new ShellHost(stdin, stdout, new RealRelauncher(), _ => { });
        host.ViewChanged += v => seenAlerts.Add(v.GuardServiceAlert);

        var code = await host.RunAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, code);
        Assert.Contains("Guard 服务（XiansiGuard）未运行", seenAlerts);
        Assert.Null(host.View.GuardServiceAlert);
    }
}
