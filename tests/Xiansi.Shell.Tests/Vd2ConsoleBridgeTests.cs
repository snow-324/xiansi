using System.Text.Json.Nodes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

/// <summary>
/// VD-2 控制台桥接扩展单测：覆盖 5 个虚拟桌面 Guard 控制与只读画中画方法（总数 51 → 56，Guard 29 → 34）、
/// 严格参数校验与多余字段拒收、以及向 Guard 审批管道的透传。
/// </summary>
public sealed class Vd2ConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Fact]
    public void Whitelist_contains_all_5_new_vd_guard_methods_with_exact_counts()
    {
        Assert.Equal(65, BridgeValidator.MethodNames.Count);
        Assert.Equal(38, BridgeValidator.GuardMethods.Count);

        foreach (var m in new[] { "vd.status", "vd.frame", "vd.pause", "vd.resume", "vd.stop" })
        {
            Assert.Contains(m, BridgeValidator.MethodNames);
            Assert.Contains(m, BridgeValidator.GuardMethods);
        }
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"vd.status","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"vd.resume","params":{"extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"vd.frame","params":{"max_width":319}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"vd.frame","params":{"max_width":1921}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"vd.frame","params":{"max_width":800.5}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"vd.frame","params":{"max_width":"800"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":7,"method":"vd.frame","params":{"max_width":800,"extra":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":8,"method":"vd.pause","params":{"reason":123}}""")]
    [InlineData("""{"v":1,"kind":"request","id":9,"method":"vd.pause","params":{"reason":"bad\nline"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":10,"method":"vd.pause","params":{"reason":"ok","extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":11,"method":"vd.stop","params":{"reason":123}}""")]
    [InlineData("""{"v":1,"kind":"request","id":12,"method":"vd.stop","params":{"reason":"bad\u0000null"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":13,"method":"vd.stop","params":{"unknown":true}}""")]
    public async Task Invalid_params_and_extra_fields_on_vd_methods_are_rejected(string raw)
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, raw, TestContext.Current.CancellationToken))!)!.AsObject();
        Assert.False(reply["ok"]!.GetValue<bool>());
        Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Vd_pause_and_stop_reject_reason_over_200_chars()
    {
        var backend = new FakeBridgeBackend();
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());
        var tooLong = new string('a', 201);

        foreach (var method in new[] { "vd.pause", "vd.stop" })
        {
            var req = new JsonObject
            {
                ["v"] = 1,
                ["kind"] = "request",
                ["id"] = method == "vd.pause" ? 1 : 2,
                ["method"] = method,
                ["params"] = new JsonObject { ["reason"] = tooLong },
            }.ToJsonString();

            var reply = JsonNode.Parse((await bridge.HandleMessageAsync(GoodOrigin, req, TestContext.Current.CancellationToken))!)!.AsObject();
            Assert.False(reply["ok"]!.GetValue<bool>());
            Assert.Equal("invalid_params", reply["error"]!["code"]!.GetValue<string>());
        }

        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task Valid_vd_methods_forward_to_guard_and_return_result()
    {
        var backend = new FakeBridgeBackend
        {
            GuardHandler = (method, _) => method switch
            {
                "vd.status" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["active"] = true,
                    ["paused"] = false,
                    ["session_id"] = "vd-1",
                    ["target_app"] = "notepad.exe",
                    ["window_title"] = "测试窗口",
                    ["last_snapshot_id"] = "snap-10",
                    ["frame_count"] = 10,
                    ["last_action"] = "invoke:btn_save",
                    ["updated_at"] = "2026-12-04T10:00:00Z",
                }),
                "vd.frame" => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["available"] = true,
                    ["session_id"] = "vd-1",
                    ["snapshot_id"] = "snap-10",
                    ["width"] = 1280,
                    ["height"] = 720,
                    ["sha256"] = "abcdef",
                    ["window_title"] = "测试窗口",
                    ["captured_at"] = "2026-12-04T10:00:00Z",
                }),
                _ => new GuardPipeCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["active"] = method != "vd.stop",
                    ["paused"] = method == "vd.pause",
                    ["session_id"] = method == "vd.stop" ? null : "vd-1",
                }),
            },
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var cases = new (int Id, string Method, JsonObject Params)[]
        {
            (1, "vd.status", new JsonObject()),
            (2, "vd.frame", new JsonObject { ["max_width"] = 1280 }),
            (3, "vd.frame", new JsonObject()),
            (4, "vd.pause", new JsonObject { ["reason"] = "人工检查画中画" }),
            (5, "vd.resume", new JsonObject()),
            (6, "vd.stop", new JsonObject { ["reason"] = new string('x', 200) }),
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
            Assert.True(reply["ok"]!.GetValue<bool>());
            Assert.Equal(method, backend.Calls[id - 1].Method);
        }

        Assert.Equal(6, backend.Calls.Count);
    }
}
