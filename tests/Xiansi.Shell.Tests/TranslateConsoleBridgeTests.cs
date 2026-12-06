using System.Text.Json.Nodes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

/// <summary>
/// <c>translate.text</c> 桥接白名单、参数严格校验（拒绝多余字段/空串/超长/不支持语言）与 Core 转发测试。
/// </summary>
public sealed class TranslateConsoleBridgeTests
{
    private const string GoodOrigin = "https://console.xiansi.example/index.html";

    [Fact]
    public void Whitelist_contains_translate_text_as_readonly_core_method()
    {
        Assert.Contains("translate.text", BridgeValidator.MethodNames);
        Assert.DoesNotContain("translate.text", BridgeValidator.GuardMethods);
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":1,"method":"translate.text","params":{}}""")]
    [InlineData("""{"v":1,"kind":"request","id":2,"method":"translate.text","params":{"text":""}}""")]
    [InlineData("""{"v":1,"kind":"request","id":3,"method":"translate.text","params":{"text":"   "}}""")]
    [InlineData("""{"v":1,"kind":"request","id":4,"method":"translate.text","params":{"text":"hello","extra":1}}""")]
    [InlineData("""{"v":1,"kind":"request","id":5,"method":"translate.text","params":{"text":"hello","target_lang":"en"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":6,"method":"translate.text","params":{"text":"hello","target_lang":123}}""")]
    public void Invalid_translate_text_params_are_rejected(string rawJson)
    {
        var ok = BridgeValidator.TryValidate(rawJson, out _, out var err);
        Assert.False(ok);
        Assert.NotNull(err);
        Assert.Equal("invalid_params", err!.Code);
    }

    [Fact]
    public void Over_8000_chars_text_is_rejected()
    {
        var tooLong = new string('a', 8001);
        var json = new JsonObject
        {
            ["v"] = 1,
            ["kind"] = "request",
            ["id"] = 10,
            ["method"] = "translate.text",
            ["params"] = new JsonObject { ["text"] = tooLong },
        }.ToJsonString();

        var ok = BridgeValidator.TryValidate(json, out _, out var err);
        Assert.False(ok);
        Assert.Equal("invalid_params", err!.Code);
    }

    [Fact]
    public async Task Valid_translate_text_forwards_to_core_and_returns_result()
    {
        var backend = new FakeBridgeBackend
        {
            CoreHandler = (method, _) => method switch
            {
                "translate.text" => new CoreWireCallResult(true, new JsonObject
                {
                    ["ok"] = true,
                    ["translated"] = "第一步：检查文件。",
                    ["target_lang"] = "zh-CN",
                    ["fallback"] = false,
                }),
                _ => new CoreWireCallResult(true, new JsonObject { ["ok"] = true }),
            },
        };
        using var bridge = new ConsoleBridge(backend, elevatedConfirmLauncher: new FakeElevatedConfirmLauncher());

        var reqJson = """{"v":1,"kind":"request","id":101,"method":"translate.text","params":{"text":"Step 1: check files.","target_lang":"zh-CN"}}""";
        var respRaw = await bridge.HandleMessageAsync(GoodOrigin, reqJson, TestContext.Current.CancellationToken);
        Assert.NotNull(respRaw);

        var resp = JsonNode.Parse(respRaw!)!.AsObject();
        Assert.True(resp["ok"]!.GetValue<bool>());
        Assert.Equal("第一步：检查文件。", resp["result"]!["translated"]!.GetValue<string>());
        Assert.Contains(backend.Calls, c => c.Kind == "core" && c.Method == "translate.text");
    }
}
