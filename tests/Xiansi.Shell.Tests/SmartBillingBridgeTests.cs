using Xiansi.Shell.Bridge;

namespace Xiansi.Shell.Tests;

public sealed class SmartBillingBridgeTests
{
    [Fact]
    public void BridgeValidator_allows_models_balance_with_base_url_or_tier_only()
    {
        var byUrl = """
            {"v":1,"kind":"request","id":101,"method":"models.balance","params":{"protocol":"openai_compatible","base_url":"https://api.deepseek.com/v1","tier":"main","use_system_proxy":false}}
            """;
        Assert.True(BridgeValidator.TryValidate(byUrl, out var req1, out var err1), err1?.Message);
        Assert.Equal("models.balance", req1!.Method);

        var byTier = """
            {"v":1,"kind":"request","id":102,"method":"models.balance","params":{"tier":"main"}}
            """;
        Assert.True(BridgeValidator.TryValidate(byTier, out var req2, out var err2), err2?.Message);
        Assert.Equal("models.balance", req2!.Method);
    }

    [Theory]
    [InlineData("""{"v":1,"kind":"request","id":201,"method":"models.balance","params":{"protocol":"openai_compatible","base_url":"http://169.254.169.254/latest/meta-data"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":202,"method":"models.balance","params":{"protocol":"openai_compatible","base_url":"http://192.168.1.5/v1"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":203,"method":"models.balance","params":{"protocol":"openai_compatible","base_url":"file:///C:/secret.txt"}}""")]
    [InlineData("""{"v":1,"kind":"request","id":204,"method":"models.balance","params":{"protocol":"openai_compatible","base_url":"https://api.deepseek.com/v1","extra_field":true}}""")]
    [InlineData("""{"v":1,"kind":"request","id":205,"method":"models.balance","params":{}}""")]
    public void BridgeValidator_rejects_ssrf_and_invalid_models_balance_params(string rawJson)
    {
        Assert.False(BridgeValidator.TryValidate(rawJson, out _, out var err));
        Assert.Equal("invalid_params", err!.Code);
    }

    [Fact]
    public void BridgeValidator_validates_time_of_day_discount_in_models_set()
    {
        var valid = """
            {
              "v": 1, "kind": "request", "id": 301, "method": "models.set",
              "params": {
                "tier": "main",
                "config": {
                  "protocol": "openai_compatible",
                  "base_url": "https://api.deepseek.com/v1",
                  "model": "deepseek-chat",
                  "key": { "action": "keep" },
                  "price": { "input_per_mtok_cny": 2, "output_per_mtok_cny": 3 },
                  "use_system_proxy": false,
                  "time_of_day_discount": {
                    "enabled": true,
                    "off_peak_start_bjt": "00:30",
                    "off_peak_end_bjt": "08:30",
                    "off_peak_multiplier": 0.5,
                    "peak_multiplier": 1.0
                  }
                }
              }
            }
            """;
        Assert.True(BridgeValidator.TryValidate(valid, out _, out var okErr), okErr?.Message);

        var badTime = valid.Replace("\"00:30\"", "\"25:00\"");
        Assert.False(BridgeValidator.TryValidate(badTime, out _, out var err1));
        Assert.Equal("invalid_params", err1!.Code);

        var badMult = valid.Replace("0.5", "5.0");
        Assert.False(BridgeValidator.TryValidate(badMult, out _, out var err2));
        Assert.Equal("invalid_params", err2!.Code);
    }
}
