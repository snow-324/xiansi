using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests;

public sealed class GuardRelaxedJsonTests
{
    [Fact]
    public void ToolOutcome_ToJsonString_PreservesChineseAndPlusSign()
    {
        var outcome = ToolOutcome.Ok(new JsonObject
        {
            ["path"] = @"D:\Xiansi\playground\闲思运维手册.md",
            ["last_write_utc"] = "2026-12-06T05:23:00.0000000+00:00",
            ["note"] = "中文测试：不转义 +08:00",
        });

        var json = outcome.ToJsonString();
        Assert.Contains("闲思运维手册.md", json, StringComparison.Ordinal);
        Assert.Contains("+00:00", json, StringComparison.Ordinal);
        Assert.Contains("中文测试：不转义 +08:00", json, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\u95F2", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"\u002B", json, StringComparison.OrdinalIgnoreCase);

        // 仍为严格合法 JSON
        using var doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(@"D:\Xiansi\playground\闲思运维手册.md", doc.RootElement.GetProperty("path").GetString());
    }

    [Fact]
    public void GuardEngine_StatAndReadText_ChinesePath_NoUnicodeEscape_AuditIntact()
    {
        using var fx = new TempGuard();
        var zhFile = Path.Combine(fx.Playground, "闲思运维手册.md");
        File.WriteAllText(zhFile, "# 闲思手册\n内容正常 +08:00");

        var statOutcome = fx.Call("stat", ("path", zhFile));
        Assert.False(statOutcome.IsError);
        var statJson = statOutcome.ToJsonString();
        Assert.Contains("闲思运维手册.md", statJson, StringComparison.Ordinal);
        Assert.Contains("+00:00", statJson, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\u95F2", statJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"\u002B", statJson, StringComparison.OrdinalIgnoreCase);

        var readOutcome = fx.Call("read_text", ("path", zhFile));
        Assert.False(readOutcome.IsError);
        var readJson = readOutcome.ToJsonString();
        Assert.Contains("闲思手册", readJson, StringComparison.Ordinal);
        Assert.Contains("+08:00", readJson, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\u95F2", readJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"\u002B", readJson, StringComparison.OrdinalIgnoreCase);

        // 审计哈希链与完整性校验保持完好
        var verify = fx.Engine.Approve("integrity.verify", null);
        Assert.False(verify.IsError);
        Assert.Equal("ok", verify.Body["audit"]?.GetValue<string>());
    }
}
