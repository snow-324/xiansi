using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spike.Client;

internal sealed record CheckRecord(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("expected")] string Expected,
    [property: JsonPropertyName("actual")] string Actual,
    [property: JsonPropertyName("pass")] bool? Pass,
    [property: JsonPropertyName("detail")] string Detail);

internal sealed record CheckSuiteFile(
    [property: JsonPropertyName("suite")] string Suite,
    [property: JsonPropertyName("generatedAtUtc")] string GeneratedAtUtc,
    [property: JsonPropertyName("machineName")] string MachineName,
    [property: JsonPropertyName("osVersion")] string OsVersion,
    [property: JsonPropertyName("userSid")] string UserSid,
    [property: JsonPropertyName("items")] List<CheckRecord> Items);

internal static class ResultWriter
{
    private static readonly JsonSerializerOptions PrettyJson = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static void SaveAndSummarize(
        string resultsDir,
        string jsonFileName,
        string suiteName,
        string userSid,
        List<CheckRecord> items,
        bool mergeWithExistingSummary = false)
    {
        Directory.CreateDirectory(resultsDir);
        var suite = new CheckSuiteFile(
            Suite: suiteName,
            GeneratedAtUtc: DateTimeOffset.UtcNow.ToString("O"),
            MachineName: Environment.MachineName,
            OsVersion: Environment.OSVersion.VersionString,
            UserSid: userSid,
            Items: items);

        var jsonPath = Path.Combine(resultsDir, jsonFileName);
        File.WriteAllText(jsonPath, JsonSerializer.Serialize(suite, PrettyJson), new UTF8Encoding(false));

        // 生成汇总 summary.md（正式模式下自动合并 checks.json 与 confirm-checks.json）
        var merged = new List<CheckRecord>();
        if (mergeWithExistingSummary)
        {
            var mainPath = Path.Combine(resultsDir, "checks.json");
            var confirmPath = Path.Combine(resultsDir, "confirm-checks.json");
            TryLoadItems(mainPath, merged);
            TryLoadItems(confirmPath, merged);
        }
        else
        {
            merged.AddRange(items);
        }

        WriteSummaryMarkdown(resultsDir, suiteName, merged);
    }

    private static void TryLoadItems(string path, List<CheckRecord> dest)
    {
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            var doc = JsonSerializer.Deserialize<CheckSuiteFile>(File.ReadAllText(path, Encoding.UTF8));
            if (doc?.Items != null)
            {
                dest.AddRange(doc.Items);
            }
        }
        catch
        {
        }
    }

    private static void WriteSummaryMarkdown(string resultsDir, string suiteName, List<CheckRecord> items)
    {
        var passCount = items.Count(x => x.Pass == true);
        var failCount = items.Count(x => x.Pass == false);
        var nullCount = items.Count(x => x.Pass == null);

        var sb = new StringBuilder();
        sb.AppendLine($"# M7-0 Guard 服务化实测汇总（{suiteName}）");
        sb.AppendLine();
        sb.AppendLine($"- 生成时间（UTC）：`{DateTimeOffset.UtcNow:O}`");
        sb.AppendLine($"- 操作系统：`{Environment.OSVersion.VersionString}`");
        sb.AppendLine($"- 统计：共 **{items.Count}** 项 — 通过 **{passCount}**，失败 **{failCount}**，仅记录/未判定 **{nullCount}**");
        sb.AppendLine();
        sb.AppendLine("| 编号 | 实测项 | 预期 | 实际 | 判定 |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var item in items)
        {
            var status = item.Pass switch
            {
                true => "通过",
                false => "**失败**",
                null => "仅记录",
            };
            sb.AppendLine($"| {Esc(item.Id)} | {Esc(item.Name)} | {Esc(item.Expected)} | {Esc(item.Actual)} | {status} |");
        }

        sb.AppendLine();
        sb.AppendLine("## 逐项详情");
        sb.AppendLine();
        foreach (var item in items)
        {
            var status = item.Pass switch
            {
                true => "PASS",
                false => "FAIL",
                null => "INFO/NULL",
            };
            sb.AppendLine($"### {item.Id} {item.Name} [{status}]");
            sb.AppendLine($"- **预期**：{item.Expected}");
            sb.AppendLine($"- **实际**：{item.Actual}");
            sb.AppendLine($"- **详情**：{item.Detail}");
            sb.AppendLine();
        }

        File.WriteAllText(Path.Combine(resultsDir, "summary.md"), sb.ToString(), new UTF8Encoding(false));
    }

    private static string Esc(string text) =>
        (text ?? string.Empty).Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
}
