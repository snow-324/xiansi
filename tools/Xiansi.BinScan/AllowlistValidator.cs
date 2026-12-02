using System.Text.Json;

namespace Xiansi.BinScan;

/// <summary>放行清单加载、校验与匹配器：禁止给闲思自身程序集放行，拒绝缺理由或含通配符的条目。</summary>
public sealed class AllowlistValidator
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private readonly List<AllowlistEntry> _entries;

    private AllowlistValidator(List<AllowlistEntry> entries) => _entries = entries;

    public IReadOnlyList<AllowlistEntry> Entries => _entries;

    public static AllowlistValidator Empty { get; } = new([]);

    public static AllowlistValidator LoadFromFile(string path)
    {
        if (!File.Exists(path))
        {
            throw new InvalidDataException($"放行清单文件不存在：{path}");
        }

        var json = File.ReadAllText(path);
        return LoadFromJson(json, path);
    }

    public static AllowlistValidator LoadFromJson(string json, string sourceName = "<inline>")
    {
        AllowlistFile? doc;
        try
        {
            doc = JsonSerializer.Deserialize<AllowlistFile>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"放行清单 JSON 解析失败（{sourceName}）：{ex.Message}", ex);
        }

        if (doc == null)
        {
            throw new InvalidDataException($"放行清单为空（{sourceName}）");
        }

        if (doc.Entries == null)
        {
            throw new InvalidDataException($"放行清单缺少 entries 数组（{sourceName}）");
        }

        var validated = new List<AllowlistEntry>(doc.Entries.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < doc.Entries.Count; i++)
        {
            var e = doc.Entries[i] ?? throw new InvalidDataException($"放行清单第 {i} 条为 null（{sourceName}）");
            var file = e.File?.Trim() ?? "";
            var api = e.Api?.Trim() ?? "";
            var kind = e.Kind?.Trim() ?? "";
            var reason = e.Reason?.Trim() ?? "";

            if (string.IsNullOrWhiteSpace(file))
            {
                throw new InvalidDataException($"放行清单第 {i} 条缺少 file 字段（{sourceName}）");
            }

            if (file.Contains('*') || file.Contains('?'))
            {
                throw new InvalidDataException($"放行清单第 {i} 条不允许使用通配符 file='{file}'（{sourceName}）");
            }

            if (ForbiddenApiCatalog.IsFirstPartyFile(file))
            {
                throw new InvalidDataException($"放行清单第 {i} 条禁止给闲思自身程序集加放行：file='{file}'（{sourceName}）");
            }

            if (string.IsNullOrWhiteSpace(api))
            {
                throw new InvalidDataException($"放行清单第 {i} 条（{file}）缺少 api 字段（{sourceName}）");
            }

            if (api.Contains('*') || api.Contains('?'))
            {
                throw new InvalidDataException($"放行清单第 {i} 条（{file}）不允许在 api 中使用通配符：api='{api}'（{sourceName}）");
            }

            if (string.IsNullOrWhiteSpace(kind) || !FindingKinds.AllAllowableKinds.Contains(kind))
            {
                throw new InvalidDataException($"放行清单第 {i} 条（{file} / {api}）的 kind 无效：'{kind}'（{sourceName}）");
            }

            if (string.IsNullOrWhiteSpace(reason))
            {
                throw new InvalidDataException($"放行清单第 {i} 条（{file} / {api} / {kind}）缺少具体理由 reason（{sourceName}）");
            }

            var norm = new AllowlistEntry
            {
                File = NormalizePathSeparators(file),
                Api = api,
                Kind = kind,
                Reason = reason,
            };

            var dedupKey = $"{norm.File}|{norm.Kind}|{norm.Api}";
            if (!seen.Add(dedupKey))
            {
                throw new InvalidDataException($"放行清单存在重复条目：{norm.File} / {norm.Kind} / {norm.Api}（{sourceName}）");
            }

            validated.Add(norm);
        }

        return new AllowlistValidator(validated);
    }

    public AllowlistEntry? Match(ScanFinding finding)
    {
        // 硬底线：闲思自身程序集永远不许放行，即使未来有代码绕过加载校验也不行
        if (finding.IsFirstParty || ForbiddenApiCatalog.IsFirstPartyFile(finding.FileName))
        {
            return null;
        }

        if (finding.Kind == FindingKinds.ScanError)
        {
            return null;
        }

        var relNorm = NormalizePathSeparators(finding.RelativePath);
        foreach (var entry in _entries)
        {
            if (!string.Equals(entry.Kind, finding.Kind, StringComparison.Ordinal))
            {
                continue;
            }

            if (!string.Equals(entry.Api, finding.Api, StringComparison.Ordinal))
            {
                continue;
            }

            // entry.File 若含路径分隔符，则按相对路径精确匹配；否则按文件名精确匹配
            var fileMatch = entry.File.Contains('/')
                ? string.Equals(entry.File, relNorm, StringComparison.OrdinalIgnoreCase)
                : string.Equals(entry.File, finding.FileName, StringComparison.OrdinalIgnoreCase);

            if (fileMatch)
            {
                return entry;
            }
        }

        return null;
    }

    private static string NormalizePathSeparators(string path) => path.Replace('\\', '/');
}
