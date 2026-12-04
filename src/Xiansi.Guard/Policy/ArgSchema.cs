using System.Text.Json;
using System.Text.Json.Nodes;

namespace Xiansi.Guard.Policy;

public enum ArgType
{
    String,
    Integer,
    Boolean,
    StringArray,
    Number,
    IntOrStringArray,
}

/// <summary>单个参数的约束。</summary>
public sealed record ArgSpec(string Name, ArgType Type, bool Required = true)
{
    public int MinLength { get; init; }
    public int MaxLength { get; init; } = 1024;
    public long Min { get; init; } = long.MinValue;
    public long Max { get; init; } = long.MaxValue;
    public decimal MinDecimal { get; init; } = decimal.MinValue;
    public decimal MaxDecimal { get; init; } = decimal.MaxValue;
    public IReadOnlyList<string>? Enum { get; init; }
    public int MinItems { get; init; }
    public int MaxItems { get; init; } = 32;
    public string Description { get; init; } = "";
}

/// <summary>
/// 严格的参数 schema（执行流水线第 1 步）。不依赖 MCP SDK 的校验：必须是对象；不允许未声明的属性；
/// 必填项必须出现；类型严格匹配（不做字符串与数字的互转）；长度、范围、枚举、数组项数都有上限；字符串里不允许 NUL。
/// </summary>
public sealed class ArgSchema
{
    public const int MaxTotalBytes = 2 * 1024 * 1024;
    private readonly Dictionary<string, ArgSpec> _specs;

    public ArgSchema(params ArgSpec[] specs)
    {
        Specs = specs;
        _specs = specs.ToDictionary(s => s.Name, StringComparer.Ordinal);
    }

    public IReadOnlyList<ArgSpec> Specs { get; }

    /// <summary>成功返回 null；失败返回「代码: 说明」。</summary>
    public string? Validate(IReadOnlyDictionary<string, JsonElement>? args)
    {
        args ??= new Dictionary<string, JsonElement>();
        foreach (var key in args.Keys)
        {
            if (!_specs.ContainsKey(key))
            {
                return $"arg_unknown: {Clip(key)}";
            }
        }

        foreach (var spec in Specs)
        {
            if (!args.TryGetValue(spec.Name, out var v) || v.ValueKind == JsonValueKind.Null)
            {
                if (spec.Required)
                {
                    return $"arg_missing: {spec.Name}";
                }

                continue;
            }

            var err = CheckValue(spec, v);
            if (err != null)
            {
                return $"{err}: {spec.Name}";
            }
        }

        return null;
    }

    private static string? CheckValue(ArgSpec spec, JsonElement v)
    {
        switch (spec.Type)
        {
            case ArgType.String:
                return v.ValueKind != JsonValueKind.String ? "arg_type" : CheckString(spec, v.GetString()!);

            case ArgType.Integer:
                if (v.ValueKind != JsonValueKind.Number || !v.TryGetInt64(out var n))
                {
                    return "arg_type";
                }

                return n < spec.Min || n > spec.Max ? "arg_range" : null;

            case ArgType.Number:
                if (v.ValueKind != JsonValueKind.Number || !v.TryGetDecimal(out var d))
                {
                    return "arg_type";
                }

                return d < spec.MinDecimal || d > spec.MaxDecimal ? "arg_range" : null;

            case ArgType.Boolean:
                return v.ValueKind is JsonValueKind.True or JsonValueKind.False ? null : "arg_type";

            case ArgType.StringArray:
                if (v.ValueKind != JsonValueKind.Array)
                {
                    return "arg_type";
                }

                var count = v.GetArrayLength();
                if (count < spec.MinItems)
                {
                    return "arg_too_few_items";
                }

                if (count > spec.MaxItems)
                {
                    return "arg_too_many_items";
                }

                foreach (var item in v.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                    {
                        return "arg_type";
                    }

                    var e = CheckString(spec, item.GetString()!);
                    if (e != null)
                    {
                        return e;
                    }
                }

                return null;

            case ArgType.IntOrStringArray:
                if (v.ValueKind != JsonValueKind.Array)
                {
                    return "arg_type";
                }

                var mixedCount = v.GetArrayLength();
                if (mixedCount < spec.MinItems)
                {
                    return "arg_too_few_items";
                }

                if (mixedCount > spec.MaxItems)
                {
                    return "arg_too_many_items";
                }

                foreach (var item in v.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Number && item.TryGetInt64(out var num))
                    {
                        if (num < spec.Min || num > spec.Max)
                        {
                            return "arg_range";
                        }

                        continue;
                    }

                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var se = CheckString(spec, item.GetString()!);
                        if (se != null)
                        {
                            return se;
                        }

                        continue;
                    }

                    return "arg_type";
                }

                return null;

            default:
                return "arg_type";
        }
    }

    private static string? CheckString(ArgSpec spec, string s)
    {
        if (s.Length < spec.MinLength || s.Length > spec.MaxLength)
        {
            return "arg_length";
        }

        if (s.Contains('\0'))
        {
            return "arg_nul";
        }

        return spec.Enum != null && !spec.Enum.Contains(s, StringComparer.Ordinal) ? "arg_enum" : null;
    }

    /// <summary>生成给 MCP 客户端看的 JSON Schema（additionalProperties: false）。</summary>
    public JsonElement ToJsonSchema()
    {
        var props = new JsonObject();
        var required = new JsonArray();
        foreach (var s in Specs)
        {
            var p = new JsonObject();
            switch (s.Type)
            {
                case ArgType.String:
                    p["type"] = "string";
                    p["maxLength"] = s.MaxLength;
                    break;
                case ArgType.Integer:
                    p["type"] = "integer";
                    break;
                case ArgType.Number:
                    p["type"] = "number";
                    break;
                case ArgType.Boolean:
                    p["type"] = "boolean";
                    break;
                default:
                    p["type"] = "array";
                    p["items"] = new JsonObject { ["type"] = "string", ["maxLength"] = s.MaxLength };
                    p["maxItems"] = s.MaxItems;
                    break;
            }

            if (s.Enum != null)
            {
                p["enum"] = new JsonArray([.. s.Enum.Select(e => (JsonNode)e)]);
            }

            if (s.Description.Length > 0)
            {
                p["description"] = s.Description;
            }

            props[s.Name] = p;
            if (s.Required)
            {
                required.Add(s.Name);
            }
        }

        var schema = new JsonObject
        {
            ["type"] = "object",
            ["properties"] = props,
            ["required"] = required,
            ["additionalProperties"] = false,
        };
        return JsonSerializer.SerializeToElement(schema);
    }

    private static string Clip(string s) => s.Length <= 64 ? s : s[..64] + "…";
}
