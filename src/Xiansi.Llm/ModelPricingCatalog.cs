using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Xiansi.Llm;

/// <summary>
/// 模型单价建议（单位：人民币元 / 百万 token）。
/// <para><see cref="Source"/> 取值：<c>"gateway"</c>（网关 /models 响应自带）或 <c>"builtin"</c>（内置官方参考价）。</para>
/// </summary>
public sealed record ModelPricingSuggestion(
    decimal InputPerMtokCny,
    decimal OutputPerMtokCny,
    decimal? CachedInputPerMtokCny,
    decimal? ReasoningOutputPerMtokCny,
    string Source)
{
    public JsonObject ToJson() => new()
    {
        ["input_per_mtok_cny"] = InputPerMtokCny,
        ["output_per_mtok_cny"] = OutputPerMtokCny,
        ["cached_input_per_mtok_cny"] = CachedInputPerMtokCny,
        ["reasoning_output_per_mtok_cny"] = ReasoningOutputPerMtokCny,
        ["source"] = Source,
    };
}

/// <summary>
/// 模型单价解析与内置参考价目表：
/// 1) 优先解析 OpenRouter / NewAPI / OneAPI 等兼容网关在 <c>/v1/models</c> 中返回的 <c>pricing</c> 字段并折算为 CNY / 百万 token；
/// 2) 网关未返回时，按常见官方模型参考价目表（DeepSeek / Gemini / OpenAI / Claude 等）回退匹配。
/// </summary>
public static class ModelPricingCatalog
{
    public const string SourceGateway = "gateway";
    public const string SourceBuiltin = "builtin";

    /// <summary>默认 USD → CNY 折算汇率（仅用于参考价与网关 USD 实费折算）。</summary>
    public const decimal DefaultUsdToCnyRate = 7.25m;

    private const decimal MaxAllowedPricePerMtokCny = 100_000m;

    private sealed record BuiltinPriceEntry(
        string Prefix,
        decimal InputPerMtokCny,
        decimal OutputPerMtokCny,
        decimal? CachedInputPerMtokCny,
        decimal? ReasoningOutputPerMtokCny);

    // 按前缀从长到短排列，避免短前缀（如 gemini-2.5-flash）误吞更具体变体（如 gemini-2.5-flash-lite）。
    // 单价单位均为：人民币元 / 百万 token（仅供一键回填参考，用户可随时手动覆盖）。
    private static readonly BuiltinPriceEntry[] BuiltinEntries =
    [
        // DeepSeek 官方系列（人民币定价）
        new("deepseek-reasoner", 2.0m, 3.0m, 0.2m, 3.0m),
        new("deepseek-chat", 2.0m, 3.0m, 0.2m, null),
        new("deepseek-r1", 4.0m, 16.0m, 1.0m, 16.0m),
        new("deepseek-v3", 2.0m, 8.0m, 0.5m, null),

        // Google Gemini 系列（按官方 USD 单价 × 7.25 折算）
        new("gemini-3.1-pro", 14.5m, 87.0m, 3.63m, 87.0m),
        new("gemini-3-pro", 14.5m, 87.0m, 3.63m, 87.0m),
        new("gemini-3-flash", 3.63m, 21.75m, 0.91m, 21.75m),
        new("gemini-2.5-flash-lite", 0.73m, 2.9m, 0.18m, 2.9m),
        new("gemini-2.5-flash", 2.18m, 18.13m, 0.54m, 18.13m),
        new("gemini-2.5-pro", 9.06m, 72.5m, 2.27m, 72.5m),
        new("gemini-2.0-flash-lite", 0.54m, 2.18m, null, null),
        new("gemini-2.0-flash", 0.73m, 2.9m, 0.18m, null),

        // OpenAI 系列
        new("gpt-4.1-nano", 0.73m, 2.9m, 0.18m, null),
        new("gpt-4.1-mini", 2.9m, 11.6m, 0.73m, null),
        new("gpt-4.1", 14.5m, 58.0m, 3.63m, null),
        new("gpt-4o-mini", 1.09m, 4.35m, 0.54m, null),
        new("gpt-4o", 18.13m, 72.5m, 9.06m, null),
        new("o4-mini", 7.98m, 31.9m, 2.0m, 31.9m),
        new("o3-mini", 7.98m, 31.9m, 2.0m, 31.9m),

        // Anthropic Claude 系列
        new("claude-sonnet-4", 21.75m, 108.75m, 2.18m, 108.75m),
        new("claude-3-5-sonnet", 21.75m, 108.75m, 2.18m, null),
        new("claude-opus-4", 108.75m, 543.75m, 10.88m, 543.75m),
        new("claude-haiku-4", 7.25m, 36.25m, 0.73m, null),
        new("claude-haiku-3-5", 5.8m, 29.0m, 0.58m, null),
        new("claude-3-5-haiku", 5.8m, 29.0m, 0.58m, null),
    ];

    /// <summary>
    /// 综合解析单个模型条目的单价建议：优先采用网关 <c>pricing</c>，缺失或无效时回退内置官方参考价。
    /// </summary>
    public static ModelPricingSuggestion? ResolveForModelItem(
        JsonElement modelItem,
        string modelId,
        decimal usdToCnyRate = DefaultUsdToCnyRate)
    {
        if (TryParseGatewayPricing(modelItem, usdToCnyRate) is { } gateway)
        {
            return gateway;
        }

        return TryLookupBuiltinPricing(modelId);
    }

    /// <summary>
    /// 解析兼容网关（OpenRouter、NewAPI/OneAPI、中转网关等）在 <c>/v1/models</c> 单条模型中返回的 <c>pricing</c> 对象。
    /// </summary>
    public static ModelPricingSuggestion? TryParseGatewayPricing(
        JsonElement modelItem,
        decimal usdToCnyRate = DefaultUsdToCnyRate)
    {
        if (modelItem.ValueKind != JsonValueKind.Object
            || !modelItem.TryGetProperty("pricing", out var pricingEl)
            || pricingEl.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var safeRate = usdToCnyRate > 0m ? usdToCnyRate : DefaultUsdToCnyRate;

        // 格式 A：直接以 CNY / 百万 token 给出（部分自建/中文网关）
        if (TryReadNonNegativeDecimal(pricingEl, "input_per_mtok_cny", out var directIn)
            && TryReadNonNegativeDecimal(pricingEl, "output_per_mtok_cny", out var directOut))
        {
            if (directIn > MaxAllowedPricePerMtokCny || directOut > MaxAllowedPricePerMtokCny)
            {
                return null;
            }

            decimal? directCached = TryReadNonNegativeDecimal(pricingEl, "cached_input_per_mtok_cny", out var dc) && dc <= MaxAllowedPricePerMtokCny
                ? RoundPrice(dc)
                : null;
            decimal? directReason = TryReadNonNegativeDecimal(pricingEl, "reasoning_output_per_mtok_cny", out var dr) && dr <= MaxAllowedPricePerMtokCny
                ? RoundPrice(dr)
                : null;
            return new ModelPricingSuggestion(RoundPrice(directIn), RoundPrice(directOut), directCached, directReason, SourceGateway);
        }

        // 格式 B：OpenRouter / NewAPI / OneAPI 兼容格式（prompt / completion / input_cache_read / internal_reasoning）
        var hasPrompt = TryReadNonNegativeDecimal(pricingEl, "prompt", out var rawPrompt)
            || TryReadNonNegativeDecimal(pricingEl, "input", out rawPrompt);
        var hasCompletion = TryReadNonNegativeDecimal(pricingEl, "completion", out var rawCompletion)
            || TryReadNonNegativeDecimal(pricingEl, "output", out rawCompletion);

        if (!hasPrompt || !hasCompletion)
        {
            return null;
        }

        var currencyRate = safeRate;
        if (pricingEl.TryGetProperty("currency", out var currEl) && currEl.ValueKind == JsonValueKind.String)
        {
            var curr = currEl.GetString()?.Trim();
            if (string.Equals(curr, "CNY", StringComparison.OrdinalIgnoreCase)
                || string.Equals(curr, "RMB", StringComparison.OrdinalIgnoreCase))
            {
                currencyRate = 1m;
            }
        }

        var unitMultiplier = 1_000_000m;
        if (pricingEl.TryGetProperty("unit", out var unitEl) && unitEl.ValueKind == JsonValueKind.String)
        {
            var unit = unitEl.GetString()?.Trim();
            if (string.Equals(unit, "per_million", StringComparison.OrdinalIgnoreCase)
                || string.Equals(unit, "per_1m", StringComparison.OrdinalIgnoreCase)
                || string.Equals(unit, "mtok", StringComparison.OrdinalIgnoreCase))
            {
                unitMultiplier = 1m;
            }
        }

        if (!TryConvertToMtokCny(rawPrompt, unitMultiplier, currencyRate, out var inCny)
            || !TryConvertToMtokCny(rawCompletion, unitMultiplier, currencyRate, out var outCny))
        {
            return null;
        }

        decimal? cachedCny = null;
        if ((TryReadNonNegativeDecimal(pricingEl, "input_cache_read", out var rawCached)
                || TryReadNonNegativeDecimal(pricingEl, "cached_input", out rawCached)
                || TryReadNonNegativeDecimal(pricingEl, "cache_read", out rawCached))
            && TryConvertToMtokCny(rawCached, unitMultiplier, currencyRate, out var convertedCached))
        {
            cachedCny = convertedCached;
        }

        decimal? reasoningCny = null;
        if ((TryReadNonNegativeDecimal(pricingEl, "internal_reasoning", out var rawReason)
                || TryReadNonNegativeDecimal(pricingEl, "reasoning", out rawReason)
                || TryReadNonNegativeDecimal(pricingEl, "reasoning_output", out rawReason))
            && TryConvertToMtokCny(rawReason, unitMultiplier, currencyRate, out var convertedReason))
        {
            reasoningCny = convertedReason;
        }

        return new ModelPricingSuggestion(inCny, outCny, cachedCny, reasoningCny, SourceGateway);
    }

    /// <summary>按模型名（自动剥离 provider/ 前缀）查找内置官方参考单价。</summary>
    public static ModelPricingSuggestion? TryLookupBuiltinPricing(string? modelId)
    {
        if (string.IsNullOrWhiteSpace(modelId))
        {
            return null;
        }

        var normalized = modelId.Trim().ToLowerInvariant();
        var slashIdx = normalized.LastIndexOf('/');
        if (slashIdx >= 0 && slashIdx < normalized.Length - 1)
        {
            normalized = normalized[(slashIdx + 1)..];
        }

        // 去掉 OpenRouter 常见后缀（如 :free / :nitro / :thinking）
        var colonIdx = normalized.IndexOf(':');
        if (colonIdx > 0)
        {
            var suffix = normalized[(colonIdx + 1)..];
            if (suffix == "free")
            {
                return new ModelPricingSuggestion(0m, 0m, 0m, null, SourceBuiltin);
            }

            normalized = normalized[..colonIdx];
        }

        foreach (var entry in BuiltinEntries)
        {
            if (normalized.Equals(entry.Prefix, StringComparison.Ordinal)
                || normalized.StartsWith(entry.Prefix + "-", StringComparison.Ordinal)
                || normalized.StartsWith(entry.Prefix + ".", StringComparison.Ordinal))
            {
                return new ModelPricingSuggestion(
                    entry.InputPerMtokCny,
                    entry.OutputPerMtokCny,
                    entry.CachedInputPerMtokCny,
                    entry.ReasoningOutputPerMtokCny,
                    SourceBuiltin);
            }
        }

        return null;
    }

    /// <summary>判断 Base URL 是否指向 DeepSeek 官方 API。</summary>
    public static bool IsDeepSeekOfficialBaseUrl(string? baseUrl)
    {
        if (string.IsNullOrWhiteSpace(baseUrl) || !Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        return uri.Host.Equals("api.deepseek.com", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryConvertToMtokCny(decimal raw, decimal unitMultiplier, decimal currencyRate, out decimal result)
    {
        result = 0m;
        try
        {
            var converted = raw * unitMultiplier * currencyRate;
            if (converted < 0m || converted > MaxAllowedPricePerMtokCny)
            {
                return false;
            }

            result = RoundPrice(converted);
            return true;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    private static decimal RoundPrice(decimal value) => Math.Round(value, 4, MidpointRounding.AwayFromZero);

    private static bool TryReadNonNegativeDecimal(JsonElement obj, string propertyName, out decimal value)
    {
        value = 0m;
        if (!obj.TryGetProperty(propertyName, out var el))
        {
            return false;
        }

        if (el.ValueKind == JsonValueKind.Number)
        {
            if (el.TryGetDecimal(out var dec) && dec >= 0m)
            {
                value = dec;
                return true;
            }

            if (el.TryGetDouble(out var dbl) && double.IsFinite(dbl) && dbl >= 0d && dbl <= (double)decimal.MaxValue)
            {
                value = (decimal)dbl;
                return true;
            }

            return false;
        }

        if (el.ValueKind == JsonValueKind.String)
        {
            var raw = el.GetString()?.Trim();
            if (string.IsNullOrEmpty(raw))
            {
                return false;
            }

            if (decimal.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed) && parsed >= 0m)
            {
                value = parsed;
                return true;
            }
        }

        return false;
    }
}
