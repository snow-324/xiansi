using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Xiansi.Llm;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum LlmProtocol
{
    OpenAiCompatible = 0,
    Anthropic = 1,
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ModelTier
{
    Triage = 0,
    Main = 1,
    Deep = 2,
}

/// <summary>结构化输出方式开关（ADR-005 建议第 1 条）。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum StructuredOutputMode
{
    JsonSchema = 0,
    JsonObject = 1,
    PromptOnly = 2,
}

/// <summary>
/// 分时优惠计费规则（例如 DeepSeek 官方北京时间 00:30–08:30 低谷半价）。
/// 时间一律按北京时间（UTC+8，无夏令时）左闭右开区间 <c>[OffPeakStartBjt, OffPeakEndBjt)</c> 判定，支持跨午夜区间（如 22:00–06:00）。
/// </summary>
public sealed record TimeOfDayDiscountConfig
{
    public static readonly TimeSpan BeijingOffset = TimeSpan.FromHours(8);

    public bool Enabled { get; init; }
    /// <summary>低谷时段起点（北京时间 UTC+8，HH:mm 格式，默认 00:30）。</summary>
    public string OffPeakStartBjt { get; init; } = "00:30";
    /// <summary>低谷时段终点（北京时间 UTC+8，HH:mm 格式，默认 08:30）。</summary>
    public string OffPeakEndBjt { get; init; } = "08:30";
    /// <summary>低谷时段费率系数（默认 0.5，即 5 折；范围 0.01–2.0）。</summary>
    public decimal OffPeakMultiplier { get; init; } = 0.5m;
    /// <summary>高峰时段费率系数（默认 1.0，即原价；范围 0.01–2.0）。</summary>
    public decimal PeakMultiplier { get; init; } = 1.0m;

    /// <summary>DeepSeek 官方默认分时规则（北京时间 00:30–08:30 低谷 0.5 倍，其余时段 1.0 倍）。</summary>
    public static TimeOfDayDiscountConfig DeepSeekDefault { get; } = new()
    {
        Enabled = true,
        OffPeakStartBjt = "00:30",
        OffPeakEndBjt = "08:30",
        OffPeakMultiplier = 0.5m,
        PeakMultiplier = 1.0m,
    };

    public static bool TryParseHhMm(string? raw, out TimeOnly time)
    {
        time = default;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        return TimeOnly.TryParseExact(raw.Trim(), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out time);
    }

    /// <summary>按北京时间（UTC+8）计算给定时刻应采用的费率系数。</summary>
    public decimal GetMultiplier(DateTimeOffset atUtc)
    {
        if (!Enabled)
        {
            return 1.0m;
        }

        var safePeak = Math.Clamp(PeakMultiplier, 0.01m, 2.0m);
        var safeOffPeak = Math.Clamp(OffPeakMultiplier, 0.01m, 2.0m);

        if (!TryParseHhMm(OffPeakStartBjt, out var start) || !TryParseHhMm(OffPeakEndBjt, out var end))
        {
            return safePeak;
        }

        if (start == end)
        {
            return safePeak;
        }

        var bjt = atUtc.ToOffset(BeijingOffset);
        var current = TimeOnly.FromTimeSpan(bjt.TimeOfDay);
        var isOffPeak = start < end
            ? (current >= start && current < end)
            : (current >= start || current < end);

        return isOffPeak ? safeOffPeak : safePeak;
    }
}

/// <summary>
/// 单个模型接口配置（总方案 13.1）。
/// Key 二选一：DPAPI 加密保存的 <see cref="EncryptedApiKey"/>，或用户明确填写的环境变量名 <see cref="ApiKeyEnvVar"/>。
/// 绝不自动探测或读取 DEEPSEEK_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY 等未明确配置的环境变量。
/// </summary>
public sealed record ModelEndpointConfig
{
    public required string Id { get; init; }
    public LlmProtocol Protocol { get; init; } = LlmProtocol.OpenAiCompatible;
    public required string BaseUrl { get; init; }
    public required string ModelName { get; init; }
    /// <summary>DPAPI 加密后的 Base64 密文（永不明文落盘）。</summary>
    public string? EncryptedApiKey { get; init; }
    /// <summary>用户显式指定的环境变量名；为空时不读取任何环境变量。</summary>
    public string? ApiKeyEnvVar { get; init; }
    /// <summary>输入 token 单价（人民币元 / 百万 token）。</summary>
    public decimal InputPricePerMillionCny { get; init; }
    /// <summary>输出 token 单价（人民币元 / 百万 token）。</summary>
    public decimal OutputPricePerMillionCny { get; init; }
    /// <summary>可选：缓存命中输入 token 单价（人民币元 / 百万 token）；未填时按输入单价 10% 估算。</summary>
    public decimal? CachedInputPricePerMillionCny { get; init; }
    /// <summary>可选：思考/推理输出 token 单价（人民币元 / 百万 token）；未填时按输出单价估算。</summary>
    public decimal? ReasoningPricePerMillionCny { get; init; }
    /// <summary>可选：分时优惠计费规则（如 DeepSeek 北京时间低谷时段折扣）。</summary>
    public TimeOfDayDiscountConfig? TimeOfDayDiscount { get; init; }
    /// <summary>思考强度（default / none / low / medium / high；default 表示不传额外参数）。</summary>
    public string ThinkingEffort { get; init; } = "default";
    /// <summary>是否走系统代理（总方案 13.1）。</summary>
    public bool UseSystemProxy { get; init; }
    public StructuredOutputMode StructuredOutput { get; init; } = StructuredOutputMode.JsonSchema;
    public int MaxOutputTokens { get; init; } = 2048;
    public int TimeoutSeconds { get; init; } = 60;
    public int MaxRetries { get; init; } = 0;

    public decimal CalculateCostCny(
        long inputTokens,
        long outputTokens,
        long cachedInputTokens = 0,
        long reasoningTokens = 0,
        DateTimeOffset? atUtc = null)
    {
        var safeIn = Math.Max(0, inputTokens);
        var safeCached = Math.Clamp(cachedInputTokens, 0, safeIn);
        var uncachedIn = safeIn - safeCached;
        var safeOut = Math.Max(0, outputTokens);
        var safeReason = Math.Max(0, reasoningTokens);

        var inPrice = Math.Max(0m, InputPricePerMillionCny);
        var outPrice = Math.Max(0m, OutputPricePerMillionCny);
        var cachedPrice = CachedInputPricePerMillionCny.HasValue
            ? Math.Max(0m, CachedInputPricePerMillionCny.Value)
            : inPrice * 0.1m;
        var reasonPrice = ReasoningPricePerMillionCny.HasValue
            ? Math.Max(0m, ReasoningPricePerMillionCny.Value)
            : outPrice;

        var inCost = uncachedIn / 1_000_000m * inPrice;
        var cachedCost = safeCached / 1_000_000m * cachedPrice;
        var outCost = safeOut / 1_000_000m * outPrice;
        var reasonCost = safeReason / 1_000_000m * reasonPrice;
        var multiplier = atUtc is { } ts && TimeOfDayDiscount is { Enabled: true } tod
            ? tod.GetMultiplier(ts)
            : 1.0m;
        return Math.Round((inCost + cachedCost + outCost + reasonCost) * multiplier, 6, MidpointRounding.AwayFromZero);
    }
}

/// <summary>花费控制三道阈值配置（总方案 13.2）：单日 ¥8、单月 ¥60、1 小时飙升熔断 ¥5；每道可单独开关。</summary>
public sealed record BudgetConfig
{
    public decimal DailyLimitCny { get; init; } = 8m;
    public bool DailyEnabled { get; init; } = true;
    public decimal MonthlyLimitCny { get; init; } = 60m;
    public bool MonthlyEnabled { get; init; } = true;
    public decimal HourlySpikeLimitCny { get; init; } = 5m;
    public bool HourlySpikeEnabled { get; init; } = true;
}

/// <summary>隐私过滤扩展配置（总方案 13.3）。</summary>
public sealed record PrivacyConfig
{
    /// <summary>用户按目录开放内容外发的 Z1 只读区根目录列表（默认空：Z1 仅发元数据）。</summary>
    public IReadOnlyList<string> AllowedZ1ContentRoots { get; init; } = [];
    /// <summary>Z2 托管区里排除不外发内容的路径片段或后缀（如 .key/.pem/.env/.pfx/.p12）。</summary>
    public IReadOnlyList<string> ExcludedZ2Extensions { get; init; } = [".key", ".pem", ".pfx", ".p12", ".kdbx", ".env", ".secret"];
}

/// <summary>
/// 大模型路由总配置（存放在 D:\Xiansi\data\core\llm.json）。
/// 首次启动没有任何配置（<see cref="Empty"/>），此时只运行规则引擎。
/// 只填一个模型时，triage / main / deep 三个档位自动共用该模型。
/// </summary>
public sealed record LlmRouterConfig
{
    public int Version { get; init; } = 1;
    public IReadOnlyList<ModelEndpointConfig> Endpoints { get; init; } = [];
    public string? TriageEndpointId { get; init; }
    public string? MainEndpointId { get; init; }
    public string? DeepEndpointId { get; init; }
    public BudgetConfig Budget { get; init; } = new();
    public PrivacyConfig Privacy { get; init; } = new();

    public static LlmRouterConfig Empty { get; } = new();

    public bool HasAnyEndpoint => Endpoints.Count > 0;

    /// <summary>按档位解析模型端点；若只配置了一个模型，所有档位共用它。</summary>
    public ModelEndpointConfig? ResolveTier(ModelTier tier)
    {
        if (Endpoints.Count == 0)
        {
            return null;
        }

        var id = tier switch
        {
            ModelTier.Triage => TriageEndpointId,
            ModelTier.Main => MainEndpointId,
            ModelTier.Deep => DeepEndpointId,
            _ => MainEndpointId,
        };

        if (!string.IsNullOrWhiteSpace(id))
        {
            var hit = Endpoints.FirstOrDefault(e => string.Equals(e.Id, id, StringComparison.Ordinal));
            if (hit != null)
            {
                return hit;
            }
        }

        // 只填一个模型时，所有档位共用它
        if (Endpoints.Count == 1)
        {
            return Endpoints[0];
        }

        // 若该档位未指定，回退到 main，再回退到第一个可用端点
        if (!string.IsNullOrWhiteSpace(MainEndpointId))
        {
            var main = Endpoints.FirstOrDefault(e => string.Equals(e.Id, MainEndpointId, StringComparison.Ordinal));
            if (main != null)
            {
                return main;
            }
        }

        return Endpoints[0];
    }
}

/// <summary>
/// 模型配置文件读写接口（放在 D:\Xiansi\data\core\llm.json；界面在 M4 做，M3 提供读写接口）。
/// 支持安全保存 DPAPI 加密 Key，以及显式环境变量解析。
/// </summary>
public sealed class LlmConfigStore
{
    public const string DefaultFileName = "llm.json";

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly string _path;
    private readonly ISecretProtector _protector;
    private readonly Func<string, string?> _envLookup;

    public LlmConfigStore(string path, ISecretProtector? protector = null, Func<string, string?>? envLookup = null)
    {
        _path = path;
        _protector = protector ?? new DpapiSecretProtector();
        _envLookup = envLookup ?? Environment.GetEnvironmentVariable;
    }

    public string ConfigPath => _path;

    public static LlmConfigStore ForCoreDataDir(string coreDataDir, ISecretProtector? protector = null, Func<string, string?>? envLookup = null) =>
        new(Path.Combine(coreDataDir, DefaultFileName), protector, envLookup);

    /// <summary>读取配置；文件不存在时返回空配置（首次启动没有任何配置 → 只跑规则引擎）。</summary>
    public LlmRouterConfig Load()
    {
        if (!File.Exists(_path))
        {
            return LlmRouterConfig.Empty;
        }

        var json = File.ReadAllText(_path);
        if (string.IsNullOrWhiteSpace(json))
        {
            return LlmRouterConfig.Empty;
        }

        return JsonSerializer.Deserialize<LlmRouterConfig>(json, JsonOptions) ?? LlmRouterConfig.Empty;
    }

    /// <summary>原子写入配置（临时文件 + 替换）。</summary>
    public void Save(LlmRouterConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var dir = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(config, JsonOptions));
        File.Move(tmp, _path, overwrite: true);
    }

    /// <summary>把明文 Key 用 DPAPI 加密并返回更新后的端点配置（不在配置中保留明文）。</summary>
    public ModelEndpointConfig WithProtectedKey(ModelEndpointConfig endpoint, string plaintextApiKey)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (string.IsNullOrWhiteSpace(plaintextApiKey))
        {
            throw new ArgumentException("API key cannot be empty", nameof(plaintextApiKey));
        }

        return endpoint with
        {
            EncryptedApiKey = _protector.Protect(plaintextApiKey),
            ApiKeyEnvVar = null,
        };
    }

    /// <summary>
    /// 解析端点的可用 Key：
    /// 1) 优先解密 <see cref="ModelEndpointConfig.EncryptedApiKey"/>；
    /// 2) 否则仅读取用户显式指定的 <see cref="ModelEndpointConfig.ApiKeyEnvVar"/>；
    /// 3) 二者都未配置或为空则返回 null（绝不自动回退到 DEEPSEEK_API_KEY 等默认环境变量）。
    /// </summary>
    public string? ResolveApiKey(ModelEndpointConfig endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!string.IsNullOrWhiteSpace(endpoint.EncryptedApiKey))
        {
            try
            {
                var plain = _protector.Unprotect(endpoint.EncryptedApiKey);
                return string.IsNullOrWhiteSpace(plain) ? null : plain;
            }
            catch
            {
                return null;
            }
        }

        if (!string.IsNullOrWhiteSpace(endpoint.ApiKeyEnvVar))
        {
            var val = _envLookup(endpoint.ApiKeyEnvVar.Trim());
            return string.IsNullOrWhiteSpace(val) ? null : val;
        }

        return null;
    }
}
