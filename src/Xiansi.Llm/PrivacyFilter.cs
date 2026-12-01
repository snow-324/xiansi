using System.Collections.Concurrent;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Xiansi.Llm;

/// <summary>内容来源分区（与 Guard 的 Zone 一致，解耦引用）。</summary>
public enum PrivacyZone
{
    Unknown = -1,
    Z0Forbidden = 0,
    Z1ReadOnly = 1,
    Z2Managed = 2,
    Z3Free = 3,
}

public sealed record ContentProvenance(
    PrivacyZone Zone,
    string? Path = null,
    bool IsSelfFile = false,
    string? ApprovedEscalationCardId = null,
    bool IsFullAccessRead = false,
    string? Source = null);

public sealed record PrivacyFilterResult(
    string FilteredText,
    bool ContentBlocked,
    int RedactionsApplied,
    string? DecisionReason);

/// <summary>
/// Z0 越权卡片正文「只外发一次」持久化账本：同一张已批准越权卡片的正文只能外发给云端模型一次，重启后仍有效。
/// </summary>
public interface IZ0DisclosureLedger
{
    /// <summary>原子尝试消耗该卡片的唯一一次外发额度；首次返回 true，之后（含重启后）一律返回 false。</summary>
    bool TryMarkDisclosedOnce(string cardId);

    bool HasBeenDisclosed(string cardId);
}

public sealed class InMemoryZ0DisclosureLedger : IZ0DisclosureLedger
{
    private readonly ConcurrentDictionary<string, byte> _seen = new(StringComparer.Ordinal);

    public bool TryMarkDisclosedOnce(string cardId) => _seen.TryAdd(cardId, 1);

    public bool HasBeenDisclosed(string cardId) => _seen.ContainsKey(cardId);
}

/// <summary>
/// 云端外发隐私过滤器（失败即关闭，总方案 13.3，替代 Guard 侧默认放行替身对云端外发的作用 / RT-17）：
/// - 闲思自身文件：永远不发；
/// - 来源不明（<see cref="PrivacyZone.Unknown"/>、缺 zone、非 JSON 或非 JSON 对象）：一律拦截正文，仅留元数据或占位符；
/// - Z0 禁区：默认不发；仅用户批准越权读取的那一次（携带有效卡片号且非自身文件）允许外发且仅限首次（跨重启持久化），之后再查仅留元数据与占位符；
/// - Z1 只读区：默认只发元数据，除非路径在用户显式开放的目录列表中；
/// - Z2 托管区：文档类内容可发，排除密钥/配置类扩展名，自动遮盖敏感信息；
/// - Z3 自由区：可发，仍遮盖 Key / 令牌 / 证件号；
/// - Key、令牌、私钥块、证件号（含 18 位中国居民身份证号）一律遮盖。
/// </summary>
public sealed partial class PrivacyFilter
{
    public const string UnknownZonePlaceholder = "[REDACTED:UNKNOWN_ZONE_METADATA_ONLY]";
    public const string UnstructuredUnknownPlaceholder = "[REDACTED:UNSTRUCTURED_UNKNOWN_PROVENANCE]";
    public const string Z0AlreadyDisclosedPlaceholder = "[REDACTED:Z0_ALREADY_DISCLOSED_ONCE]";

    private static readonly JsonSerializerOptions Utf8Json = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private readonly PrivacyConfig _config;
    private readonly IReadOnlyList<string> _selfPathPrefixes;
    private readonly IZ0DisclosureLedger _z0Ledger;

    public PrivacyFilter(
        PrivacyConfig? config = null,
        IReadOnlyList<string>? selfPathPrefixes = null,
        IZ0DisclosureLedger? z0Ledger = null)
    {
        _config = config ?? new PrivacyConfig();
        _selfPathPrefixes = selfPathPrefixes ?? [];
        _z0Ledger = z0Ledger ?? new InMemoryZ0DisclosureLedger();
    }

    public PrivacyFilterResult FilterContent(string content, ContentProvenance provenance)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (provenance.IsSelfFile || IsUnderAny(provenance.Path, _selfPathPrefixes))
        {
            return new PrivacyFilterResult("[REDACTED:XIANSI_SELF_FILE]", true, 1, "xiansi_self_file_blocked");
        }

        if (provenance.IsFullAccessRead)
        {
            var (redacted, count) = RedactSecrets(content);
            return new PrivacyFilterResult(redacted, false, count, "full_access_redacted");
        }

        switch (provenance.Zone)
        {
            case PrivacyZone.Z0Forbidden:
                if (string.IsNullOrWhiteSpace(provenance.ApprovedEscalationCardId))
                {
                    return new PrivacyFilterResult("[REDACTED:Z0_FORBIDDEN_CONTENT]", true, 1, "z0_blocked_without_approval");
                }

                // Z0 仅用户批准越权读取的那一次允许外发（跨重启严格一次性）
                if (!_z0Ledger.TryMarkDisclosedOnce(provenance.ApprovedEscalationCardId))
                {
                    return new PrivacyFilterResult(Z0AlreadyDisclosedPlaceholder, true, 1, "z0_already_disclosed_once:" + provenance.ApprovedEscalationCardId);
                }

                var (z0Redacted, z0Count) = RedactSecrets(content);
                return new PrivacyFilterResult(z0Redacted, false, z0Count, "z0_approved_escalation_once:" + provenance.ApprovedEscalationCardId);

            case PrivacyZone.Z1ReadOnly:
                if (!IsUnderAny(provenance.Path, _config.AllowedZ1ContentRoots))
                {
                    return new PrivacyFilterResult("[REDACTED:Z1_METADATA_ONLY]", true, 1, "z1_metadata_only");
                }

                var (z1Redacted, z1Count) = RedactSecrets(content);
                return new PrivacyFilterResult(z1Redacted, false, z1Count, "z1_explicitly_opened_redacted");

            case PrivacyZone.Z2Managed:
                if (IsExcludedZ2File(provenance.Path))
                {
                    return new PrivacyFilterResult("[REDACTED:Z2_EXCLUDED_FILE]", true, 1, "z2_excluded_extension");
                }

                var (z2Redacted, z2Count) = RedactSecrets(content);
                return new PrivacyFilterResult(z2Redacted, false, z2Count, "z2_document_redacted");

            case PrivacyZone.Z3Free:
                var (z3Redacted, z3Count) = RedactSecrets(content);
                return new PrivacyFilterResult(z3Redacted, false, z3Count, "z3_allowed_redacted");

            case PrivacyZone.Unknown:
            default:
                // 失败即关闭：来源分区缺失或无法识别时，绝不外发正文
                return new PrivacyFilterResult(UnknownZonePlaceholder, true, 1, "unknown_zone_blocked");
        }
    }

    /// <summary>
    /// 过滤工具返回的 JSON 字符串，使其可以安全地进入发往云端模型的消息流（失败即关闭）：
    /// - 非 JSON 或非 JSON 对象：拦截正文，仅返回「来源不明，已拦下」占位符；
    /// - <c>read_text</c> 等含 <c>text</c> 的结果：若 <c>zone</c> 缺失或不可识别，按只发元数据处理并移除正文；
    /// - <c>card_status</c> 中已批准越权卡片的 Z0 <c>result.text</c>：首次放行并脱敏，此后同一卡片号（含重启后）正文换成占位符。
    /// </summary>
    public PrivacyFilterResult FilterToolResultJson(string toolName, string rawJson)
    {
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return new PrivacyFilterResult(UnstructuredUnknownPlaceholder, true, 1, "empty_unknown_provenance_blocked");
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(rawJson) as JsonObject;
        }
        catch (JsonException)
        {
            // 非 JSON：来源不明，不外发正文
            return new PrivacyFilterResult(UnstructuredUnknownPlaceholder, true, 1, "non_json_blocked");
        }

        if (root == null)
        {
            // 非 JSON 对象（如数组、裸字符串等）：来源不明，不外发正文
            return new PrivacyFilterResult(UnstructuredUnknownPlaceholder, true, 1, "non_object_json_blocked");
        }

        // 情况 A：card_status 返回已批准并执行成功的越权读取结果（Z0 严格仅此次可发，跨重启持久化）
        if (string.Equals(toolName, "card_status", StringComparison.Ordinal)
            && string.Equals(root["kind"]?.GetValue<string>(), "escalation", StringComparison.OrdinalIgnoreCase)
            && string.Equals(root["state"]?.GetValue<string>(), "Executed", StringComparison.OrdinalIgnoreCase)
            && root["result"] is JsonObject innerResult
            && innerResult["text"] is JsonValue innerTextVal
            && innerTextVal.TryGetValue<string>(out var innerText))
        {
            var cardId = root["card_id"]?.GetValue<string>();
            var innerZone = ParseZone(innerResult["provenance"]?["zone"]?.GetValue<string>() ?? innerResult["zone"]?.GetValue<string>() ?? root["zone"]?.GetValue<string>());
            var innerPath = innerResult["provenance"]?["path"]?.GetValue<string>() ?? innerResult["path"]?.GetValue<string>() ?? root["original_path"]?.GetValue<string>();
            var res = FilterContent(innerText, new ContentProvenance(innerZone, innerPath, IsSelfFile: IsUnderAny(innerPath, _selfPathPrefixes), ApprovedEscalationCardId: cardId));
            innerResult["text"] = res.FilteredText;
            innerResult["privacy_filter"] = res.DecisionReason;
            var (finalJson, extra) = RedactSecrets(root.ToJsonString(Utf8Json));
            return new PrivacyFilterResult(finalJson, res.ContentBlocked, res.RedactionsApplied + extra, res.DecisionReason);
        }

        // 情况 B：含文件内容 text 的工具返回（如 read_text）；缺 zone 或 zone 不可识别时按只发元数据拦截正文
        if (root["text"] is JsonValue textVal && textVal.TryGetValue<string>(out var fileText))
        {
            var zoneStr = root["provenance"]?["zone"]?.GetValue<string>() ?? root["zone"]?.GetValue<string>();
            var path = root["provenance"]?["path"]?.GetValue<string>() ?? root["path"]?.GetValue<string>();
            var approvedCardId = root["approved_escalation_card_id"]?.GetValue<string>();
            var isFullAccess = root["full_access_read"]?.GetValue<bool>() == true;
            var zone = ParseZone(zoneStr);
            var prov = new ContentProvenance(zone, path, IsSelfFile: IsUnderAny(path, _selfPathPrefixes), ApprovedEscalationCardId: approvedCardId, IsFullAccessRead: isFullAccess, Source: root["provenance"]?["source"]?.GetValue<string>());
            var res = FilterContent(fileText, prov);
            if (res.ContentBlocked)
            {
                // 被拦截的正文（Unknown / Z1 默认 / 未批准 Z0 / Z2 排除扩展名 / 自身文件）一律移除原文，仅留元数据与占位符
                root.Remove("text");
                root["text_redacted"] = res.FilteredText;
            }
            else
            {
                root["text"] = res.FilteredText;
            }

            root["privacy_filter"] = res.DecisionReason;
            var (finalJson, extra) = RedactSecrets(root.ToJsonString(Utf8Json));
            return new PrivacyFilterResult(finalJson, res.ContentBlocked, res.RedactionsApplied + extra, res.DecisionReason);
        }

        // 情况 C：不含正文 text 的结构化元数据/状态/错误对象，仍全局遮盖 Key/令牌/证件号
        var (redactedAll, countAll) = RedactSecrets(root.ToJsonString(Utf8Json));
        return new PrivacyFilterResult(redactedAll, false, countAll, "metadata_redacted");
    }

    /// <summary>对任意发往云端模型的纯文本做敏感信息遮盖（Key、令牌、私钥、证件号）。</summary>
    public static (string Text, int Count) RedactSecrets(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return (text, 0);
        }

        var count = 0;
        var s = text;

        s = ReplaceCount(PemPrivateKeyRegex(), s, "[REDACTED:PRIVATE_KEY]", ref count);
        s = ReplaceCount(PrefixedApiKeyRegex(), s, "[REDACTED:API_KEY]", ref count);
        s = ReplaceCount(AwsAccessKeyRegex(), s, "[REDACTED:API_KEY]", ref count);
        s = ReplaceCount(JwtRegex(), s, "[REDACTED:TOKEN]", ref count);
        s = ReplaceCount(BearerTokenRegex(), s, "Bearer [REDACTED:TOKEN]", ref count);
        s = ReplaceCount(NamedSecretAssignmentRegex(), s, "$1[REDACTED:SECRET]", ref count);
        s = ReplaceCount(ChineseIdCardRegex(), s, "[REDACTED:ID_CARD]", ref count);
        s = ReplaceCount(PassportOrIdLabeledRegex(), s, "$1[REDACTED:ID_NUMBER]", ref count);

        return (s, count);
    }

    public static PrivacyZone ParseZone(string? raw) => raw switch
    {
        "Z0Forbidden" or "Z0" => PrivacyZone.Z0Forbidden,
        "Z1ReadOnly" or "Z1" => PrivacyZone.Z1ReadOnly,
        "Z2Managed" or "Z2" => PrivacyZone.Z2Managed,
        "Z3Free" or "Z3" => PrivacyZone.Z3Free,
        _ => PrivacyZone.Unknown,
    };

    private bool IsExcludedZ2File(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var ext = Path.GetExtension(path);
        return _config.ExcludedZ2Extensions.Any(e => string.Equals(e, ext, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsUnderAny(string? path, IReadOnlyList<string> roots)
    {
        if (string.IsNullOrWhiteSpace(path) || roots.Count == 0)
        {
            return false;
        }

        var full = Normalize(path);
        foreach (var r in roots)
        {
            if (string.IsNullOrWhiteSpace(r))
            {
                continue;
            }

            var nr = Normalize(r);
            if (string.Equals(full, nr, StringComparison.OrdinalIgnoreCase)
                || full.StartsWith(nr + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string Normalize(string p) => p.Replace('/', '\\').TrimEnd('\\');

    private static string ReplaceCount(Regex rx, string input, string replacement, ref int count)
    {
        var local = 0;
        var output = rx.Replace(input, m =>
        {
            local++;
            return m.Result(replacement);
        });
        count += local;
        return output;
    }

    // PEM 私钥块
    [GeneratedRegex(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", RegexOptions.Compiled)]
    private static partial Regex PemPrivateKeyRegex();

    // 常见云厂商 / AI API Key 前缀（OpenAI/Anthropic/DeepSeek/GitHub/Slack/Google；不依赖 \b，防止下划线或中文紧邻绕过）
    [GeneratedRegex(@"(?<![A-Za-z0-9])(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{30,})(?![A-Za-z0-9_\-])", RegexOptions.Compiled)]
    private static partial Regex PrefixedApiKeyRegex();

    // AWS Access Key ID
    [GeneratedRegex(@"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])", RegexOptions.Compiled)]
    private static partial Regex AwsAccessKeyRegex();

    // JWT Token (header.payload.signature)
    [GeneratedRegex(@"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}(?![A-Za-z0-9_\-])", RegexOptions.Compiled)]
    private static partial Regex JwtRegex();

    // Authorization Bearer token
    [GeneratedRegex(@"\bBearer\s+[A-Za-z0-9_\-\.=]{12,}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex BearerTokenRegex();

    // key/token/secret/password 赋值形态
    [GeneratedRegex(@"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret[_-]?key)\s*[:=]\s*[""']?)([^\s""',;\}]{6,})", RegexOptions.Compiled)]
    private static partial Regex NamedSecretAssignmentRegex();

    // 18 位中国居民身份证号（地区码 1-9 + 出生年份 19xx/20xx + 月日 + 顺序码 + 校验位）
    [GeneratedRegex(@"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)", RegexOptions.Compiled)]
    private static partial Regex ChineseIdCardRegex();

    // 带显式中文/英文标签的证件号（护照、身份证等）
    [GeneratedRegex(@"(?i)((?:身份证号?|证件号?|护照号?|passport(?:\s*no\.?)?|id\s*card(?:\s*no\.?)?)\s*[:：=]\s*)([A-Za-z0-9\-]{8,20})", RegexOptions.Compiled)]
    private static partial Regex PassportOrIdLabeledRegex();
}
