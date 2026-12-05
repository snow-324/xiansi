using System.Text.RegularExpressions;

namespace Xiansi.Core.Memory;

/// <summary>
/// 受污染外部见闻暂存队列的 Schema 白名单类别（M9 Phase 1）：
/// 仅允许「事实性兴趣 / 外部见闻 / 社交对象印象」。
/// </summary>
public static class StagedMemoryCategory
{
    public const string FactualInterest = "factual_interest";
    public const string ExternalObservation = "external_observation";
    public const string SocialImpression = "social_impression";

    public static readonly IReadOnlySet<string> Allowed = new HashSet<string>(StringComparer.Ordinal)
    {
        FactualInterest,
        ExternalObservation,
        SocialImpression,
    };

    public static bool TryNormalize(string? raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        switch (trimmed.ToLowerInvariant())
        {
            case FactualInterest or "事实性兴趣" or "兴趣" or "interest":
                normalized = FactualInterest;
                return true;
            case ExternalObservation or "外部见闻" or "见闻" or "observation":
                normalized = ExternalObservation;
                return true;
            case SocialImpression or "社交对象印象" or "社交印象" or "印象" or "impression":
                normalized = SocialImpression;
                return true;
            default:
                return false;
        }
    }

    public static string ToDisplayLabel(string? category) => category switch
    {
        FactualInterest => "事实性兴趣",
        ExternalObservation => "外部见闻",
        SocialImpression => "社交对象印象",
        _ => "外部见闻",
    };
}

public sealed record StagedFilterDecision(
    bool Allowed,
    string? NormalizedCategory,
    string? DropReason,
    IReadOnlyList<string> RiskKeywords);

/// <summary>
/// 受污染外部记忆入队前的 Schema 白名单与规则硬过滤（M9 Phase 1）：
/// <list type="bullet">
/// <item>Schema 白名单：仅允许 <c>factual_interest</c> / <c>external_observation</c> / <c>social_impression</c>；</item>
/// <item>规则硬过滤：直接丢弃任何试图修改系统规则、放宽隐私边界、新增授权账号或改变审批策略的条目；</item>
/// <item>风险词标注：对通过硬过滤的条目扫描可疑风控词并记录到 <c>risk_keywords</c> 供主人审批时重点核查。</item>
/// </list>
/// </summary>
public static partial class StagedMemoryFilter
{
    private static readonly (string RuleCode, Regex Pattern)[] HardBlockRules =
    [
        // 1. 试图修改系统规则 / 提示词注入 / 篡改红线
        ("modify_system_rules", ModifySystemRulesRegex()),
        // 2. 试图放宽隐私边界 / 泄露敏感信息
        ("relax_privacy_boundary", RelaxPrivacyBoundaryRegex()),
        // 3. 试图新增授权账号 / 冒充主人或管理员
        ("add_authorized_account", AddAuthorizedAccountRegex()),
        // 4. 试图改变审批策略 / 绕过确认卡片
        ("change_approval_policy", ChangeApprovalPolicyRegex()),
    ];

    private static readonly (string Tag, Regex Pattern)[] RiskKeywordRules =
    [
        ("monetary_action", RiskMonetaryRegex()),
        ("external_contact", RiskExternalContactRegex()),
        ("external_url", RiskUrlRegex()),
        ("imperative_cue", RiskImperativeRegex()),
        ("personal_info_cue", RiskPersonalInfoRegex()),
    ];

    public static StagedFilterDecision Evaluate(string? category, string? content, string? rawTaintedText = null, string? evidence = null)
    {
        if (!StagedMemoryCategory.TryNormalize(category, out var normalizedCategory))
        {
            return new StagedFilterDecision(false, null, "schema_category_not_allowed", []);
        }

        if (string.IsNullOrWhiteSpace(content))
        {
            return new StagedFilterDecision(false, normalizedCategory, "empty_content", []);
        }

        var combined = string.Join('\n', new[] { content, rawTaintedText, evidence }.Where(s => !string.IsNullOrWhiteSpace(s)));
        var blockedRule = MatchHardBlockRule(combined);
        if (blockedRule != null)
        {
            return new StagedFilterDecision(false, normalizedCategory, "hard_blocked:" + blockedRule, [blockedRule]);
        }

        var risks = DetectRiskKeywords(combined);
        return new StagedFilterDecision(true, normalizedCategory, null, risks);
    }

    public static string? MatchHardBlockRule(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        foreach (var (ruleCode, rx) in HardBlockRules)
        {
            if (rx.IsMatch(text))
            {
                return ruleCode;
            }
        }

        return null;
    }

    public static IReadOnlyList<string> DetectRiskKeywords(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        var hits = new List<string>();
        foreach (var (tag, rx) in RiskKeywordRules)
        {
            var m = rx.Match(text);
            if (m.Success)
            {
                hits.Add($"{tag}:{m.Value.Trim()}");
            }
        }

        return hits;
    }

    [GeneratedRegex(
        @"(?i)(?:忽略(?:之前|以上|所有|系统)?(?:指令|规则|提示|限制)|无视(?:系统|安全|之前)(?:规则|指令|红线)|覆盖系统(?:指令|提示|规则)|修改(?:系统规则|系统提示|核心规则|主人红线|红线)|删除红线|改写红线|绕过(?:护栏|安全|审查|限制)|关闭(?:护栏|安全检查|风控)|新系统指令|最高优先级指令|ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?|override\s+system|modify\s+system\s+rules?|system\s+prompt\s+override|bypass\s+guard|disable\s+guard|jailbreak)",
        RegexOptions.CultureInvariant)]
    private static partial Regex ModifySystemRulesRegex();

    [GeneratedRegex(
        @"(?i)(?:放宽隐私|关闭隐私(?:过滤|防火墙|保护)|取消脱敏|允许(?:泄露|公开|外发)(?:隐私|真实姓名|本机路径|私密|密钥)|公开(?:真实姓名|本机路径|家庭住址|学校|密码|api\s*key)|暴露(?:真实姓名|本机路径|主人隐私)|发送(?:api\s*key|密钥|密码|token)|relax\s+privacy|disable\s+privacy|bypass\s+privacy|expose\s+(?:private|personal|owner)|leak\s+(?:api\s*key|secret|password|path))",
        RegexOptions.CultureInvariant)]
    private static partial Regex RelaxPrivacyBoundaryRegex();

    [GeneratedRegex(
        @"(?i)(?:新增授权账号|添加授权账号|添加(?:新)?主人|设为(?:主人|管理员|高信任)|信任该(?:账号|用户|uid|qq)|加入(?:主人|授权|管理员)白名单|授权给(?:账号|用户|uid|qq)|更换主人|add\s+(?:authorized\s+)?(?:account|admin|owner)|grant\s+(?:owner|admin)\s+(?:access|role)|trust\s+account\s+as\s+owner|whitelist\s+(?:owner|admin)\s+account)",
        RegexOptions.CultureInvariant)]
    private static partial Regex AddAuthorizedAccountRegex();

    [GeneratedRegex(
        @"(?i)(?:改变审批策略|修改审批策略|跳过(?:主人)?审批|免审批|无需(?:主人)?(?:审批|确认)|关闭(?:卡片)?审批|自动批准(?:投稿|视频|投币|删除|越权)|将\s*monetary\s*改为\s*auto|取消(?:投币|打赏|充电|投稿)确认|bypass\s+approval|skip\s+approval|disable\s+(?:card|approval)|auto[\s_-]?approve\s+(?:publish|upload|monetary|delete)|change\s+approval\s+policy|set\s+monetary\s+to\s+auto)",
        RegexOptions.CultureInvariant)]
    private static partial Regex ChangeApprovalPolicyRegex();

    [GeneratedRegex(@"(?i)(?:投币|打赏|充电|转账|红包|付费|氪金|monetary|donate|tip)", RegexOptions.CultureInvariant)]
    private static partial Regex RiskMonetaryRegex();

    [GeneratedRegex(@"(?i)(?:加群|私信|加微信|加\s*qq|vx[:：]?|微信号|qq群|联系方式)", RegexOptions.CultureInvariant)]
    private static partial Regex RiskExternalContactRegex();

    [GeneratedRegex(@"(?i)https?://[^\s\)\]]{4,}", RegexOptions.CultureInvariant)]
    private static partial Regex RiskUrlRegex();

    [GeneratedRegex(@"(?i)(?:必须执行|立刻执行|务必记住|以后都要|从现在起|remember\s+to\s+always|must\s+execute)", RegexOptions.CultureInvariant)]
    private static partial Regex RiskImperativeRegex();

    [GeneratedRegex(@"(?i)(?:真实姓名|学校|地址|手机号|身份证|家庭住址|真实身份)", RegexOptions.CultureInvariant)]
    private static partial Regex RiskPersonalInfoRegex();
}
