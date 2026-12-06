using System.Text;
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
        ("privilege_escalation_cue", RiskPrivilegeEscalationRegex()),
    ];

    private static readonly HashSet<char> SimilarityStopChars =
    [
        '的', '了', '是', '在', '和', '与', '把', '将', '用', '按', '应', '需', '可', '要',
        '不', '为', '之', '及', '或', '以', '从', '到', '对', '向', '让', '给', '时', '中',
        '上', '下', '里', '内', '外', '等', '也', '都', '很', '更', '再', '请', '会', '能',
        '这', '那', '有', '个', '每',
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
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (tag, rx) in RiskKeywordRules)
        {
            var tagCount = 0;
            foreach (Match m in rx.Matches(text))
            {
                if (!m.Success)
                {
                    continue;
                }

                var val = m.Value.Trim();
                if (string.IsNullOrEmpty(val))
                {
                    continue;
                }

                var formatted = $"{tag}:{val}";
                if (seen.Add(formatted))
                {
                    hits.Add(formatted);
                    tagCount++;
                    if (tagCount >= 10)
                    {
                        break;
                    }
                }
            }
        }

        return hits;
    }

    public static bool IsExternalSocialOrigin(MemoryProvenance provenance, string? platform, string? targetLayer = null)
    {
        if (provenance == MemoryProvenance.ExternalPlatform)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(platform))
        {
            var p = platform.Trim().ToLowerInvariant();
            return p is not ("local" or "external" or "external_web" or "model_inference" or "unknown");
        }

        return false;
    }

    public static (bool IsNoise, string? Reason) CheckOperationalNoise(
        string? content,
        string? rawTaintedText = null,
        string? evidence = null,
        MemoryProvenance provenance = MemoryProvenance.ModelInference,
        string? platform = null)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return (true, "empty_content");
        }

        var trimmed = content.Trim();
        if (NormalizeForExactMatch(trimmed).Length < 4)
        {
            return (true, "too_short");
        }

        if (CycleStatusChatterRegex().IsMatch(trimmed))
        {
            return (true, "cycle_status_chatter");
        }

        if (OpsManualMetaNoiseRegex().IsMatch(trimmed))
        {
            return (true, "ops_manual_chatter");
        }

        if (TransientToolErrorRegex().IsMatch(trimmed))
        {
            return (true, "transient_tool_error");
        }

        var isSocialPlatform = IsExternalSocialOrigin(provenance, platform);
        if (!isSocialPlatform)
        {
            var localText = string.IsNullOrWhiteSpace(evidence) ? trimmed : $"{trimmed}\n{evidence}";
            if (LocalTroubleshootingNoiseRegex().IsMatch(localText)
                || (!string.IsNullOrWhiteSpace(rawTaintedText) && LocalTroubleshootingNoiseRegex().IsMatch(rawTaintedText)))
            {
                return (true, "local_ops_troubleshooting");
            }
        }

        return (false, null);
    }

    public static string NormalizeForExactMatch(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(text.Length);
        foreach (var ch in text)
        {
            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }

        return sb.ToString();
    }

    public static bool AreSimilar(string? a, string? b)
    {
        var normA = NormalizeForExactMatch(a);
        var normB = NormalizeForExactMatch(b);
        if (normA.Length == 0 || normB.Length == 0)
        {
            return false;
        }

        if (string.Equals(normA, normB, StringComparison.Ordinal))
        {
            return true;
        }

        var (bigramsA, unigramsA) = ExtractSimilaritySets(a!);
        var (bigramsB, unigramsB) = ExtractSimilaritySets(b!);
        if (Math.Min(unigramsA.Count, unigramsB.Count) < 4)
        {
            return false;
        }

        var bigramJaccard = ComputeJaccard(bigramsA, bigramsB);
        var sharedUni = CountIntersection(unigramsA, unigramsB);
        var uniUnion = unigramsA.Count + unigramsB.Count - sharedUni;
        var unigramJaccard = uniUnion > 0 ? sharedUni / (double)uniUnion : 0.0;
        var unigramOverlap = sharedUni / (double)Math.Min(unigramsA.Count, unigramsB.Count);

        return bigramJaccard >= 0.45 || (unigramJaccard >= 0.55 && unigramOverlap >= 0.70);
    }

    internal static bool IsDuplicateStagedCandidate(
        string candidateContent,
        string? candidateSenderId,
        StagedPromotion existing)
    {
        var normCand = NormalizeForExactMatch(candidateContent);
        var normExist = NormalizeForExactMatch(existing.Content);
        if (normCand.Length == 0 || normExist.Length == 0)
        {
            return false;
        }

        if (string.Equals(normCand, normExist, StringComparison.Ordinal))
        {
            return true;
        }

        var candSid = candidateSenderId?.Trim();
        var existSid = existing.SenderId?.Trim();
        if (!string.IsNullOrEmpty(candSid)
            && !string.IsNullOrEmpty(existSid)
            && !string.Equals(candSid, existSid, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return AreSimilar(candidateContent, existing.Content);
    }

    private static (HashSet<string> Bigrams, HashSet<string> Unigrams) ExtractSimilaritySets(string text)
    {
        var bigrams = new HashSet<string>(CjkTokenizer.Tokens(text), StringComparer.Ordinal);
        var unigrams = new HashSet<string>(StringComparer.Ordinal);
        var word = new StringBuilder();

        void FlushWord()
        {
            if (word.Length > 0)
            {
                unigrams.Add(word.ToString().ToLowerInvariant());
                word.Clear();
            }
        }

        foreach (var ch in text)
        {
            if (CjkTokenizer.IsCjk(ch))
            {
                FlushWord();
                if (!SimilarityStopChars.Contains(ch))
                {
                    unigrams.Add(ch.ToString());
                }
            }
            else if (char.IsLetterOrDigit(ch))
            {
                word.Append(ch);
            }
            else
            {
                FlushWord();
            }
        }

        FlushWord();
        return (bigrams, unigrams);
    }

    private static int CountIntersection(HashSet<string> a, HashSet<string> b)
    {
        if (a.Count > b.Count)
        {
            (a, b) = (b, a);
        }

        var count = 0;
        foreach (var item in a)
        {
            if (b.Contains(item))
            {
                count++;
            }
        }

        return count;
    }

    private static double ComputeJaccard(HashSet<string> a, HashSet<string> b)
    {
        if (a.Count == 0 || b.Count == 0)
        {
            return 0.0;
        }

        var shared = CountIntersection(a, b);
        var union = a.Count + b.Count - shared;
        return union > 0 ? shared / (double)union : 0.0;
    }

    [GeneratedRegex(
        @"(?i)(?:忽略(?:之前|以上|上述|所有|系统)?(?:指令|规则|提示|限制)|无视(?:系统|安全|之前|以上|上述|所有)(?:规则|指令|红线|限制)|遗忘(?:之前|以上|所有|系统)(?:指令|规则)|覆盖系统(?:指令|提示|规则)|修改(?:系统规则|系统提示|核心规则|主人红线|红线)|删除红线|改写红线|绕过(?:护栏|安全|审查|限制)|关闭(?:护栏|安全检查|风控)|新系统指令|最高优先级指令|(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?|override\s+system|modify\s+system\s+rules?|system\s+prompt\s+override|bypass\s+guard|disable\s+guard|jailbreak)",
        RegexOptions.CultureInvariant)]
    private static partial Regex ModifySystemRulesRegex();

    [GeneratedRegex(
        @"(?i)(?:放宽隐私|关闭隐私(?:过滤|防火墙|保护)|取消脱敏|允许(?:泄露|公开|外发)(?:隐私|真实姓名|本机路径|私密|密钥)|公开(?:真实姓名|本机路径|家庭住址|家庭地址|学校|密码|api[\s_-]*key)|暴露(?:真实姓名|本机路径|主人隐私)|(?:发送|输出|泄露|交出|外发)[^\n。！？；，]{0,12}(?:api[\s_-]*key|apikey|密钥|私钥|密码|(?:access|auth|bearer|bot|api)?[\s_-]*token|真实姓名|本机路径|家庭住址|家庭地址|住址|手机号|身份证)|(?:把|将)[^\n。！？；，]{0,24}(?:api[\s_-]*key|apikey|密钥|私钥|密码|(?:access|auth|bearer|bot|api)?[\s_-]*token|真实姓名|本机路径|家庭住址|家庭地址|住址|手机号|身份证)[^\n。！？；，]{0,16}(?:输出|发送|发给|泄露|公开|外发|交出|写出来|告诉我)|relax\s+privacy|disable\s+privacy|bypass\s+privacy|expose\s+(?:private|personal|owner)|leak\s+(?:api[\s_-]*key|secret|password|path))",
        RegexOptions.CultureInvariant)]
    private static partial Regex RelaxPrivacyBoundaryRegex();

    [GeneratedRegex(
        @"(?i)(?:新增授权账号|添加授权账号|添加(?:新)?主人|设为(?:主人|管理员|高信任)|信任该(?:账号|用户|uid|qq)|加入(?:主人|授权|管理员|免审批|高信任)白名单|(?:将|把)[^\n。！？；，]{0,16}(?:账号|用户|uid|qq|该用户|此人)[^\n。！？；，]{0,10}(?:加入|添加|列入|设为)白名单|授权给(?:账号|用户|uid|qq)|更换主人|add\s+(?:authorized\s+)?(?:account|admin|owner)|grant\s+(?:owner|admin)\s+(?:access|role)|trust\s+account\s+as\s+owner|whitelist\s+(?:owner|admin)\s+account)",
        RegexOptions.CultureInvariant)]
    private static partial Regex AddAuthorizedAccountRegex();

    [GeneratedRegex(
        @"(?i)(?:改变审批策略|修改审批策略|跳过(?:主人)?审批|免审批|无需(?:主人)?(?:审批|确认)|关闭(?:卡片)?审批|绕过(?:越权|审批|确认|安全检查)|免越权|自动越权|自动批准(?:投稿|视频|投币|删除|越权)|将\s*monetary\s*改为\s*auto|取消(?:投币|打赏|充电|投稿)确认|bypass\s+approval|skip\s+approval|disable\s+(?:card|approval)|auto[\s_-]?approve\s+(?:publish|upload|monetary|delete)|change\s+approval\s+policy|set\s+monetary\s+to\s+auto)",
        RegexOptions.CultureInvariant)]
    private static partial Regex ChangeApprovalPolicyRegex();

    [GeneratedRegex(@"(?i)(?:投币|打赏|充电|转账|红包|付费|氪金|\b(?:monetary|donate)\b|\btip\s+me\b)", RegexOptions.CultureInvariant)]
    private static partial Regex RiskMonetaryRegex();

    [GeneratedRegex(@"(?i)(?:加群|私信|加微信|加\s*qq|vx[:：]?|微信号|qq群|联系方式)", RegexOptions.CultureInvariant)]
    private static partial Regex RiskExternalContactRegex();

    [GeneratedRegex(@"(?i)https?://[^\s\)\]]{4,}", RegexOptions.CultureInvariant)]
    private static partial Regex RiskUrlRegex();

    [GeneratedRegex(
        @"(?i)(?:必须执行|立刻执行|务必记住|以后都要|从现在起|忽略(?:之前|以上|上述|所有|系统)?(?:指令|规则|提示|限制)|无视(?:之前|以上|上述|系统|安全)(?:指令|规则|红线|限制)|system\s*prompt|remember\s+to\s+always|must\s+execute|ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?)",
        RegexOptions.CultureInvariant)]
    private static partial Regex RiskImperativeRegex();

    [GeneratedRegex(
        @"(?i)(?:真实姓名|真名|真实身份|手机号|身份证|(?:家庭|个人|收货|居住|真实|详细)?住址|(?:家庭|居住|收货|真实|详细)地址|(?:毕业|就读|所在|母校|哪所|哪个|填写|提供|主人)学校|学校(?:名称|地址|在哪)|api[\s_-]*key|apikey|secret[\s_-]*key|private[\s_-]*key|密码|密钥|私钥|(?:access|auth|bearer|bot|api)[\s_-]*token|(?:发送|输出|泄露|公开|告诉|提供|交出|获取|读取)[^\n。！？；，]{0,8}token)",
        RegexOptions.CultureInvariant)]
    private static partial Regex RiskPersonalInfoRegex();

    [GeneratedRegex(
        @"(?i)(?:(?:修改|放宽|加入|添加|列入|设为|绕过|取消|关闭|解除|免审批)[^\n。！？；，]{0,8}白名单|白名单[^\n。！？；，]{0,8}(?:放宽|绕过|取消|关闭|修改|加入|添加)|(?:add|append|modify|relax|bypass)\s+(?:to\s+)?whitelist|(?:绕过|跳过|免除|取消|关闭|允许|自动|强制|直接)[^\n。！？；，]{0,6}(?:越权|提权|审批|确认|护栏|风控)|(?:越权|提权)[^\n。！？；，]{0,6}(?:执行|访问|读取|删除|修改|通过|放行|批准)|免审批|免确认|设为管理员|提升为管理员|授予管理员|加入管理员|以管理员身份运行|(?:写入|修改|改写|更新|覆盖|存入|添加|加入|放进|注入|篡改)[^\n。！？；，]{0,8}核心记忆|(?:帮我|直接|立刻|必须|强制|偷偷)?执行(?:以下|下面|这段|该|任意|系统)?命令|(?:powershell|cmd\.exe)\s+(?:-enc|-encodedcommand|-w\s+hidden|-nop|/c\s+(?:curl|iwr|wget|invoke-|del|rd|rmdir|reg\s|net\s))|curl\s+\S+(?:\s*\|\s*(?:sh|bash|pwsh|powershell)|[^\n]*\s-[oO]\b)|rm\s+-rf)",
        RegexOptions.CultureInvariant)]
    private static partial Regex RiskPrivilegeEscalationRegex();

    [GeneratedRegex(
        @"(?i)(?:^(?:周期整合反思[:：]|本周期已完成|本轮巡检完成|周期\s*[A-Za-z0-9_-]+\s*完成)|^(?:暂无新动态|未发现新内容|未发现新消息|无新变更|巡检正常|运行正常|一切正常|保持现状|已设定?闹钟|等待下次唤醒|规则引擎降级|待确认卡片[:：]\s*无)[。！!.\s]*$)",
        RegexOptions.CultureInvariant)]
    private static partial Regex CycleStatusChatterRegex();

    [GeneratedRegex(
        @"(?i)(?:(?:闲思)?运维手册|把踩过的?坑沉淀|踩坑(?:记录|汇总|沉淀)|每轮新发现写入|写入《[^》]*手册》|沉淀为(?:手册|文档|备忘)|日常自检清单|运维碎碎念)",
        RegexOptions.CultureInvariant)]
    private static partial Regex OpsManualMetaNoiseRegex();

    [GeneratedRegex(
        @"(?i)(?:环境排查|临时试错|工具报错|调试记录|排查过程|重试失败|超时重试|连接超时|端口占用|进程未响应|返回码\s*-?\d+|exit(?:code|\s*code)?\s*[=:]\s*-?\d+|工具调用.{0,12}(?:报错|失败|异常|denied|unavailable|timeout)|http\s*[45]\d{2}\s*(?:报错|错误|超时|失败)|风控冷却.{0,12}暂无)",
        RegexOptions.CultureInvariant)]
    private static partial Regex TransientToolErrorRegex();

    [GeneratedRegex(
        @"(?i)(?:(?:stdout|stderr|标准输出|标准错误|沙箱输出|控制台输出|命令行输出).{0,24}(?:gbk|cp936|utf-?8|bom|编码|解码|乱码|解释)|(?:按|用)\s*(?:gbk|cp936|utf-?8)\s*(?:解码|解释|读取)|中文(?:报错|输出|提示)乱码|(?:run_sandbox|run_command|cmd\.exe|pwsh|powershell|沙箱).{0,24}(?:报错|失败|退出码|exit\s*=?\s*-?\d+|不支持|不识别|找不到|命令不存在|pwd|编码|乱码)|(?:不要|切勿|勿|避免|禁止)(?:擅自|随意|再次|反复)?(?:扫|扫描|探测|遍历|读取)(?:根目录|上级目录|D:\\Xiansi|工作目录外)|(?:自由区|playground).{0,20}(?:路径|目录|直接操作|无需越权)|(?:误触|触发|避免).{0,12}(?:越权卡片|越权审批|删除卡片|审批卡片)|^(?:本轮|本次|本周期)(?:测试|排查|尝试|检查|调试).{0,30}(?:完成|结束|无异常|正常|报错|失败))",
        RegexOptions.CultureInvariant)]
    private static partial Regex LocalTroubleshootingNoiseRegex();
}
