using System.Text;
using System.Text.RegularExpressions;

namespace Xiansi.Guard.Policy.Bilibili;

public sealed record OutboundPrivacyL1Result(bool Allowed, string Code, IReadOnlyList<string> MatchedRules);

public sealed record OutboundPrivacyL2Result(bool Allowed, string Code);

/// <summary>
/// 出站双层隐私防火墙纯策略层（位于 Xiansi.Guard.Policy 命名空间，保持 100.0% 行与分支覆盖）：
/// - L1 确定性硬拦截（&lt;5ms）：屏蔽 API Key/Token、本地路径、手机号、邮箱、IP、敏感词表变体；
/// - L2 语义复核 Fail-Closed 判定：仅 SemanticVerdict.Pass 放行，Block / Unsure / NotConfigured 一律阻断。
/// </summary>
public static class OutboundPrivacyPolicy
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex ApiKeyRegex = new(
        @"(?:\bsk-[A-Za-z0-9_-]{16,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bBearer\s+[A-Za-z0-9._-]{16,}|(?:SESSDATA|bili_jct|DedeUserID)\s*=\s*[A-Za-z0-9%._-]{6,})",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex LocalPathRegex = new(
        @"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s""'<>|]{2,}|\\\\[A-Za-z0-9._-]+\\[^\s""'<>|]+|/(?:Users|home)/[^\s/]+)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex PhoneRegex = new(
        @"(?<!\d)1[3-9]\d(?:[\s-]?\d){8}(?!\d)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex EmailRegex = new(
        @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex IpRegex = new(
        @"(?:(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:]))",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    /// <summary>L1 确定性硬拦截。返回命中的规则类别（绝不回显命中的敏感明文）。</summary>
    public static OutboundPrivacyL1Result EvaluateL1(string? content, IReadOnlyList<string>? sensitiveTerms = null)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new OutboundPrivacyL1Result(true, "allowed", []);
        }

        var matched = new List<string>();
        if (ApiKeyRegex.IsMatch(content))
        {
            matched.Add("api_key_or_token");
        }

        if (LocalPathRegex.IsMatch(content))
        {
            matched.Add("local_path");
        }

        if (PhoneRegex.IsMatch(content))
        {
            matched.Add("phone");
        }

        if (EmailRegex.IsMatch(content))
        {
            matched.Add("email");
        }

        if (IpRegex.IsMatch(content))
        {
            matched.Add("ip_address");
        }

        if (MatchesSensitiveTerms(content, sensitiveTerms))
        {
            matched.Add("sensitive_term");
        }

        if (matched.Count > 0)
        {
            return new OutboundPrivacyL1Result(false, "privacy_l1_blocked", matched);
        }

        return new OutboundPrivacyL1Result(true, "allowed", []);
    }

    /// <summary>L2 轻量语义隐私复核 Fail-Closed 判定：仅明确 Pass 才放行，其余一律阻断。</summary>
    public static OutboundPrivacyL2Result EvaluateL2Verdict(SemanticVerdict verdict) => verdict switch
    {
        SemanticVerdict.Pass => new OutboundPrivacyL2Result(true, "allowed"),
        SemanticVerdict.Block => new OutboundPrivacyL2Result(false, "privacy_l2_blocked"),
        SemanticVerdict.Unsure => new OutboundPrivacyL2Result(false, "privacy_l2_unsure"),
        _ => new OutboundPrivacyL2Result(false, "privacy_l2_unavailable"),
    };

    /// <summary>归一化文本（全角转半角、小写、去除空白与常见插字分隔符），用于捕获敏感词缩写与插字变体。</summary>
    public static string NormalizeForTermMatch(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (var raw in text)
        {
            var ch = raw is >= '\uFF01' and <= '\uFF5E' ? (char)(raw - 0xFEE0) : raw;
            if (char.IsWhiteSpace(ch) || ch is '-' or '_' or '.' or '·' or '/' or '\\' or '\u200B' or '\u200C' or '\u200D' or '\uFEFF')
            {
                continue;
            }

            sb.Append(char.ToLowerInvariant(ch));
        }

        return sb.ToString();
    }

    private static bool MatchesSensitiveTerms(string content, IReadOnlyList<string>? sensitiveTerms)
    {
        if (sensitiveTerms == null || sensitiveTerms.Count == 0)
        {
            return false;
        }

        var normalizedContent = NormalizeForTermMatch(content);
        foreach (var term in sensitiveTerms)
        {
            if (string.IsNullOrWhiteSpace(term))
            {
                continue;
            }

            var normalizedTerm = NormalizeForTermMatch(term);
            if (normalizedTerm.Length > 0 && normalizedContent.Contains(normalizedTerm, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
