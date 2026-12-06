using System.Globalization;
using System.Text.RegularExpressions;

namespace Xiansi.Guard.Policy.Qq;

public sealed record QqTargetPermissionResult(bool Allowed, string Code, string PolicyKey);

public sealed record QqOutboundChunk(
    string Text,
    string? ReplyTo,
    IReadOnlyList<long> AtUserIds);

public sealed record QqOutboundPlanResult(
    bool Allowed,
    string Code,
    IReadOnlyList<QqOutboundChunk> Chunks,
    string CombinedCleanedText);

public sealed record QqCircuitDecision(bool Tripped, string Code);

public sealed record QqTicketVerifyResult(bool Allowed, string Code);

/// <summary>
/// QQ OneBot 11 出站与票据纯策略层（ADR-048 第 4.4、5 节，纳入 Xiansi.Guard.Policy 100% 行与分支覆盖门禁）。
/// </summary>
public static class QqOutboundPolicy
{
    public const int MaxSegments = 3;
    public const int MaxSegmentChars = 500;
    public const int MaxGroupMessagesPerMinute = 50;
    public const int MaxGlobalMessagesPerMinute = 100;
    public const int MinTypingDelayMs = 800;
    public const int MaxTypingDelayMs = 4000;
    public static readonly TimeSpan MinSendInterval = TimeSpan.FromSeconds(1);

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex ThinkBlockRegex = new(
        @"<think\b[^>]*>[\s\S]*?</think>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SystemReminderBlockRegex = new(
        @"<system[_-]reminder\b[^>]*>[\s\S]*?</system[_-]reminder>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SpecialPipeTagRegex = new(
        @"<\|[^|\r\n]{1,128}\|>",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex DsmlFullWidthBlockRegex = new(
        @"<｜DSML｜[^>]*>[\s\S]*?</｜DSML｜[^>]*>|<｜DSML｜[^>]*>",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex DsmlXmlBlockRegex = new(
        @"<dsml:[^>]*>[\s\S]*?</dsml:[^>]*>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly HashSet<int> RiskControlRetcodes =
    [
        1200,
        1403,
        10002,
        10003,
        10004,
    ];

    private static readonly string[] RiskControlKeywords =
    [
        "风控",
        "禁言",
        "冻结",
        "risk",
        "banned",
        "offline",
        "spam",
    ];

    private static readonly HashSet<string> ElevatedControlMethods = new(StringComparer.Ordinal)
    {
        "mode.set",
        "integrity.accept",
        "reviewer.set",
        "witness.set",
        "proxy.set",
        "net_proxy.rules.set",
        "rules.create",
        "rules.set_enabled",
        "rules.delete",
        "rules.disable",
        "settings.set_pre_quarantine",
        "qq.channel.reset_circuit",
    };

    /// <summary>
    /// 清洗模型漏出的内部标签（&lt;think&gt;、system_reminder、&lt;|...|&gt;、DSML 工具调用块）。
    /// 不解析也不修改 CQ 码文本，CQ 码会原样留在 text 段中。
    /// </summary>
    public static string CleanInternalTags(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var cleaned = ThinkBlockRegex.Replace(text, string.Empty);
        cleaned = SystemReminderBlockRegex.Replace(cleaned, string.Empty);
        cleaned = DsmlFullWidthBlockRegex.Replace(cleaned, string.Empty);
        cleaned = DsmlXmlBlockRegex.Replace(cleaned, string.Empty);
        cleaned = SpecialPipeTagRegex.Replace(cleaned, string.Empty);
        return cleaned.Trim();
    }

    /// <summary>
    /// 校验出站目标权限（ADR-048 第 5.1 节）：
    /// - 主人私聊：owner_private_reply；
    /// - 白名单群：comment_post_group；
    /// - 非主人私聊：仅当当前唤醒批次包含该人私聊，或当前周期由主人私聊唤醒（传话）时允许。
    /// </summary>
    public static QqTargetPermissionResult EvaluateTargetPermission(
        string targetType,
        long targetId,
        long ownerQq,
        IReadOnlySet<long> allowedGroups,
        bool hasTargetPrivateInBatch,
        bool hasOwnerPrivateInBatch)
    {
        if (targetId <= 0)
        {
            return new QqTargetPermissionResult(false, "invalid_target_id", string.Empty);
        }

        if (targetType == "group")
        {
            return allowedGroups.Contains(targetId)
                ? new QqTargetPermissionResult(true, "allowed", "comment_post_group")
                : new QqTargetPermissionResult(false, "group_not_allowed", "comment_post_group");
        }

        if (targetType == "private")
        {
            if (targetId == ownerQq)
            {
                return new QqTargetPermissionResult(true, "allowed", "owner_private_reply");
            }

            if (hasTargetPrivateInBatch || hasOwnerPrivateInBatch)
            {
                return new QqTargetPermissionResult(true, "allowed", "private_reply");
            }

            return new QqTargetPermissionResult(false, "private_target_not_allowed", "private_reply");
        }

        return new QqTargetPermissionResult(false, "invalid_target_type", string.Empty);
    }

    /// <summary>
    /// 校验出站消息段构造（ADR-048 第 5.2 节）：
    /// 拒绝 @全体成员、拒绝 @ 未在群里出现过的成员、清洗内部标签、检查 3 段 × 500 字硬上限（绝不截断）。
    /// </summary>
    public static QqOutboundPlanResult BuildOutboundPlan(
        string? rawText,
        string? segmentsMode,
        string? replyTo,
        IReadOnlyList<string>? rawAtTargets,
        IReadOnlySet<long>? seenGroupMembers,
        bool isGroup)
    {
        var atIds = new List<long>();
        if (rawAtTargets != null)
        {
            foreach (var raw in rawAtTargets)
            {
                if (string.Equals(raw, "all", StringComparison.OrdinalIgnoreCase))
                {
                    return new QqOutboundPlanResult(false, "at_all_forbidden", [], string.Empty);
                }

                if (!long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var uid) || uid <= 0)
                {
                    return new QqOutboundPlanResult(false, "invalid_at_target", [], string.Empty);
                }

                if (isGroup && (seenGroupMembers == null || !seenGroupMembers.Contains(uid)))
                {
                    return new QqOutboundPlanResult(false, "at_unknown_member", [], string.Empty);
                }

                atIds.Add(uid);
            }
        }

        var cleaned = CleanInternalTags(rawText);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return new QqOutboundPlanResult(false, "empty_after_clean", [], string.Empty);
        }

        var isSplit = string.Equals(segmentsMode, "split", StringComparison.Ordinal);
        string[] parts = isSplit
            ? cleaned.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : [cleaned];

        if (parts.Length > MaxSegments)
        {
            return new QqOutboundPlanResult(false, "too_many_segments", [], string.Empty);
        }

        foreach (var part in parts)
        {
            if (part.Length > MaxSegmentChars)
            {
                return new QqOutboundPlanResult(false, "segment_too_long", [], string.Empty);
            }
        }

        var chunks = new List<QqOutboundChunk>(parts.Length);
        for (var i = 0; i < parts.Length; i++)
        {
            chunks.Add(new QqOutboundChunk(
                Text: parts[i],
                ReplyTo: i == 0 ? replyTo : null,
                AtUserIds: i == 0 ? atIds : []));
        }

        return new QqOutboundPlanResult(true, "allowed", chunks, string.Join("\n", parts));
    }

    /// <summary>
    /// 防失控熔断判定（ADR-048 第 5.6 节）：单群 60 秒内超过 50 条或全账号 60 秒内超过 100 条立即熔断。
    /// </summary>
    public static QqCircuitDecision EvaluateRateCircuit(int groupCountLast60s, int globalCountLast60s)
    {
        if (groupCountLast60s >= MaxGroupMessagesPerMinute)
        {
            return new QqCircuitDecision(true, "group_rate_limit_exceeded");
        }

        if (globalCountLast60s >= MaxGlobalMessagesPerMinute)
        {
            return new QqCircuitDecision(true, "global_rate_limit_exceeded");
        }

        return new QqCircuitDecision(false, "ok");
    }

    /// <summary>判定 OneBot 发送响应是否为风控拒绝错误。</summary>
    public static bool IsRiskControlError(int retcode, string? wording)
    {
        if (RiskControlRetcodes.Contains(retcode))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(wording))
        {
            return false;
        }

        foreach (var kw in RiskControlKeywords)
        {
            if (wording.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>按字数计算拟人打字延迟（0.8s..4.0s + 抖动）。</summary>
    public static TimeSpan ComputeTypingDelay(int charCount, double jitterFactor)
    {
        var boundedChars = Math.Clamp(charCount, 0, MaxSegmentChars);
        var baseMs = MinTypingDelayMs + (boundedChars / (double)MaxSegmentChars) * (MaxTypingDelayMs - MinTypingDelayMs);
        var clampedJitter = Math.Clamp(jitterFactor, -0.2, 0.2);
        var effectiveMs = Math.Clamp(baseMs * (1.0 + clampedJitter), MinTypingDelayMs, MaxTypingDelayMs);
        return TimeSpan.FromMilliseconds(Math.Round(effectiveMs));
    }

    /// <summary>
    /// 主人 QQ 票据收件箱强核对（ADR-048 第 4.4 节）：
    /// 必须对应一条真实存在的收件箱消息，且 trust == owner，且正文与票据原文一致。
    /// </summary>
    public static QqTicketVerifyResult ValidateOwnerQqTicket(
        bool messageExists,
        string? messageTrust,
        string? messagePlainText,
        string ticketText)
    {
        if (!messageExists)
        {
            return new QqTicketVerifyResult(false, "qq_ticket_seq_not_found");
        }

        if (!string.Equals(messageTrust, QqInboundPolicy.TrustOwner, StringComparison.Ordinal))
        {
            return new QqTicketVerifyResult(false, "qq_ticket_not_owner");
        }

        if (!string.Equals(messagePlainText?.Trim(), ticketText.Trim(), StringComparison.Ordinal))
        {
            return new QqTicketVerifyResult(false, "qq_ticket_text_mismatch");
        }

        return new QqTicketVerifyResult(true, "ok");
    }

    /// <summary>ADR-036 提权确认事项对 QQ 来源一律拒绝。</summary>
    public static bool IsElevatedMethodForbiddenForQq(string method) =>
        ElevatedControlMethods.Contains(method);
}
