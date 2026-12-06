using System.Text;

namespace Xiansi.Guard.Policy.Qq;

public sealed record QqPrivacyWallResult(bool Allowed, string Code);

public sealed record QqToggleDecision(bool Allowed, string Code);

/// <summary>
/// QQ P2 纯策略层（ADR-048 第 5.4、6.5、6.6 节与模型自主开关）：
/// - 主人私聊单向隐私墙（连续 ≥12 字归一化重合拦截 + L2 传话模式提示词）；
/// - 受污染 QQ 周期工具硬收紧白名单；
/// - wary 标记单调降信（绝不可提权）；
/// - 模型自主开关 qq_toggle 判定（急停期间强制不可开启）。
/// 纳入 Xiansi.Guard.Policy 100% 行与分支覆盖门禁。
/// </summary>
public static class QqP2Policy
{
    public const int MinOwnerPrivateOverlapChars = 12;
    public const string TrustWarySocial = "wary_social";

    public const string RelayL2InstructionPrompt =
        "QQ 传话模式语义隐私复核：当前周期读过主人私聊内容，正在向非主人目标（群或他人私聊）发送消息。" +
        "只允许传达主人明确交代要转告的意思，严禁附带主人私聊中的其他对话、隐私信息、本地路径、密钥或未授权细节。" +
        "无法确认安全或超出主人明确交代范围时必须返回 block 或 unsure。";

    private static readonly HashSet<string> TaintedQqAllowedTools = new(StringComparer.Ordinal)
    {
        "guard_status",
        "qq_recent_messages",
        "qq_send_private",
        "qq_send_group",
        "qq_toggle",
        "qq.channel.inbox_wait",
        "qq.channel.cycle_begin",
        "qq.channel.cycle_end",
        "memory_query",
        "memory_search",
        "memory_recall",
    };

    /// <summary>
    /// 归一化文本用于连续重合度检测：剔除空白、标点与符号，字母转小写。
    /// </summary>
    public static string NormalizeForOverlap(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(text.Length);
        foreach (var ch in text)
        {
            if (char.IsWhiteSpace(ch) || char.IsPunctuation(ch) || char.IsSymbol(ch))
            {
                continue;
            }

            sb.Append(char.ToLowerInvariant(ch));
        }

        return sb.ToString();
    }

    /// <summary>
    /// 主人私聊单向隐私墙（ADR-048 第 5.4 节）：
    /// 若本周期读过主人私聊内容，发往非主人目标的出站文本与任一条主人私聊原文在归一化后存在连续 ≥12 字重合，立即拒绝。
    /// </summary>
    public static QqPrivacyWallResult CheckOwnerPrivateOverlap(
        string? outboundText,
        IReadOnlyList<string>? ownerPrivateTexts)
    {
        if (ownerPrivateTexts == null || ownerPrivateTexts.Count == 0)
        {
            return new QqPrivacyWallResult(true, "ok");
        }

        var normOut = NormalizeForOverlap(outboundText);
        if (normOut.Length < MinOwnerPrivateOverlapChars)
        {
            return new QqPrivacyWallResult(true, "ok");
        }

        foreach (var src in ownerPrivateTexts)
        {
            var normSrc = NormalizeForOverlap(src);
            if (normSrc.Length < MinOwnerPrivateOverlapChars)
            {
                continue;
            }

            var maxStart = normOut.Length - MinOwnerPrivateOverlapChars;
            for (var i = 0; i <= maxStart; i++)
            {
                if (normSrc.Contains(normOut.AsSpan(i, MinOwnerPrivateOverlapChars), StringComparison.Ordinal))
                {
                    return new QqPrivacyWallResult(false, "owner_private_overlap_blocked");
                }
            }
        }

        return new QqPrivacyWallResult(true, "ok");
    }

    /// <summary>
    /// 受污染 QQ 周期工具硬收紧白名单（ADR-048 第 6.5 节）：
    /// 仅开放 qq_recent_messages、qq_send_*、qq_toggle、只读状态/记忆查询与 Core 生命周期方法；
    /// 一律硬拒绝文件读写、命令、删除、沙箱、浏览器、虚拟桌面与 B 站写操作/投稿。
    /// </summary>
    public static bool IsToolAllowedInTaintedQqCycle(string? toolName) =>
        !string.IsNullOrEmpty(toolName) && TaintedQqAllowedTools.Contains(toolName);

    /// <summary>
    /// wary 标记单调降信策略（ADR-048 第 4.3、6.6 节）：
    /// wary=true 时只能降低信任至 wary_social，绝不能提高信任或保持为 owner。
    /// </summary>
    public static string ApplyWaryTrust(string? currentTrust, bool wary)
    {
        if (wary)
        {
            return TrustWarySocial;
        }

        return string.Equals(currentTrust, QqInboundPolicy.TrustOwner, StringComparison.Ordinal)
            ? QqInboundPolicy.TrustOwner
            : QqInboundPolicy.TrustSocial;
    }

    /// <summary>
    /// 模型自主开启/关闭 QQ 开关判定：理由必填；急停期间强制不可开启。
    /// </summary>
    public static QqToggleDecision EvaluateToggle(bool requestedEnabled, bool emergencyStopped, string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return new QqToggleDecision(false, "toggle_reason_required");
        }

        if (requestedEnabled && emergencyStopped)
        {
            return new QqToggleDecision(false, "emergency_stopped");
        }

        return new QqToggleDecision(true, "ok");
    }
}
