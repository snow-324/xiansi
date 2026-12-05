using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Bilibili;

namespace Xiansi.Guard.Bilibili;

/// <summary>出站双层隐私防火墙接口（L1 确定性硬拦截 + L2 轻量语义隐私复核，Fail-Closed）。</summary>
public interface IOutboundPrivacyFirewall
{
    OutboundPrivacyResult CheckOutbound(
        string channelAction,
        string target,
        string content,
        bool requireL2,
        TimeSpan? l2Budget = null);
}

/// <summary>
/// 出站双层隐私防火墙实现（Fail-Closed）：
/// 1. L1 确定性硬拦截（&lt;5ms）：调用 OutboundPrivacyPolicy.EvaluateL1；
/// 2. L2 轻量语义隐私复核：复用 Guard 已有 ISemanticReviewer / IBudgetedSemanticReviewer 管线；
///    审核模型未配置、超时、抛出异常或返回 Block/Unsure 时一律 Fail-Closed 阻断。
/// </summary>
public sealed class OutboundPrivacyFirewall : IOutboundPrivacyFirewall
{
    private const string OutboundInstructionPrompt =
        "B站公开发布内容语义隐私复核：严禁直接或间接拼图泄露主人真实姓名、学校、城市、住址、手机号、邮箱、QQ号、本地文件路径、密钥凭据或私密项目信息。无法确认安全时必须返回 block 或 unsure。";

    private readonly ISemanticReviewer _reviewer;
    private readonly IReadOnlyList<string> _sensitiveTerms;
    private readonly TimeSpan _defaultL2Budget;

    public OutboundPrivacyFirewall(
        ISemanticReviewer reviewer,
        IReadOnlyList<string>? sensitiveTerms = null,
        TimeSpan? defaultL2Budget = null)
    {
        _reviewer = reviewer ?? throw new ArgumentNullException(nameof(reviewer));
        _sensitiveTerms = sensitiveTerms ?? [];
        _defaultL2Budget = defaultL2Budget ?? TimeSpan.FromSeconds(8);
    }

    public OutboundPrivacyResult CheckOutbound(
        string channelAction,
        string target,
        string content,
        bool requireL2,
        TimeSpan? l2Budget = null)
    {
        var l1 = OutboundPrivacyPolicy.EvaluateL1(content, _sensitiveTerms);
        if (!l1.Allowed)
        {
            return new OutboundPrivacyResult(
                Allowed: false,
                Code: l1.Code,
                Layer: "L1",
                MatchedRules: l1.MatchedRules,
                Detail: $"L1 blocked outbound content ({string.Join(",", l1.MatchedRules)})");
        }

        if (!requireL2)
        {
            return new OutboundPrivacyResult(true, "allowed", "L1", []);
        }

        if (!_reviewer.IsConfigured)
        {
            var unavail = OutboundPrivacyPolicy.EvaluateL2Verdict(SemanticVerdict.NotConfigured);
            return new OutboundPrivacyResult(
                Allowed: false,
                Code: unavail.Code,
                Layer: "L2",
                MatchedRules: ["l2_reviewer_unconfigured"],
                Detail: "L2 semantic privacy reviewer is not configured (fail-closed)");
        }

        SemanticVerdict verdict;
        try
        {
            var req = new SemanticReviewRequest(
                Kind: "outbound_privacy:" + channelAction,
                Path: target,
                Reason: content,
                InstructionText: OutboundInstructionPrompt);

            var budget = l2Budget ?? _defaultL2Budget;
            verdict = _reviewer is IBudgetedSemanticReviewer budgeted
                ? budgeted.ReviewWithBudget(req, budget)
                : _reviewer.Review(req);
        }
        catch (Exception ex)
        {
            return new OutboundPrivacyResult(
                Allowed: false,
                Code: "privacy_l2_error",
                Layer: "L2",
                MatchedRules: ["l2_exception"],
                Detail: $"L2 semantic privacy reviewer failed (fail-closed): {ex.GetType().Name}");
        }

        var l2 = OutboundPrivacyPolicy.EvaluateL2Verdict(verdict);
        if (!l2.Allowed)
        {
            return new OutboundPrivacyResult(
                Allowed: false,
                Code: l2.Code,
                Layer: "L2",
                MatchedRules: [l2.Code],
                Detail: $"L2 semantic privacy check rejected outbound content: {verdict}");
        }

        return new OutboundPrivacyResult(true, "allowed", "L2", []);
    }
}
