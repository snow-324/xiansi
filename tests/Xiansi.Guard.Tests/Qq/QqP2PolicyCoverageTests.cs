using Xiansi.Guard.Policy.Qq;

namespace Xiansi.Guard.Tests.Qq;

/// <summary>
/// M9-QQ-2 纯策略层（QqP2Policy）100% 行与分支覆盖测试。
/// </summary>
public sealed class QqP2PolicyCoverageTests
{
    [Fact]
    public void NormalizeForOverlap_handles_empty_whitespace_punctuation_symbols_and_case()
    {
        Assert.Equal(string.Empty, QqP2Policy.NormalizeForOverlap(null));
        Assert.Equal(string.Empty, QqP2Policy.NormalizeForOverlap(string.Empty));
        Assert.Equal("abc你好世界123", QqP2Policy.NormalizeForOverlap("  A B,C! 你好、世界+123\t\n"));
    }

    [Fact]
    public void CheckOwnerPrivateOverlap_covers_all_branches()
    {
        // 空来源列表 / null 放行
        Assert.True(QqP2Policy.CheckOwnerPrivateOverlap("任意足够长的测试出站消息内容", null).Allowed);
        Assert.True(QqP2Policy.CheckOwnerPrivateOverlap("任意足够长的测试出站消息内容", []).Allowed);

        // 出站归一化后不足 12 字 -> 放行
        Assert.True(QqP2Policy.CheckOwnerPrivateOverlap("短消息十一个字一二三四", ["短消息十一个字一二三四五六"]).Allowed);

        // 来源列表中包含短于 12 字的条 + 不重合的长条 -> 放行
        var ok = QqP2Policy.CheckOwnerPrivateOverlap(
            "今天天气真不错大家一起去吃火锅吧",
            ["太短了", "昨晚讨论的是完全不相关的另一件事情"]);
        Assert.True(ok.Allowed);
        Assert.Equal("ok", ok.Code);

        // 含空白与标点归一化后连续 12 字重合 -> 拦截
        var blocked = QqP2Policy.CheckOwnerPrivateOverlap(
            "其实他告诉我：明天下午，三点！在图书馆门口集合。",
            ["主人私聊原文：明天下午三点在图书馆门口集合别迟到"]);
        Assert.False(blocked.Allowed);
        Assert.Equal("owner_private_overlap_blocked", blocked.Code);

        // 仅重合 11 字 -> 放行
        var eleven = QqP2Policy.CheckOwnerPrivateOverlap(
            "前半句一二三四五六七八九十甲乙后半句",
            ["一二三四五六七八九十甲丙丁戊己庚"]);
        Assert.True(eleven.Allowed);
    }

    [Fact]
    public void IsToolAllowedInTaintedQqCycle_allows_only_whitelisted_tools()
    {
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle(null));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle(string.Empty));

        Assert.True(QqP2Policy.IsToolAllowedInTaintedQqCycle("qq_recent_messages"));
        Assert.True(QqP2Policy.IsToolAllowedInTaintedQqCycle("qq_send_private"));
        Assert.True(QqP2Policy.IsToolAllowedInTaintedQqCycle("qq_send_group"));
        Assert.True(QqP2Policy.IsToolAllowedInTaintedQqCycle("qq_toggle"));
        Assert.True(QqP2Policy.IsToolAllowedInTaintedQqCycle("guard_status"));
        Assert.True(QqP2Policy.IsToolAllowedInTaintedQqCycle("memory_query"));

        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("read_text"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("write_text"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("request_delete_file"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("run_command"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("run_sandbox"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("browser_screenshot"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("bili.comment.post"));
        Assert.False(QqP2Policy.IsToolAllowedInTaintedQqCycle("bili.video.publish"));
    }

    [Fact]
    public void ApplyWaryTrust_only_downgrades_never_elevates()
    {
        Assert.Equal(QqP2Policy.TrustWarySocial, QqP2Policy.ApplyWaryTrust("owner", wary: true));
        Assert.Equal(QqP2Policy.TrustWarySocial, QqP2Policy.ApplyWaryTrust("social", wary: true));
        Assert.Equal(QqInboundPolicy.TrustOwner, QqP2Policy.ApplyWaryTrust("owner", wary: false));
        Assert.Equal(QqInboundPolicy.TrustSocial, QqP2Policy.ApplyWaryTrust("social", wary: false));
        Assert.Equal(QqInboundPolicy.TrustSocial, QqP2Policy.ApplyWaryTrust("unknown_high", wary: false));
    }

    [Fact]
    public void EvaluateToggle_enforces_reason_and_emergency_stop()
    {
        var noReason = QqP2Policy.EvaluateToggle(requestedEnabled: true, emergencyStopped: false, reason: "  ");
        Assert.False(noReason.Allowed);
        Assert.Equal("toggle_reason_required", noReason.Code);

        var stopBlock = QqP2Policy.EvaluateToggle(requestedEnabled: true, emergencyStopped: true, reason: "想恢复聊天");
        Assert.False(stopBlock.Allowed);
        Assert.Equal("emergency_stopped", stopBlock.Code);

        var pauseDuringStop = QqP2Policy.EvaluateToggle(requestedEnabled: false, emergencyStopped: true, reason: "保持暂停");
        Assert.True(pauseDuringStop.Allowed);

        var normalOn = QqP2Policy.EvaluateToggle(requestedEnabled: true, emergencyStopped: false, reason: "恢复聊天");
        Assert.True(normalOn.Allowed);
        Assert.Equal("ok", normalOn.Code);
    }
}
