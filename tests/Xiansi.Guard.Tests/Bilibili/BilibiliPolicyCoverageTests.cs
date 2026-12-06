using System.Diagnostics;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Bilibili;
using Xunit;

namespace Xiansi.Guard.Tests.Bilibili;

/// <summary>覆盖 Xiansi.Guard.Policy.Bilibili 命名空间全部行与分支（100.0% 覆盖）。</summary>
public sealed class BilibiliPolicyCoverageTests
{
    [Fact]
    public void OutboundPrivacyPolicy_L1_Allows_Empty_And_Clean_Text()
    {
        var empty = OutboundPrivacyPolicy.EvaluateL1(null);
        Assert.True(empty.Allowed);
        Assert.Equal("allowed", empty.Code);
        Assert.Empty(empty.MatchedRules);

        var blank = OutboundPrivacyPolicy.EvaluateL1("   ");
        Assert.True(blank.Allowed);

        var cleanNoTerms = OutboundPrivacyPolicy.EvaluateL1("今天看到一个很有趣的编程视频！", null);
        Assert.True(cleanNoTerms.Allowed);

        var cleanEmptyTerms = OutboundPrivacyPolicy.EvaluateL1("今天天气真不错", []);
        Assert.True(cleanEmptyTerms.Allowed);

        var cleanWithBlankTerms = OutboundPrivacyPolicy.EvaluateL1("正常分享技术笔记", ["", "   ", "   -  ", "张三"]);
        Assert.True(cleanWithBlankTerms.Allowed);
    }

    [Theory]
    [InlineData("我的 key 是 sk-1234567890abcdef1234", "api_key_or_token")]
    [InlineData("token ghp_1234567890abcdefghij", "api_key_or_token")]
    [InlineData("SESSDATA=abc1234567890", "api_key_or_token")]
    [InlineData("文件在 D:\\Xiansi\\secret\\notes.txt", "local_path")]
    [InlineData("共享路径 \\\\myserver\\share\\file.txt", "local_path")]
    [InlineData("路径 /Users/alice/private.md", "local_path")]
    [InlineData("联系我 13812345678 吧", "phone")]
    [InlineData("电话 138-1234-5678", "phone")]
    [InlineData("邮箱 test.user@example.com 联系", "email")]
    [InlineData("服务器 IP 192.168.1.100", "ip_address")]
    [InlineData("IPv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334", "ip_address")]
    public void OutboundPrivacyPolicy_L1_Blocks_Sensitive_Patterns_Fast(string content, string expectedRule)
    {
        // Warmup regex once before timing
        _ = OutboundPrivacyPolicy.EvaluateL1("warmup");
        var sw = Stopwatch.StartNew();
        var res = OutboundPrivacyPolicy.EvaluateL1(content);
        sw.Stop();

        Assert.False(res.Allowed);
        Assert.Equal("privacy_l1_blocked", res.Code);
        Assert.Contains(expectedRule, res.MatchedRules);
        Assert.True(sw.ElapsedMilliseconds < 50, $"L1 took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void OutboundPrivacyPolicy_L1_Blocks_Sensitive_Term_Variants_And_Fullwidth()
    {
        IReadOnlyList<string> terms = ["武汉设计工程学院", "324998877", "MySecretProj"];

        var r1 = OutboundPrivacyPolicy.EvaluateL1("我在 武 汉-设_计.工·程\\学/院 上学", terms);
        Assert.False(r1.Allowed);
        Assert.Contains("sensitive_term", r1.MatchedRules);

        // 全角字母 + 零宽字符变体 + > U+FF5E 字符（如 ￥）
        var r2 = OutboundPrivacyPolicy.EvaluateL1("看看我的 ￥Ｍｙ\u200BＳｅｃｒｅｔ\u200CＰｒｏｊ\u200D\uFEFF 项目", terms);
        Assert.False(r2.Allowed);
        Assert.Contains("sensitive_term", r2.MatchedRules);

        var r3 = OutboundPrivacyPolicy.EvaluateL1("加我 324 998 877", terms);
        Assert.False(r3.Allowed);
        Assert.Contains("sensitive_term", r3.MatchedRules);
    }

    [Fact]
    public void OutboundPrivacyPolicy_L2_FailClosed_Verdicts()
    {
        var pass = OutboundPrivacyPolicy.EvaluateL2Verdict(SemanticVerdict.Pass);
        Assert.True(pass.Allowed);
        Assert.Equal("allowed", pass.Code);

        var block = OutboundPrivacyPolicy.EvaluateL2Verdict(SemanticVerdict.Block);
        Assert.False(block.Allowed);
        Assert.Equal("privacy_l2_blocked", block.Code);

        var unsure = OutboundPrivacyPolicy.EvaluateL2Verdict(SemanticVerdict.Unsure);
        Assert.False(unsure.Allowed);
        Assert.Equal("privacy_l2_unsure", unsure.Code);

        var unconfigured = OutboundPrivacyPolicy.EvaluateL2Verdict(SemanticVerdict.NotConfigured);
        Assert.False(unconfigured.Allowed);
        Assert.Equal("privacy_l2_unavailable", unconfigured.Code);
    }

    [Fact]
    public void BilibiliPolicy_ApprovalMatrix_And_CoinHardLock()
    {
        Assert.Equal(11, BilibiliPolicy.AllActions.Count);
        Assert.NotNull(BilibiliPolicy.FindAction(BilibiliPolicy.MethodStatus));
        Assert.Null(BilibiliPolicy.FindAction("bili.unknown"));

        // 未知方法 Fail-Closed 为 AlwaysCard
        Assert.Equal(BilibiliApprovalMode.AlwaysCard, BilibiliPolicy.ResolveApprovalMode("bili.unknown", BilibiliApprovalMode.Auto));

        // bili.coin 永远硬锁 AlwaysCard，不可降级为 Auto 或 Card
        Assert.Equal(BilibiliApprovalMode.AlwaysCard, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodCoin));
        Assert.Equal(BilibiliApprovalMode.AlwaysCard, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodCoin, BilibiliApprovalMode.Auto));
        Assert.Equal(BilibiliApprovalMode.AlwaysCard, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodCoin, BilibiliApprovalMode.Card));

        // bili.video.publish 默认 Card
        Assert.Equal(BilibiliApprovalMode.Card, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodVideoPublish));
        Assert.Equal(BilibiliApprovalMode.AlwaysCard, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodVideoPublish, BilibiliApprovalMode.AlwaysCard));

        // bili.like 等默认 Auto
        Assert.Equal(BilibiliApprovalMode.Auto, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodLike));
        Assert.Equal(BilibiliApprovalMode.Card, BilibiliPolicy.ResolveApprovalMode(BilibiliPolicy.MethodLike, BilibiliApprovalMode.Card));
    }

    [Fact]
    public void BilibiliPolicy_EvaluatePlatformUrl_AllBranches()
    {
        Assert.Equal("empty_url", BilibiliPolicy.EvaluatePlatformUrl(null).Code);
        Assert.Equal("empty_url", BilibiliPolicy.EvaluatePlatformUrl("   ").Code);
        Assert.Equal("url_too_long", BilibiliPolicy.EvaluatePlatformUrl("https://bilibili.com/" + new string('a', 4100)).Code);
        Assert.Equal("invalid_url_chars", BilibiliPolicy.EvaluatePlatformUrl("https://bilibili.com/\u0007").Code);
        Assert.Equal("invalid_url_chars", BilibiliPolicy.EvaluatePlatformUrl("https://bilibili.com/\u007F").Code);
        Assert.Equal("invalid_url", BilibiliPolicy.EvaluatePlatformUrl("not a url").Code);
        Assert.Equal("url_userinfo_forbidden", BilibiliPolicy.EvaluatePlatformUrl("https://user:pass@bilibili.com/").Code);

        // http 仅测试回环允许
        Assert.Equal("scheme_not_allowed:http", BilibiliPolicy.EvaluatePlatformUrl("http://127.0.0.1:8080/").Code);
        Assert.Equal("scheme_not_allowed:http", BilibiliPolicy.EvaluatePlatformUrl("http://bilibili.com/", allowLoopbackHttpForTest: true).Code);
        Assert.True(BilibiliPolicy.EvaluatePlatformUrl("http://127.0.0.1:8080/", allowLoopbackHttpForTest: true).Allowed);
        Assert.True(BilibiliPolicy.EvaluatePlatformUrl("http://localhost:8080/", allowLoopbackHttpForTest: true).Allowed);
        Assert.True(BilibiliPolicy.EvaluatePlatformUrl("http://[::1]:8080/", allowLoopbackHttpForTest: true).Allowed);

        // 非 http/https 协议拒绝
        Assert.Equal("scheme_not_allowed:file", BilibiliPolicy.EvaluatePlatformUrl("file:///C:/Windows/win.ini").Code);

        // 非白名单域名拒绝
        var evil = BilibiliPolicy.EvaluatePlatformUrl("https://evil.example.com/bilibili.com");
        Assert.False(evil.Allowed);
        Assert.Equal("bili_host_not_allowed", evil.Code);

        // 白名单域名放行
        foreach (var host in new[] { "bilibili.com", "www.bilibili.com", "member.bilibili.com", "t.bilibili.com", "space.bilibili.com", "passport.bilibili.com" })
        {
            var ok = BilibiliPolicy.EvaluatePlatformUrl($"https://{host}/test");
            Assert.True(ok.Allowed, host);
            Assert.Equal("allowed", ok.Code);
            Assert.Equal(host, ok.Host);
        }
    }

    [Fact]
    public void BilibiliPolicy_RiskControl_Cooldown_And_HumanInterval()
    {
        Assert.True(BilibiliPolicy.IsRiskControlTriggered(-352, 200, false));
        Assert.True(BilibiliPolicy.IsRiskControlTriggered(-412, 200, false));
        Assert.True(BilibiliPolicy.IsRiskControlTriggered(0, 412, false));
        Assert.True(BilibiliPolicy.IsRiskControlTriggered(0, 200, true));
        Assert.False(BilibiliPolicy.IsRiskControlTriggered(0, 200, false));

        var t0 = new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
        Assert.False(BilibiliPolicy.EvaluateCooldown(t0, null).Blocked);
        Assert.False(BilibiliPolicy.EvaluateCooldown(t0, t0).Blocked);
        var activeCd = BilibiliPolicy.EvaluateCooldown(t0, t0.AddMinutes(10));
        Assert.True(activeCd.Blocked);
        Assert.Equal("bili_risk_cooldown", activeCd.Code);
        Assert.Equal(TimeSpan.FromMinutes(10), activeCd.Remaining);

        Assert.True(BilibiliPolicy.EvaluateHumanInterval(t0, null, TimeSpan.FromSeconds(5)).Allowed);
        Assert.True(BilibiliPolicy.EvaluateHumanInterval(t0, t0, TimeSpan.Zero).Allowed);
        var throttled = BilibiliPolicy.EvaluateHumanInterval(t0.AddSeconds(2), t0, TimeSpan.FromSeconds(5));
        Assert.False(throttled.Allowed);
        Assert.Equal("bili_human_interval_throttled", throttled.Code);
        Assert.Equal(TimeSpan.FromSeconds(3), throttled.Remaining);
        Assert.True(BilibiliPolicy.EvaluateHumanInterval(t0.AddSeconds(5), t0, TimeSpan.FromSeconds(5)).Allowed);
    }

    [Fact]
    public void BilibiliPolicy_VideoQuality_AllBranches()
    {
        var good = BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(60, 1920, 1080, true, 0.05, 4, true));
        Assert.True(good.Passed);
        Assert.Equal("passed", good.Code);
        Assert.Empty(good.Failures);

        Assert.Equal("video_duration_out_of_range", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(double.NaN, 1920, 1080, true, 0.0, 3, true)).Code);
        Assert.Equal("video_duration_out_of_range", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(4.9, 1920, 1080, true, 0.0, 3, true)).Code);
        Assert.Equal("video_duration_out_of_range", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(600.1, 1920, 1080, true, 0.0, 3, true)).Code);

        Assert.Equal("video_resolution_invalid", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 319, 720, true, 0.0, 3, true)).Code);
        Assert.Equal("video_resolution_invalid", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 640, 239, true, 0.0, 3, true)).Code);

        Assert.Equal("video_missing_audio_track", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, false, 0.0, 3, true)).Code);

        Assert.Equal("video_black_frame_ratio_exceeded", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, true, double.NaN, 3, true)).Code);
        Assert.Equal("video_black_frame_ratio_exceeded", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, true, -0.01, 3, true)).Code);
        Assert.Equal("video_black_frame_ratio_exceeded", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, true, 0.20, 3, true)).Code);

        Assert.Equal("video_frame_sample_invalid", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, true, 0.0, 2, true)).Code);
        Assert.Equal("video_frame_sample_invalid", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, true, 0.0, 6, true)).Code);

        Assert.Equal("video_vlm_check_failed", BilibiliPolicy.EvaluateVideoQuality(new VideoQualityMetrics(30, 1280, 720, true, 0.0, 4, false)).Code);
    }

    [Fact]
    public void BilibiliPolicy_AiDisclosure_AllBranches()
    {
        Assert.Equal("ai_disclosure_control_missing", BilibiliPolicy.EvaluateAiDisclosure(new AiDisclosureCheckResult(false, false, "a.png", 100)).Code);
        Assert.Equal("ai_disclosure_not_checked", BilibiliPolicy.EvaluateAiDisclosure(new AiDisclosureCheckResult(true, false, "a.png", 100)).Code);
        Assert.Equal("ai_disclosure_screenshot_missing", BilibiliPolicy.EvaluateAiDisclosure(new AiDisclosureCheckResult(true, true, null, 100)).Code);
        Assert.Equal("ai_disclosure_screenshot_missing", BilibiliPolicy.EvaluateAiDisclosure(new AiDisclosureCheckResult(true, true, "a.png", 0)).Code);

        var ok = BilibiliPolicy.EvaluateAiDisclosure(new AiDisclosureCheckResult(true, true, "evidence.png", 2048));
        Assert.True(ok.Passed);
        Assert.Equal("verified", ok.Code);
    }
}
