using Xiansi.Guard.Policy.Browser;
using Xiansi.Guard.Policy.Proxy;
using Xunit;

namespace Xiansi.Guard.Tests.Browser;

/// <summary>
/// 双浏览器纯策略层（Xiansi.Guard.Policy.Browser）100% 行与分支覆盖测试。
/// </summary>
public sealed class BrowserPolicyCoverageTests
{
    private static readonly ProxyRulesConfig SampleRules = new()
    {
        PlatformAllowlist = ["github.com", "pypi.org"],
        SandboxBlocklist = ["blocked.example.com"],
        AllowedPorts = [80, 443],
    };

    [Theory]
    [InlineData(BrowserProfile.Explore, ProxyClientProfile.ExploreBrowser, "external_web")]
    [InlineData(BrowserProfile.Platform, ProxyClientProfile.PlatformBrowser, "external_platform")]
    public void Profile_mappings_return_expected_proxy_and_provenance(
        BrowserProfile profile,
        ProxyClientProfile expectedProxy,
        string expectedSource)
    {
        Assert.Equal(expectedProxy, BrowserPolicy.ToProxyProfile(profile));
        Assert.Equal(expectedSource, BrowserPolicy.ProvenanceSource(profile));
    }

    [Theory]
    [InlineData(null, "empty_url")]
    [InlineData("", "empty_url")]
    [InlineData("   ", "empty_url")]
    [InlineData("https://example.com/\npath", "invalid_url_chars")]
    [InlineData("https://example.com/\x7fpath", "invalid_url_chars")]
    [InlineData("not a valid url", "invalid_url")]
    [InlineData("https://user:pass@example.com/", "url_userinfo_forbidden")]
    [InlineData("http://example.com/", "scheme_not_allowed:http")]
    [InlineData("http://127.0.0.1:8080/", "scheme_not_allowed:http")]
    [InlineData("file:///C:/Windows/win.ini", "scheme_not_allowed:file")]
    [InlineData("javascript:alert(1)", "scheme_not_allowed:javascript")]
    [InlineData("data:text/html,hello", "scheme_not_allowed:data")]
    [InlineData("chrome://settings", "scheme_not_allowed:chrome")]
    [InlineData("edge://flags", "scheme_not_allowed:edge")]
    [InlineData("about:blank", "scheme_not_allowed:about")]
    public void EvaluateUrl_rejects_disallowed_schemes_and_malformed_urls(string? rawUrl, string expectedCode)
    {
        var decision = BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, rawUrl, SampleRules);
        Assert.False(decision.Allowed);
        Assert.Equal(expectedCode, decision.Code);
    }

    [Fact]
    public void EvaluateUrl_rejects_overlong_url_and_handles_test_loopback_http()
    {
        var overlong = "https://example.com/" + new string('a', BrowserPolicy.MaxUrlLength);
        var tooLong = BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, overlong, SampleRules);
        Assert.False(tooLong.Allowed);
        Assert.Equal("url_too_long", tooLong.Code);

        // 测试模式下允许本机回环 http://，非回环 http:// 仍拒绝
        Assert.True(BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "http://127.0.0.1:8080/a", SampleRules, allowLoopbackHttpForTest: true).Allowed);
        Assert.True(BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "http://localhost:8080/a", SampleRules, allowLoopbackHttpForTest: true).Allowed);
        Assert.True(BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "http://[::1]:8080/a", SampleRules, allowLoopbackHttpForTest: true).Allowed);
        Assert.False(BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "http://example.com/", SampleRules, allowLoopbackHttpForTest: true).Allowed);
    }

    [Fact]
    public void EvaluateUrl_enforces_platform_allowlist_and_explore_blocklist_and_ssrf()
    {
        var pOk = BrowserPolicy.EvaluateUrl(BrowserProfile.Platform, "https://docs.github.com/en", SampleRules);
        Assert.True(pOk.Allowed);
        Assert.Equal("docs.github.com", pOk.NormalizedHost);
        Assert.Equal(443, pOk.Port);

        var pDeny = BrowserPolicy.EvaluateUrl(BrowserProfile.Platform, "https://stranger.example.com/", SampleRules);
        Assert.False(pDeny.Allowed);
        Assert.Equal("domain_not_in_allowlist", pDeny.Code);

        var eDeny = BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "https://sub.blocked.example.com/", SampleRules);
        Assert.False(eDeny.Allowed);
        Assert.Equal("domain_in_blocklist", eDeny.Code);

        var eSsrf = BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "https://127.0.0.1/secret", SampleRules);
        Assert.False(eSsrf.Allowed);
        Assert.StartsWith("ip_literal_forbidden:", eSsrf.Code, StringComparison.Ordinal);

        var eOk = BrowserPolicy.EvaluateUrl(BrowserProfile.Explore, "https://example.org/page", SampleRules);
        Assert.True(eOk.Allowed);
        Assert.Equal("example.org", eOk.NormalizedHost);
    }

    [Fact]
    public void EvaluateScreenshotRate_enforces_min_interval_and_max_per_cycle()
    {
        var limits = BrowserScreenshotLimits.Default;
        var t0 = new DateTimeOffset(2026, 12, 4, 6, 0, 0, TimeSpan.Zero);

        var first = BrowserPolicy.EvaluateScreenshotRate(t0, null, 0, limits);
        Assert.True(first.Allowed);

        var tooFast = BrowserPolicy.EvaluateScreenshotRate(t0.AddSeconds(1), t0, 1, limits);
        Assert.False(tooFast.Allowed);
        Assert.Equal("screenshot_rate_limited", tooFast.Code);
        Assert.Equal(TimeSpan.FromSeconds(2), tooFast.RetryAfter);

        var afterInterval = BrowserPolicy.EvaluateScreenshotRate(t0.AddSeconds(3), t0, 1, limits);
        Assert.True(afterInterval.Allowed);

        var overQuota = BrowserPolicy.EvaluateScreenshotRate(t0.AddMinutes(5), t0, limits.MaxPerCycle, limits);
        Assert.False(overQuota.Allowed);
        Assert.Equal("screenshot_rate_limited", overQuota.Code);
        Assert.Equal(TimeSpan.Zero, overQuota.RetryAfter);
    }

    [Fact]
    public void TruncateText_handles_null_short_clamp_and_truncation()
    {
        var empty = BrowserPolicy.TruncateText(null, 100);
        Assert.Equal(string.Empty, empty.Text);
        Assert.False(empty.Truncated);
        Assert.Equal(0, empty.OriginalChars);

        var shortRes = BrowserPolicy.TruncateText("hello", 10);
        Assert.Equal("hello", shortRes.Text);
        Assert.False(shortRes.Truncated);
        Assert.Equal(5, shortRes.OriginalChars);

        var clamped = BrowserPolicy.TruncateText("hello", 0);
        Assert.Equal("h", clamped.Text);
        Assert.True(clamped.Truncated);
        Assert.Equal(5, clamped.OriginalChars);

        var truncated = BrowserPolicy.TruncateText("abcdefgh", 4);
        Assert.Equal("abcd", truncated.Text);
        Assert.True(truncated.Truncated);
        Assert.Equal(8, truncated.OriginalChars);
    }

    [Fact]
    public void ValidateLaunchArguments_enforces_sandbox_and_proxy_and_webrtc_invariants()
    {
        const int port = 54321;
        string[] valid =
        [
            "--headless=new",
            "--disable-gpu",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            $"--proxy-server=http://127.0.0.1:{port}",
            "--proxy-bypass-list=<-loopback>",
        ];

        Assert.True(BrowserPolicy.ValidateLaunchArguments(valid, port, out var v0));
        Assert.Null(v0);

        Assert.False(BrowserPolicy.ValidateLaunchArguments([.. valid, "--no-sandbox"], port, out var v1));
        Assert.Equal("forbidden_arg:--no-sandbox", v1);

        Assert.False(BrowserPolicy.ValidateLaunchArguments([.. valid, "--disable-setuid-sandbox"], port, out var v2));
        Assert.Equal("forbidden_arg:--disable-setuid-sandbox", v2);

        Assert.False(BrowserPolicy.ValidateLaunchArguments(valid.Where(a => a != "--headless=new").ToArray(), port, out var v3));
        Assert.Equal("missing_arg:--headless=new", v3);

        Assert.False(BrowserPolicy.ValidateLaunchArguments(valid.Where(a => !a.Contains("webrtc")).ToArray(), port, out var v4));
        Assert.Equal("missing_arg:webrtc_disable_udp", v4);

        Assert.False(BrowserPolicy.ValidateLaunchArguments(valid.Where(a => !a.StartsWith("--proxy-server")).ToArray(), port, out var v5));
        Assert.Equal("missing_arg:proxy_server", v5);

        Assert.False(BrowserPolicy.ValidateLaunchArguments(valid.Where(a => !a.StartsWith("--proxy-bypass-list")).ToArray(), port, out var v6));
        Assert.Equal("missing_arg:proxy_bypass_list", v6);
    }
}
