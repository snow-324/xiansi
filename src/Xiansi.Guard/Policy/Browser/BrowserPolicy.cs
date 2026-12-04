using Xiansi.Guard.Policy.Proxy;

namespace Xiansi.Guard.Policy.Browser;

/// <summary>
/// 双浏览器纯策略层（位于 Xiansi.Guard.Policy 命名空间，保持 100.0% 行与分支覆盖）：
/// 1. URL 协议与结构严格校验（仅允许 https://，可选测试回环 http://；拒绝 file/javascript/data/chrome/edge/about/userinfo/控制字符）；
/// 2. 复用 ProxyPolicy 域名归一化与双档位白/黑名单分流（Platform 严格白名单，Explore 黑名单 + SSRF 全拦截）；
/// 3. 截图限帧（最小间隔 + 单周期上限）；
/// 4. 文本提取硬截断上限；
/// 5. 启动参数安全不变量校验（严禁 --no-sandbox，强制无头、禁 WebRTC UDP 与绑定 Guard 代理）。
/// </summary>
public static class BrowserPolicy
{
    public const int MaxUrlLength = 4096;
    public const int DefaultMaxExtractChars = 32_768;
    public const int DefaultMaxTitleChars = 512;

    public static ProxyClientProfile ToProxyProfile(BrowserProfile profile) =>
        profile == BrowserProfile.Platform
            ? ProxyClientProfile.PlatformBrowser
            : ProxyClientProfile.ExploreBrowser;

    public static string ProvenanceSource(BrowserProfile profile) =>
        profile == BrowserProfile.Platform
            ? "external_platform"
            : "external_web";

    /// <summary>校验并归一化浏览器目标 URL，按双档位分流白/黑名单与 SSRF 拦截。</summary>
    public static BrowserUrlDecision EvaluateUrl(
        BrowserProfile profile,
        string? rawUrl,
        ProxyRulesConfig proxyRules,
        bool allowLoopbackHttpForTest = false)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return Deny("empty_url");
        }

        var trimmed = rawUrl.Trim();
        if (trimmed.Length > MaxUrlLength)
        {
            return Deny("url_too_long");
        }

        foreach (var ch in trimmed)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return Deny("invalid_url_chars");
            }
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return Deny("invalid_url");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return Deny("url_userinfo_forbidden");
        }

        var scheme = uri.Scheme.ToLowerInvariant();
        if (scheme == "http")
        {
            if (allowLoopbackHttpForTest && IsLoopbackTestHost(uri.Host))
            {
                return new BrowserUrlDecision(true, "allowed_test_loopback", uri.AbsoluteUri, uri.Host.ToLowerInvariant(), uri.Port);
            }

            return Deny("scheme_not_allowed:http");
        }

        if (scheme != "https")
        {
            return Deny($"scheme_not_allowed:{scheme}");
        }

        var target = ProxyPolicy.EvaluateTarget(ToProxyProfile(profile), uri.Host, uri.Port, proxyRules);
        if (!target.Allowed)
        {
            return new BrowserUrlDecision(false, target.Code, string.Empty, target.NormalizedHost, uri.Port);
        }

        return new BrowserUrlDecision(true, "allowed", uri.AbsoluteUri, target.NormalizedHost, target.Port);
    }

    /// <summary>截图限帧与单周期配额判定。</summary>
    public static BrowserScreenshotDecision EvaluateScreenshotRate(
        DateTimeOffset now,
        DateTimeOffset? lastScreenshotAt,
        int countInCycle,
        BrowserScreenshotLimits limits)
    {
        if (countInCycle >= limits.MaxPerCycle)
        {
            return new BrowserScreenshotDecision(false, "screenshot_rate_limited", TimeSpan.Zero);
        }

        if (lastScreenshotAt.HasValue)
        {
            var elapsed = now - lastScreenshotAt.Value;
            if (elapsed < limits.MinInterval)
            {
                var remaining = limits.MinInterval - elapsed;
                return new BrowserScreenshotDecision(false, "screenshot_rate_limited", remaining);
            }
        }

        return new BrowserScreenshotDecision(true, "allowed", TimeSpan.Zero);
    }

    /// <summary>对抓取的网页文本或标题执行硬截断。</summary>
    public static BrowserTextTruncationResult TruncateText(string? raw, int maxChars)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return new BrowserTextTruncationResult(string.Empty, false, 0);
        }

        var effectiveMax = maxChars < 1 ? 1 : maxChars;
        if (raw.Length <= effectiveMax)
        {
            return new BrowserTextTruncationResult(raw, false, raw.Length);
        }

        return new BrowserTextTruncationResult(raw[..effectiveMax], true, raw.Length);
    }

    /// <summary>校验 Chromium 启动参数安全不变量：绝不含 --no-sandbox，必含无头、禁 WebRTC UDP 与 Guard 代理绑定。</summary>
    public static bool ValidateLaunchArguments(
        IReadOnlyList<string> args,
        int expectedProxyPort,
        out string? violation)
    {
        var hasHeadless = false;
        var hasWebRtc = false;
        var hasProxyServer = false;
        var hasProxyBypass = false;
        var expectedProxyArg = $"--proxy-server=http://127.0.0.1:{expectedProxyPort}";

        foreach (var arg in args)
        {
            if (IsForbiddenLaunchArg(arg))
            {
                violation = $"forbidden_arg:{arg}";
                return false;
            }

            if (arg.Equals("--headless=new", StringComparison.Ordinal))
            {
                hasHeadless = true;
            }
            else if (arg.Equals("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", StringComparison.Ordinal))
            {
                hasWebRtc = true;
            }
            else if (arg.Equals(expectedProxyArg, StringComparison.Ordinal))
            {
                hasProxyServer = true;
            }
            else if (arg.Equals("--proxy-bypass-list=<-loopback>", StringComparison.Ordinal))
            {
                hasProxyBypass = true;
            }
        }

        if (!hasHeadless)
        {
            violation = "missing_arg:--headless=new";
            return false;
        }

        if (!hasWebRtc)
        {
            violation = "missing_arg:webrtc_disable_udp";
            return false;
        }

        if (!hasProxyServer)
        {
            violation = "missing_arg:proxy_server";
            return false;
        }

        if (!hasProxyBypass)
        {
            violation = "missing_arg:proxy_bypass_list";
            return false;
        }

        violation = null;
        return true;
    }

    private static bool IsForbiddenLaunchArg(string arg) =>
        arg.Equals("--no-sandbox", StringComparison.OrdinalIgnoreCase)
        || arg.Equals("--disable-setuid-sandbox", StringComparison.OrdinalIgnoreCase)
        || arg.Equals("--disable-web-security", StringComparison.OrdinalIgnoreCase)
        || arg.Equals("--no-proxy-server", StringComparison.OrdinalIgnoreCase)
        || arg.Equals("--allow-file-access-from-files", StringComparison.OrdinalIgnoreCase)
        || arg.Equals("--disable-site-isolation-trials", StringComparison.OrdinalIgnoreCase)
        || arg.StartsWith("--remote-debugging-port", StringComparison.OrdinalIgnoreCase)
        || arg.StartsWith("--remote-debugging-pipe", StringComparison.OrdinalIgnoreCase);

    private static bool IsLoopbackTestHost(string host) =>
        host.Equals("127.0.0.1", StringComparison.Ordinal)
        || host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
        || host.Equals("[::1]", StringComparison.Ordinal);

    private static BrowserUrlDecision Deny(string code) =>
        new(false, code, string.Empty, string.Empty, 0);
}
