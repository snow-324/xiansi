namespace Xiansi.Guard.Policy.Browser;

/// <summary>双浏览器档位（总方案第 12.6 节）。</summary>
public enum BrowserProfile
{
    /// <summary>探索浏览器：零登录态临时目录，走黑名单 + SSRF 全拦截，输出标污为 external_web。</summary>
    Explore = 0,

    /// <summary>平台浏览器：持久化隔离目录（纳入 SelfPaths 禁区），仅允许可靠平台域名白名单，输出标污为 external_platform。</summary>
    Platform = 1,
}

/// <summary>浏览器 URL 准入策略判定结果。</summary>
public sealed record BrowserUrlDecision(
    bool Allowed,
    string Code,
    string NormalizedUrl,
    string NormalizedHost,
    int Port);

/// <summary>截图限帧与单周期配额限制。</summary>
public sealed record BrowserScreenshotLimits(
    TimeSpan MinInterval,
    int MaxPerCycle)
{
    public static BrowserScreenshotLimits Default { get; } = new(TimeSpan.FromSeconds(3), 20);
}

/// <summary>截图限帧判定结果。</summary>
public sealed record BrowserScreenshotDecision(
    bool Allowed,
    string Code,
    TimeSpan RetryAfter);

/// <summary>页面文本硬截断结果。</summary>
public sealed record BrowserTextTruncationResult(
    string Text,
    bool Truncated,
    int OriginalChars);
