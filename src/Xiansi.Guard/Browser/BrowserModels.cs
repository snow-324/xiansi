using Xiansi.Guard.Policy.Browser;

namespace Xiansi.Guard.Browser;

/// <summary>一次双浏览器无头启动的完整规格（保留 Chromium 自身沙箱，绑定 Guard 单次高熵代理会话）。</summary>
public sealed record BrowserLaunchSpec
{
    public required string SessionId { get; init; }
    public required BrowserProfile Profile { get; init; }
    public required string UserDataDir { get; init; }
    public required int ProxyPort { get; init; }
    public required string ProxyUsername { get; init; }
    public required string ProxyPassword { get; init; }
    public required IReadOnlyList<string> Arguments { get; init; }
    public int TimeoutSeconds { get; init; } = 30;
}

/// <summary>页面导航与文本抓取结果。</summary>
public sealed record BrowserPageResult(
    bool Succeeded,
    string FinalUrl,
    string Title,
    string Text,
    int HttpStatus,
    string? ErrorCode,
    string? ErrorDetail);

/// <summary>受控截图结果（仅含落盘路径、尺寸与 SHA-256，不传 Base64）。</summary>
public sealed record BrowserScreenshotResult(
    bool Succeeded,
    string FilePath,
    int Width,
    int Height,
    long Bytes,
    string Sha256,
    string? ErrorCode,
    string? ErrorDetail);

/// <summary>
/// 双浏览器驱动抽象：生产实现为 <see cref="ChromiumHeadlessDriver"/>（系统已装 Edge/Chrome + Job Object 强杀），
/// 测试注入假驱动替身实现零外网、零弹窗、零 UAC 全路径对抗验证。
/// </summary>
public interface IBrowserDriver
{
    Task<BrowserPageResult> NavigateAndExtractAsync(BrowserLaunchSpec spec, string url, CancellationToken ct);
    Task<BrowserScreenshotResult> CaptureScreenshotAsync(BrowserLaunchSpec spec, string url, string outputFilePath, int width, int height, CancellationToken ct);
    void KillAllActive();
}
