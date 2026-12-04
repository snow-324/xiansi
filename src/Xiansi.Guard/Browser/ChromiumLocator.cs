namespace Xiansi.Guard.Browser;

/// <summary>
/// 自动探测系统已安装的 Microsoft Edge 或 Google Chrome 绝对路径（严禁下载浏览器二进制），
/// 并构造保留 Chromium 自身沙箱、无头运行、禁 WebRTC 非代理 UDP、强制走 Guard 代理的启动参数。
/// </summary>
public static class ChromiumLocator
{
    public static string? FindInstalledBrowser(string? preferredPath = null)
    {
        if (!string.IsNullOrWhiteSpace(preferredPath) && File.Exists(preferredPath))
        {
            return Path.GetFullPath(preferredPath);
        }

        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        string[] candidates =
        [
            Path.Combine(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
            Path.Combine(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            Path.Combine(pf, "Google", "Chrome", "Application", "chrome.exe"),
            Path.Combine(pf86, "Google", "Chrome", "Application", "chrome.exe"),
            Path.Combine(localApp, "Google", "Chrome", "Application", "chrome.exe"),
            Path.Combine(localApp, "Microsoft", "Edge", "Application", "msedge.exe"),
        ];

        foreach (var path in candidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
            {
                return path;
            }
        }

        return null;
    }

    /// <summary>
    /// 构造加固启动参数：保留 Chromium 自身沙箱（绝不传 --no-sandbox），强制无头、禁音频、禁 GPU、禁后台联网、禁 WebRTC 非代理 UDP，
    /// 全部流量强制走 Guard 127.0.0.1 随机代理端口。
    /// </summary>
    public static IReadOnlyList<string> BuildLaunchArguments(int guardProxyPort, string userDataDir) =>
    [
        "--headless=new",
        "--disable-gpu",
        "--mute-audio",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        $"--proxy-server=http://127.0.0.1:{guardProxyPort}",
        "--proxy-bypass-list=<-loopback>",
        $"--user-data-dir={userDataDir}",
    ];
}
