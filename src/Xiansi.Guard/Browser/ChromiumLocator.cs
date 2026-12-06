namespace Xiansi.Guard.Browser;

/// <summary>
/// 自动探测系统已安装的独立纯净浏览器绝对路径（严禁下载浏览器二进制）：
/// 优先 Google Chrome（chrome.exe，不触发 Windows 微软账号自动签入）与已安装的 Playwright Chromium，
/// 仅当二者均不存在时才回退 Microsoft Edge（msedge.exe）；
/// 并构造保留 Chromium 自身沙箱、无头运行、禁 WebRTC 非代理 UDP、强制走 Guard 代理的启动参数。
/// </summary>
public static class ChromiumLocator
{
    public static string? FindInstalledBrowser(string? preferredPath = null) =>
        FindPlatformBrowser(preferredPath);

    /// <summary>
    /// 为持久化平台浏览器选择独立纯净浏览器：
    /// 1) 显式指定的 preferredPath；
    /// 2) 本机已安装的 Google Chrome（chrome.exe，不会触发 Windows 11 Edge 微软账号静默签入）；
    /// 3) 本机已存在的 Playwright Chromium 缓存目录；
    /// 4) 仅当上述均不存在时回退 Microsoft Edge（msedge.exe）。
    /// </summary>
    public static string? FindPlatformBrowser(string? preferredPath = null) =>
        FindPlatformBrowser(
            preferredPath,
            File.Exists,
            Directory.Exists,
            dir => Directory.EnumerateDirectories(dir, "chromium-*"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetEnvironmentVariable("PLAYWRIGHT_BROWSERS_PATH"));

    internal static string? FindPlatformBrowser(
        string? preferredPath,
        Func<string, bool> fileExists,
        Func<string, bool> directoryExists,
        Func<string, IEnumerable<string>> enumeratePlaywrightChromiumDirs,
        string? programFiles,
        string? programFilesX86,
        string? localAppData,
        string? playwrightBrowsersPath)
    {
        if (!string.IsNullOrWhiteSpace(preferredPath) && fileExists(preferredPath))
        {
            return Path.GetFullPath(preferredPath);
        }

        var pf = programFiles ?? string.Empty;
        var pf86 = programFilesX86 ?? string.Empty;
        var localApp = localAppData ?? string.Empty;

        // 1. 优先 Google Chrome（不触发 Windows 微软个人账号自动签入）
        string[] chromeCandidates =
        [
            CombineIfRooted(pf, "Google", "Chrome", "Application", "chrome.exe"),
            CombineIfRooted(pf86, "Google", "Chrome", "Application", "chrome.exe"),
            CombineIfRooted(localApp, "Google", "Chrome", "Application", "chrome.exe"),
        ];

        foreach (var path in chromeCandidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && fileExists(path))
            {
                return path;
            }
        }

        // 2. 其次探测已存在的 Playwright Chromium（纯净无微软账号绑定）
        foreach (var pwRoot in GetPlaywrightRoots(playwrightBrowsersPath, localApp))
        {
            if (string.IsNullOrWhiteSpace(pwRoot) || !directoryExists(pwRoot))
            {
                continue;
            }

            IEnumerable<string> revisionDirs;
            try
            {
                revisionDirs = enumeratePlaywrightChromiumDirs(pwRoot)
                    .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase);
            }
            catch
            {
                continue;
            }

            foreach (var revDir in revisionDirs)
            {
                string[] pwCandidates =
                [
                    Path.Combine(revDir, "chrome-win64", "chrome.exe"),
                    Path.Combine(revDir, "chrome-win", "chrome.exe"),
                ];
                foreach (var candidate in pwCandidates)
                {
                    if (fileExists(candidate))
                    {
                        return candidate;
                    }
                }
            }
        }

        // 3. 仅当无 Chrome 与 Playwright Chromium 时才回退 Microsoft Edge
        string[] edgeCandidates =
        [
            CombineIfRooted(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
            CombineIfRooted(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            CombineIfRooted(localApp, "Microsoft", "Edge", "Application", "msedge.exe"),
        ];

        foreach (var path in edgeCandidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && fileExists(path))
            {
                return path;
            }
        }

        return null;
    }

    private static string CombineIfRooted(string root, params string[] parts) =>
        string.IsNullOrWhiteSpace(root) ? string.Empty : Path.Combine([root, .. parts]);

    private static IEnumerable<string> GetPlaywrightRoots(string? configuredPath, string localAppData)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            yield return configuredPath.Trim();
        }

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            yield return Path.Combine(localAppData, "ms-playwright");
        }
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
