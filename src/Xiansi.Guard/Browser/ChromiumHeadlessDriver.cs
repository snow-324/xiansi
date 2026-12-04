using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Xiansi.Guard.Policy.Browser;

namespace Xiansi.Guard.Browser;

/// <summary>
/// 生产态无头 Chromium（Edge/Chrome）驱动：
/// - 保留 Chromium 自身沙箱与站点隔离（启动前经 BrowserPolicy.ValidateLaunchArguments 强校验）；
/// - 全部子进程受 Windows Job Object 托管，超时/急停/游戏让路秒级强杀整棵进程树；
/// - 零额外 TCP 监听（完全遵守 xiansi.globalconfig / XS0002 / XS0003）。
/// </summary>
public sealed partial class ChromiumHeadlessDriver : IBrowserDriver
{
    private readonly string? _preferredExecutable;
    private readonly ConcurrentDictionary<long, (Process Proc, JobObjectProcessHost Job)> _active = new();
    private long _nextId;

    public ChromiumHeadlessDriver(string? preferredExecutable = null)
    {
        _preferredExecutable = preferredExecutable;
    }

    public async Task<BrowserPageResult> NavigateAndExtractAsync(BrowserLaunchSpec spec, string url, CancellationToken ct)
    {
        if (!BrowserPolicy.ValidateLaunchArguments(spec.Arguments, spec.ProxyPort, out var violation))
        {
            return new BrowserPageResult(false, string.Empty, string.Empty, string.Empty, 0, "invalid_launch_args", violation);
        }

        var exe = ChromiumLocator.FindInstalledBrowser(_preferredExecutable);
        if (exe == null)
        {
            return new BrowserPageResult(false, string.Empty, string.Empty, string.Empty, 0, "browser_not_found", "未检测到系统已安装的 Microsoft Edge 或 Google Chrome");
        }

        var args = new List<string>(spec.Arguments) { "--dump-dom", url };
        var (ok, stdout, stderr, exitCode, timedOut, cancelled) = await RunHeadlessProcessAsync(exe, args, spec.TimeoutSeconds, ct).ConfigureAwait(false);
        if (cancelled)
        {
            return new BrowserPageResult(false, url, string.Empty, string.Empty, 0, "browser_cancelled", "browser process terminated by emergency stop or gaming yield");
        }

        if (timedOut)
        {
            return new BrowserPageResult(false, url, string.Empty, string.Empty, 0, "browser_timeout", "headless browser timed out");
        }

        if (!ok || exitCode != 0)
        {
            var errCode = stderr == "browser_job_assign_failed" ? "browser_job_assign_failed" : "browser_navigation_failed";
            return new BrowserPageResult(false, url, string.Empty, string.Empty, 0, errCode, $"exit={exitCode} {stderr}");
        }

        var (title, plainText) = ExtractTitleAndTextFromHtml(stdout);
        return new BrowserPageResult(true, url, title, plainText, 200, null, null);
    }

    public async Task<BrowserScreenshotResult> CaptureScreenshotAsync(
        BrowserLaunchSpec spec,
        string url,
        string outputFilePath,
        int width,
        int height,
        CancellationToken ct)
    {
        if (!BrowserPolicy.ValidateLaunchArguments(spec.Arguments, spec.ProxyPort, out var violation))
        {
            return new BrowserScreenshotResult(false, string.Empty, 0, 0, 0, string.Empty, "invalid_launch_args", violation);
        }

        var exe = ChromiumLocator.FindInstalledBrowser(_preferredExecutable);
        if (exe == null)
        {
            return new BrowserScreenshotResult(false, string.Empty, 0, 0, 0, string.Empty, "browser_not_found", "未检测到系统已安装的 Microsoft Edge 或 Google Chrome");
        }

        var outDir = Path.GetDirectoryName(outputFilePath);
        if (!string.IsNullOrEmpty(outDir))
        {
            Directory.CreateDirectory(outDir);
        }

        var args = new List<string>(spec.Arguments)
        {
            $"--window-size={width},{height}",
            $"--screenshot={outputFilePath}",
            url,
        };

        var (ok, _, stderr, exitCode, timedOut, cancelled) = await RunHeadlessProcessAsync(exe, args, spec.TimeoutSeconds, ct).ConfigureAwait(false);
        if (cancelled)
        {
            return new BrowserScreenshotResult(false, string.Empty, 0, 0, 0, string.Empty, "browser_cancelled", "browser process terminated by emergency stop or gaming yield");
        }

        if (timedOut)
        {
            return new BrowserScreenshotResult(false, string.Empty, 0, 0, 0, string.Empty, "browser_timeout", "headless browser screenshot timed out");
        }

        if (!ok || exitCode != 0 || !File.Exists(outputFilePath))
        {
            var errCode = stderr == "browser_job_assign_failed" ? "browser_job_assign_failed" : "browser_screenshot_failed";
            return new BrowserScreenshotResult(false, string.Empty, 0, 0, 0, string.Empty, errCode, $"exit={exitCode} {stderr}");
        }

        var fileBytes = await File.ReadAllBytesAsync(outputFilePath, ct).ConfigureAwait(false);
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(fileBytes));
        return new BrowserScreenshotResult(true, outputFilePath, width, height, fileBytes.Length, sha256, null, null);
    }

    public void KillAllActive()
    {
        foreach (var kv in _active.ToArray())
        {
            if (_active.TryRemove(kv.Key, out var entry))
            {
                try { entry.Job.KillTree(); } catch { }
                try { if (!entry.Proc.HasExited) entry.Proc.Kill(entireProcessTree: true); } catch { }
                try { entry.Proc.Dispose(); } catch { }
            }
        }
    }

    private async Task<(bool Ok, string Stdout, string Stderr, int ExitCode, bool TimedOut, bool Cancelled)> RunHeadlessProcessAsync(
        string exe,
        IReadOnlyList<string> args,
        int timeoutSeconds,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        var job = JobObjectProcessHost.CreateKillOnClose();
        Process? proc = null;
        var id = Interlocked.Increment(ref _nextId);

        try
        {
            proc = Process.Start(psi);
            if (proc == null)
            {
                job.Dispose();
                return (false, string.Empty, "process_start_returned_null", -1, false, false);
            }

            if (!job.HasJob || !job.TryAssign(proc))
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return (false, string.Empty, "browser_job_assign_failed", -1, false, false);
            }

            _active[id] = (proc, job);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 120)));

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);

            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                job.KillTree();
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return (false, string.Empty, string.Empty, -1, !ct.IsCancellationRequested, ct.IsCancellationRequested);
            }

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            return (true, stdout, stderr, proc.ExitCode, false, false);
        }
        finally
        {
            _active.TryRemove(id, out _);
            job.KillTree();
            try { if (proc is { HasExited: false }) proc.Kill(entireProcessTree: true); } catch { }
            try { proc?.Dispose(); } catch { }
        }
    }

    internal static (string Title, string PlainText) ExtractTitleAndTextFromHtml(string html)
    {
        if (string.IsNullOrWhiteSpace(html))
        {
            return (string.Empty, string.Empty);
        }

        var titleMatch = TitleRegex().Match(html);
        var title = titleMatch.Success ? WebUtility.HtmlDecode(titleMatch.Groups[1].Value).Trim() : string.Empty;

        var stripped = ScriptStyleRegex().Replace(html, " ");
        stripped = TagRegex().Replace(stripped, " ");
        stripped = WebUtility.HtmlDecode(stripped);
        stripped = WhitespaceRegex().Replace(stripped, " ").Trim();
        return (title, stripped);
    }

    [GeneratedRegex(@"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex TitleRegex();

    [GeneratedRegex(@"<(script|style|noscript)[^>]*>.*?</\1>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex ScriptStyleRegex();

    [GeneratedRegex(@"<[^>]+>", RegexOptions.Singleline)]
    private static partial Regex TagRegex();

    [GeneratedRegex(@"\s+")]
    private static partial Regex WhitespaceRegex();
}
