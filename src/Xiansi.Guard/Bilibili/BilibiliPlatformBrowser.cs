using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Browser;
using Xiansi.Guard.Policy.Bilibili;

namespace Xiansi.Guard.Bilibili;

/// <summary>
/// 持久化「平台浏览器」适配层抽象接口：
/// - 独立持久化 Profile，仅限访问白名单域名（bilibili.com / member.bilibili.com / t.bilibili.com / space.bilibili.com）；
/// - 支持扫码登录状态检查、刷关注动态、点赞、关注、评论、发动态、上传草稿（含 AI 声明强断言）与正式发布、投币；
/// - 遇滑块或 -352/-412 立即熔断冷却，绝不死循环重试。
/// </summary>
public interface IBilibiliPlatformBrowser
{
    string ProfileDir { get; }

    Task<BilibiliLoginStatus> GetLoginStatusAsync(CancellationToken ct = default);

    Task<BilibiliLoginStartResult> StartQrLoginAsync(CancellationToken ct = default);

    Task<BilibiliFeedResult> GetFollowingFeedAsync(int limit = 20, CancellationToken ct = default);

    Task<BilibiliActionResult> LikeVideoAsync(string bvid, CancellationToken ct = default);

    Task<BilibiliActionResult> FollowUserAsync(long mid, CancellationToken ct = default);

    Task<BilibiliActionResult> PostCommentAsync(string bvid, string content, CancellationToken ct = default);

    Task<BilibiliActionResult> PostDynamicAsync(string content, CancellationToken ct = default);

    Task<BilibiliDraftUploadResult> UploadDraftWithAiDisclosureAsync(BilibiliDraftUploadRequest request, CancellationToken ct = default);

    Task<BilibiliActionResult> PublishDraftAsync(string draftId, CancellationToken ct = default);

    Task<BilibiliActionResult> CoinVideoAsync(string bvid, int count, bool alsoLike, CancellationToken ct = default);

    void KillActive();
}

/// <summary>底层 Playwright / Chromium 持久化会话执行通道（供测试替身与生产实现共享）。</summary>
public interface IBilibiliBrowserTransport
{
    Task<JsonDocument> ExecuteAsync(string profileDir, string action, string targetUrl, object payload, CancellationToken ct = default);

    void KillActive();
}

/// <summary>
/// 生产态 Playwright / Chromium 独立 Profile 执行通道：
/// - 仅在校验目标 URL 命中 B 站白名单后执行；
/// - 子进程全程受 Windows Job Object 托管，零 UAC、零模拟键鼠/SetForegroundWindow/全局钩子、零 TCP 监听；
/// - 当本机安装有 Playwright Node/Python 运行时或 Chromium 时按持久化 Profile 执行；不可用时清晰返回不可用错误。
/// </summary>
public sealed class ChromiumPlaywrightTransport : IBilibiliBrowserTransport
{
    private readonly string? _preferredBrowserExe;
    private readonly string? _workerScriptPath;
    private readonly TimeSpan _timeout;
    private readonly object _procLock = new();
    private Process? _activeProc;
    private JobObjectProcessHost? _activeJob;

    public ChromiumPlaywrightTransport(
        string? preferredBrowserExe = null,
        string? workerScriptPath = null,
        TimeSpan? timeout = null)
    {
        _preferredBrowserExe = preferredBrowserExe;
        _workerScriptPath = workerScriptPath;
        _timeout = timeout ?? TimeSpan.FromSeconds(90);
    }

    public async Task<JsonDocument> ExecuteAsync(string profileDir, string action, string targetUrl, object payload, CancellationToken ct = default)
    {
        var browserExe = ChromiumLocator.FindInstalledBrowser(_preferredBrowserExe);
        if (browserExe == null)
        {
            return ErrorJson("browser_not_found", "未检测到系统已安装的 Microsoft Edge 或 Google Chrome");
        }

        if (string.IsNullOrWhiteSpace(_workerScriptPath) || !File.Exists(_workerScriptPath))
        {
            return ErrorJson("playwright_worker_not_configured", "Playwright 平台浏览器执行脚本未配置");
        }

        Directory.CreateDirectory(profileDir);
        var reqJson = JsonSerializer.Serialize(new
        {
            action,
            target_url = targetUrl,
            profile_dir = profileDir,
            browser_executable = browserExe,
            payload,
        });

        var psi = new ProcessStartInfo
        {
            FileName = "node",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(_workerScriptPath);

        var job = JobObjectProcessHost.CreateKillOnClose();
        Process? proc = null;
        try
        {
            proc = Process.Start(psi);
            if (proc == null)
            {
                return ErrorJson("process_start_failed", "unable to start playwright worker");
            }

            if (!job.HasJob || !job.TryAssign(proc))
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return ErrorJson("browser_job_assign_failed", "failed to assign browser worker to JobObject");
            }

            lock (_procLock)
            {
                _activeProc = proc;
                _activeJob = job;
            }

            await proc.StandardInput.WriteLineAsync(reqJson).ConfigureAwait(false);
            proc.StandardInput.Close();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(_timeout);

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            if (proc.ExitCode != 0 || string.IsNullOrWhiteSpace(stdout))
            {
                return ErrorJson("playwright_worker_failed", string.IsNullOrWhiteSpace(stderr) ? $"exit={proc.ExitCode}" : stderr.Trim());
            }

            return JsonDocument.Parse(stdout);
        }
        catch (OperationCanceledException)
        {
            job.KillTree();
            return ErrorJson(ct.IsCancellationRequested ? "browser_cancelled" : "browser_timeout", "platform browser operation cancelled or timed out");
        }
        catch (Exception ex)
        {
            return ErrorJson("playwright_worker_error", ex.Message);
        }
        finally
        {
            lock (_procLock)
            {
                if (ReferenceEquals(_activeProc, proc))
                {
                    _activeProc = null;
                    _activeJob = null;
                }
            }

            job.KillTree();
            try { if (proc is { HasExited: false }) proc.Kill(entireProcessTree: true); } catch { }
            try { proc?.Dispose(); } catch { }
        }
    }

    public void KillActive()
    {
        lock (_procLock)
        {
            try { _activeJob?.KillTree(); } catch { }
            try { if (_activeProc is { HasExited: false }) _activeProc.Kill(entireProcessTree: true); } catch { }
        }
    }

    private static JsonDocument ErrorJson(string code, string message) =>
        JsonDocument.Parse(JsonSerializer.Serialize(new { ok = false, error_code = code, error_message = message }));
}

/// <summary>
/// 持久化 B 站「平台浏览器」适配器实现：
/// 每次操作前先校验白名单 URL 与风控熔断冷却态；遇 -352/-412/滑块立即熔断冷却；
/// 上传草稿强制校验【创作声明】->【该视频使用人工智能合成技术】DOM 选中态与留证截图。
/// </summary>
public sealed class ChromiumBilibiliPlatformBrowser : IBilibiliPlatformBrowser
{
    public const string HomeUrl = "https://www.bilibili.com/";
    public const string FeedUrl = "https://t.bilibili.com/";
    public const string MemberUploadUrl = "https://member.bilibili.com/platform/upload/video/frame";
    public const string MemberManageUrl = "https://member.bilibili.com/platform/upload-manager/article";

    private readonly string _profileDir;
    private readonly BilibiliCircuitBreaker _breaker;
    private readonly IBilibiliBrowserTransport _transport;
    private readonly bool _allowLoopbackForTest;

    public ChromiumBilibiliPlatformBrowser(
        string profileDir,
        BilibiliCircuitBreaker breaker,
        IBilibiliBrowserTransport? transport = null,
        bool allowLoopbackForTest = false)
    {
        _profileDir = profileDir ?? throw new ArgumentNullException(nameof(profileDir));
        _breaker = breaker ?? throw new ArgumentNullException(nameof(breaker));
        _transport = transport ?? new ChromiumPlaywrightTransport();
        _allowLoopbackForTest = allowLoopbackForTest;
    }

    public string ProfileDir => _profileDir;

    public async Task<BilibiliLoginStatus> GetLoginStatusAsync(CancellationToken ct = default)
    {
        var urlCheck = ValidateUrl(HomeUrl);
        if (!urlCheck.Allowed)
        {
            return new BilibiliLoginStatus(false, false, null, null, _profileDir, urlCheck.Code, "URL blocked by whitelist");
        }

        using var doc = await _transport.ExecuteAsync(_profileDir, "login_status", urlCheck.NormalizedUrl, new { }, ct).ConfigureAwait(false);
        var root = doc.RootElement;
        if (CheckRiskAndTrip(root, out var riskMsg, out _))
        {
            return new BilibiliLoginStatus(false, false, null, null, _profileDir, "bili_risk_cooldown", riskMsg);
        }

        if (!GetBool(root, "ok"))
        {
            return new BilibiliLoginStatus(false, false, null, null, _profileDir, GetStr(root, "error_code") ?? "login_status_failed", GetStr(root, "error_message"));
        }

        return new BilibiliLoginStatus(
            Ok: true,
            LoggedIn: GetBool(root, "logged_in"),
            Mid: GetLong(root, "mid"),
            Username: GetStr(root, "username"),
            ProfileDir: _profileDir);
    }

    public async Task<BilibiliLoginStartResult> StartQrLoginAsync(CancellationToken ct = default)
    {
        var cooldown = _breaker.Check();
        if (cooldown.Blocked)
        {
            return new BilibiliLoginStartResult(false, null, null, null, cooldown.Code, "risk control cooldown active");
        }

        var urlCheck = ValidateUrl(HomeUrl);
        if (!urlCheck.Allowed)
        {
            return new BilibiliLoginStartResult(false, null, null, null, urlCheck.Code, "URL blocked by whitelist");
        }

        using var doc = await _transport.ExecuteAsync(_profileDir, "login_start", urlCheck.NormalizedUrl, new { }, ct).ConfigureAwait(false);
        var root = doc.RootElement;
        if (CheckRiskAndTrip(root, out var riskMsg, out _))
        {
            return new BilibiliLoginStartResult(false, null, null, null, "bili_risk_cooldown", riskMsg);
        }

        if (!GetBool(root, "ok"))
        {
            return new BilibiliLoginStartResult(false, null, null, null, GetStr(root, "error_code") ?? "login_start_failed", GetStr(root, "error_message"));
        }

        return new BilibiliLoginStartResult(
            Ok: true,
            QrUrl: GetStr(root, "qr_url"),
            QrScreenshotPath: GetStr(root, "qr_screenshot_path"),
            SessionHint: GetStr(root, "session_hint"));
    }

    public async Task<BilibiliFeedResult> GetFollowingFeedAsync(int limit = 20, CancellationToken ct = default)
    {
        var cooldown = _breaker.Check();
        if (cooldown.Blocked)
        {
            return new BilibiliFeedResult(false, [], cooldown.Code, "risk control cooldown active");
        }

        var urlCheck = ValidateUrl(FeedUrl);
        if (!urlCheck.Allowed)
        {
            return new BilibiliFeedResult(false, [], urlCheck.Code, "URL blocked by whitelist");
        }

        using var doc = await _transport.ExecuteAsync(_profileDir, "feed_list", urlCheck.NormalizedUrl, new { limit = Math.Clamp(limit, 1, 50) }, ct).ConfigureAwait(false);
        var root = doc.RootElement;
        if (CheckRiskAndTrip(root, out var riskMsg, out _))
        {
            return new BilibiliFeedResult(false, [], "bili_risk_cooldown", riskMsg);
        }

        if (!GetBool(root, "ok"))
        {
            return new BilibiliFeedResult(false, [], GetStr(root, "error_code") ?? "feed_list_failed", GetStr(root, "error_message"));
        }

        var items = new List<BilibiliFeedItem>();
        if (root.TryGetProperty("items", out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var el in arr.EnumerateArray())
            {
                DateTimeOffset? pubAt = null;
                if (GetStr(el, "published_at") is { } ts && DateTimeOffset.TryParse(ts, out var parsed))
                {
                    pubAt = parsed;
                }

                items.Add(new BilibiliFeedItem(
                    DynamicId: GetStr(el, "dynamic_id") ?? string.Empty,
                    AuthorMid: GetLong(el, "author_mid") ?? 0,
                    AuthorName: GetStr(el, "author_name") ?? string.Empty,
                    Text: GetStr(el, "text") ?? string.Empty,
                    Bvid: GetStr(el, "bvid"),
                    PublishedAtUtc: pubAt));
            }
        }

        return new BilibiliFeedResult(true, items);
    }

    public Task<BilibiliActionResult> LikeVideoAsync(string bvid, CancellationToken ct = default) =>
        ExecuteActionAsync("like", $"https://www.bilibili.com/video/{Uri.EscapeDataString(bvid)}", new { bvid }, ct);

    public Task<BilibiliActionResult> FollowUserAsync(long mid, CancellationToken ct = default) =>
        ExecuteActionAsync("follow", $"https://space.bilibili.com/{mid}", new { mid }, ct);

    public Task<BilibiliActionResult> PostCommentAsync(string bvid, string content, CancellationToken ct = default) =>
        ExecuteActionAsync("comment_post", $"https://www.bilibili.com/video/{Uri.EscapeDataString(bvid)}", new { bvid, content }, ct);

    public Task<BilibiliActionResult> PostDynamicAsync(string content, CancellationToken ct = default) =>
        ExecuteActionAsync("dynamic_post", FeedUrl, new { content }, ct);

    public async Task<BilibiliDraftUploadResult> UploadDraftWithAiDisclosureAsync(BilibiliDraftUploadRequest request, CancellationToken ct = default)
    {
        var emptyCheck = new AiDisclosureCheckResult(false, false, null, 0);
        var cooldown = _breaker.Check();
        if (cooldown.Blocked)
        {
            return new BilibiliDraftUploadResult(false, null, null, emptyCheck, cooldown.Code, "risk control cooldown active");
        }

        var urlCheck = ValidateUrl(MemberUploadUrl);
        if (!urlCheck.Allowed)
        {
            return new BilibiliDraftUploadResult(false, null, null, emptyCheck, urlCheck.Code, "URL blocked by whitelist");
        }

        using var doc = await _transport.ExecuteAsync(
            _profileDir,
            "upload_draft",
            urlCheck.NormalizedUrl,
            new
            {
                video_path = request.VideoPath,
                title = request.Title,
                description = request.Description,
                tags = request.Tags,
                cover_path = request.CoverPath,
                evidence_screenshot_path = request.EvidenceScreenshotPath,
                require_ai_disclosure = true,
                ai_disclosure_label = "该视频使用人工智能合成技术",
            },
            ct).ConfigureAwait(false);

        var root = doc.RootElement;
        if (CheckRiskAndTrip(root, out var riskMsg, out var apiCode))
        {
            return new BilibiliDraftUploadResult(false, null, null, emptyCheck, "bili_risk_cooldown", riskMsg, apiCode, GetBool(root, "captcha_detected"));
        }

        var checkboxFound = GetBool(root, "ai_disclosure_found");
        var checkboxChecked = GetBool(root, "ai_disclosure_checked");
        var screenshotPath = GetStr(root, "ai_disclosure_screenshot_path") ?? request.EvidenceScreenshotPath;
        long screenshotBytes = GetLong(root, "ai_disclosure_screenshot_bytes")
            ?? (!string.IsNullOrWhiteSpace(screenshotPath) && File.Exists(screenshotPath) ? new FileInfo(screenshotPath).Length : 0);

        var aiCheck = new AiDisclosureCheckResult(checkboxFound, checkboxChecked, screenshotPath, screenshotBytes);
        var aiDecision = BilibiliPolicy.EvaluateAiDisclosure(aiCheck);
        if (!aiDecision.Passed)
        {
            return new BilibiliDraftUploadResult(
                Ok: false,
                DraftId: null,
                DraftUrl: null,
                AiDisclosure: aiCheck,
                ErrorCode: aiDecision.Code,
                ErrorMessage: $"AI disclosure assertion failed: {aiDecision.Code}");
        }

        if (!GetBool(root, "ok"))
        {
            return new BilibiliDraftUploadResult(false, null, null, aiCheck, GetStr(root, "error_code") ?? "draft_upload_failed", GetStr(root, "error_message"));
        }

        return new BilibiliDraftUploadResult(
            Ok: true,
            DraftId: GetStr(root, "draft_id"),
            DraftUrl: GetStr(root, "draft_url"),
            AiDisclosure: aiCheck);
    }

    public Task<BilibiliActionResult> PublishDraftAsync(string draftId, CancellationToken ct = default) =>
        ExecuteActionAsync("publish_draft", MemberManageUrl, new { draft_id = draftId }, ct);

    public Task<BilibiliActionResult> CoinVideoAsync(string bvid, int count, bool alsoLike, CancellationToken ct = default) =>
        ExecuteActionAsync("coin", $"https://www.bilibili.com/video/{Uri.EscapeDataString(bvid)}", new { bvid, count, also_like = alsoLike }, ct);

    public void KillActive() => _transport.KillActive();

    private async Task<BilibiliActionResult> ExecuteActionAsync(string action, string targetUrl, object payload, CancellationToken ct)
    {
        var cooldown = _breaker.Check();
        if (cooldown.Blocked)
        {
            return new BilibiliActionResult(false, ErrorCode: cooldown.Code, ErrorMessage: "risk control cooldown active");
        }

        var urlCheck = ValidateUrl(targetUrl);
        if (!urlCheck.Allowed)
        {
            return new BilibiliActionResult(false, ErrorCode: urlCheck.Code, ErrorMessage: "URL blocked by whitelist");
        }

        using var doc = await _transport.ExecuteAsync(_profileDir, action, urlCheck.NormalizedUrl, payload, ct).ConfigureAwait(false);
        var root = doc.RootElement;
        if (CheckRiskAndTrip(root, out var riskMsg, out var apiCode))
        {
            return new BilibiliActionResult(
                Ok: false,
                ErrorCode: "bili_risk_cooldown",
                ErrorMessage: riskMsg,
                ApiCode: apiCode,
                CaptchaDetected: GetBool(root, "captcha_detected"));
        }

        if (!GetBool(root, "ok"))
        {
            return new BilibiliActionResult(
                Ok: false,
                ErrorCode: GetStr(root, "error_code") ?? $"{action}_failed",
                ErrorMessage: GetStr(root, "error_message"),
                ApiCode: GetInt(root, "api_code"));
        }

        return new BilibiliActionResult(
            Ok: true,
            TargetId: GetStr(root, "target_id"),
            ResourceUrl: GetStr(root, "resource_url"));
    }

    private BilibiliUrlDecision ValidateUrl(string url) =>
        BilibiliPolicy.EvaluatePlatformUrl(url, _allowLoopbackForTest);

    private bool CheckRiskAndTrip(JsonElement root, out string reason, out int? apiCode)
    {
        apiCode = GetInt(root, "api_code");
        var httpStatus = GetInt(root, "http_status") ?? 200;
        var captcha = GetBool(root, "captcha_detected");
        if (BilibiliPolicy.IsRiskControlTriggered(apiCode ?? 0, httpStatus, captcha))
        {
            reason = captcha
                ? "geetest_slider_detected"
                : apiCode.HasValue
                    ? $"api_code_{apiCode.Value}"
                    : $"http_{httpStatus}";
            _breaker.Trip(reason, apiCode ?? httpStatus);
            return true;
        }

        reason = string.Empty;
        return false;
    }

    private static bool GetBool(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.True;

    private static string? GetStr(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int? GetInt(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : null;

    private static long? GetLong(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;
}
