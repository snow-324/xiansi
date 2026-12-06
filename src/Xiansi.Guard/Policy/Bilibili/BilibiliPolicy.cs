namespace Xiansi.Guard.Policy.Bilibili;

public enum BilibiliApprovalMode
{
    Auto = 0,
    Card = 1,
    AlwaysCard = 2,
}

public sealed record BilibiliActionSpec(
    string Method,
    BilibiliApprovalMode DefaultMode,
    bool RequiresL1Privacy,
    bool RequiresL2Privacy,
    bool RequiresHumanInterval,
    bool Mutating);

public sealed record BilibiliUrlDecision(bool Allowed, string Code, string NormalizedUrl, string Host);

public sealed record VideoQualityMetrics(
    double DurationSeconds,
    int Width,
    int Height,
    bool HasAudioTrack,
    double BlackFrameRatio,
    int SampledFrameCount,
    bool VlmPassed);

public sealed record VideoQualityDecision(bool Passed, string Code, IReadOnlyList<string> Failures);

public sealed record AiDisclosureCheckResult(
    bool CheckboxFound,
    bool CheckboxChecked,
    string? ScreenshotPath,
    long ScreenshotBytes);

public sealed record AiDisclosureDecision(bool Passed, string Code);

public sealed record BilibiliCooldownDecision(bool Blocked, string Code, TimeSpan Remaining);

public sealed record BilibiliIntervalDecision(bool Allowed, string Code, TimeSpan Remaining);

/// <summary>
/// M9 Phase 1 B 站渠道纯策略层（位于 Xiansi.Guard.Policy 命名空间，保持 100.0% 行与分支覆盖）：
/// - 11 个标准 RPC 方法的审批矩阵（bili.coin 永久硬锁 always_card，不可在配置中降级为 auto；bili.video.publish 默认 card）；
/// - 平台浏览器严格白名单域名校验（bilibili.com / www.bilibili.com / member.bilibili.com / t.bilibili.com / space.bilibili.com）；
/// - -352 / -412 / 滑块风控熔断冷却判定与拟人操作间隔判定；
/// - 视频投稿前置质检门控（时长 5-600s、分辨率、有效音轨、黑帧占比 &lt; 20%、3-5 帧抽帧、VLM 画面与隐私检查）；
/// - AI 合成创作声明 DOM 强断言与截图留证判定。
/// </summary>
public static class BilibiliPolicy
{
    public const int MaxUrlLength = 4096;
    public const double MinVideoDurationSeconds = 5.0;
    public const double MaxVideoDurationSeconds = 600.0;
    public const int MinVideoWidth = 320;
    public const int MinVideoHeight = 240;
    public const double MaxBlackFrameRatio = 0.20;
    public const int MinSampledFrames = 3;
    public const int MaxSampledFrames = 5;

    public const string MethodStatus = "bili.status";
    public const string MethodLoginStart = "bili.login.start";
    public const string MethodVideoGet = "bili.video.get";
    public const string MethodFeedList = "bili.feed.list";
    public const string MethodLike = "bili.like";
    public const string MethodFollow = "bili.follow";
    public const string MethodCommentPost = "bili.comment.post";
    public const string MethodDynamicPost = "bili.dynamic.post";
    public const string MethodVideoPrepareDraft = "bili.video.prepare_draft";
    public const string MethodVideoPublish = "bili.video.publish";
    public const string MethodCoin = "bili.coin";

    private static readonly HashSet<string> AllowedPlatformHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "bilibili.com",
        "www.bilibili.com",
        "member.bilibili.com",
        "t.bilibili.com",
        "space.bilibili.com",
        "passport.bilibili.com",
    };

    private static readonly Dictionary<string, BilibiliActionSpec> ActionMap = new(StringComparer.Ordinal)
    {
        [MethodStatus] = new(MethodStatus, BilibiliApprovalMode.Auto, false, false, false, false),
        [MethodLoginStart] = new(MethodLoginStart, BilibiliApprovalMode.Auto, false, false, false, false),
        [MethodVideoGet] = new(MethodVideoGet, BilibiliApprovalMode.Auto, false, false, false, false),
        [MethodFeedList] = new(MethodFeedList, BilibiliApprovalMode.Auto, false, false, false, false),
        [MethodLike] = new(MethodLike, BilibiliApprovalMode.Auto, false, false, true, true),
        [MethodFollow] = new(MethodFollow, BilibiliApprovalMode.Auto, false, false, true, true),
        [MethodCommentPost] = new(MethodCommentPost, BilibiliApprovalMode.Auto, true, true, true, true),
        [MethodDynamicPost] = new(MethodDynamicPost, BilibiliApprovalMode.Auto, true, true, true, true),
        [MethodVideoPrepareDraft] = new(MethodVideoPrepareDraft, BilibiliApprovalMode.Auto, true, true, true, true),
        [MethodVideoPublish] = new(MethodVideoPublish, BilibiliApprovalMode.Card, true, true, true, true),
        [MethodCoin] = new(MethodCoin, BilibiliApprovalMode.AlwaysCard, false, false, true, true),
    };

    public static IReadOnlyList<BilibiliActionSpec> AllActions { get; } = [.. ActionMap.Values];

    public static BilibiliActionSpec? FindAction(string method) =>
        ActionMap.TryGetValue(method, out var spec) ? spec : null;

    /// <summary>
    /// 解析生效的审批模式：
    /// - 未知方法默认 AlwaysCard（Fail-Closed）；
    /// - 默认 AlwaysCard 的动作（如 bili.coin）永远硬锁 AlwaysCard，忽略配置中的降级企图；
    /// - 其他动作允许配置覆盖（未配置时采用默认值，如 bili.video.publish 默认 Card）。
    /// </summary>
    public static BilibiliApprovalMode ResolveApprovalMode(string method, BilibiliApprovalMode? configuredOverride = null)
    {
        var spec = FindAction(method);
        if (spec == null)
        {
            return BilibiliApprovalMode.AlwaysCard;
        }

        if (spec.DefaultMode == BilibiliApprovalMode.AlwaysCard)
        {
            return BilibiliApprovalMode.AlwaysCard;
        }

        return configuredOverride ?? spec.DefaultMode;
    }

    /// <summary>校验平台浏览器访问的目标 URL 是否在 B 站白名单域名内。</summary>
    public static BilibiliUrlDecision EvaluatePlatformUrl(string? rawUrl, bool allowLoopbackHttpForTest = false)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return DenyUrl("empty_url");
        }

        var trimmed = rawUrl.Trim();
        if (trimmed.Length > MaxUrlLength)
        {
            return DenyUrl("url_too_long");
        }

        foreach (var ch in trimmed)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return DenyUrl("invalid_url_chars");
            }
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return DenyUrl("invalid_url");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return DenyUrl("url_userinfo_forbidden");
        }

        var scheme = uri.Scheme.ToLowerInvariant();
        var host = uri.Host.ToLowerInvariant();
        if (scheme == "http")
        {
            if (allowLoopbackHttpForTest && IsLoopbackHost(host))
            {
                return new BilibiliUrlDecision(true, "allowed_test_loopback", uri.AbsoluteUri, host);
            }

            return DenyUrl("scheme_not_allowed:http");
        }

        if (scheme != "https")
        {
            return DenyUrl($"scheme_not_allowed:{scheme}");
        }

        if (!AllowedPlatformHosts.Contains(host))
        {
            return new BilibiliUrlDecision(false, "bili_host_not_allowed", string.Empty, host);
        }

        return new BilibiliUrlDecision(true, "allowed", uri.AbsoluteUri, host);
    }

    /// <summary>判断是否命中 B 站风控（-352、-412、HTTP 412 或滑块验证码）。</summary>
    public static bool IsRiskControlTriggered(int apiCode, int httpStatusCode, bool captchaDetected) =>
        apiCode is -352 or -412 || httpStatusCode == 412 || captchaDetected;

    /// <summary>评估风控熔断冷却窗口。</summary>
    public static BilibiliCooldownDecision EvaluateCooldown(DateTimeOffset now, DateTimeOffset? cooldownUntil)
    {
        if (cooldownUntil.HasValue && now < cooldownUntil.Value)
        {
            return new BilibiliCooldownDecision(true, "bili_risk_cooldown", cooldownUntil.Value - now);
        }

        return new BilibiliCooldownDecision(false, "allowed", TimeSpan.Zero);
    }

    /// <summary>评估拟人操作最小间隔。</summary>
    public static BilibiliIntervalDecision EvaluateHumanInterval(DateTimeOffset now, DateTimeOffset? lastActionAt, TimeSpan minInterval)
    {
        if (lastActionAt.HasValue && minInterval > TimeSpan.Zero)
        {
            var elapsed = now - lastActionAt.Value;
            if (elapsed < minInterval)
            {
                return new BilibiliIntervalDecision(false, "bili_human_interval_throttled", minInterval - elapsed);
            }
        }

        return new BilibiliIntervalDecision(true, "allowed", TimeSpan.Zero);
    }

    /// <summary>视频投稿前置质检门控判定。</summary>
    public static VideoQualityDecision EvaluateVideoQuality(VideoQualityMetrics metrics)
    {
        var failures = new List<string>();
        if (double.IsNaN(metrics.DurationSeconds)
            || metrics.DurationSeconds < MinVideoDurationSeconds
            || metrics.DurationSeconds > MaxVideoDurationSeconds)
        {
            failures.Add("video_duration_out_of_range");
        }

        if (metrics.Width < MinVideoWidth || metrics.Height < MinVideoHeight)
        {
            failures.Add("video_resolution_invalid");
        }

        if (!metrics.HasAudioTrack)
        {
            failures.Add("video_missing_audio_track");
        }

        if (double.IsNaN(metrics.BlackFrameRatio)
            || metrics.BlackFrameRatio < 0.0
            || metrics.BlackFrameRatio >= MaxBlackFrameRatio)
        {
            failures.Add("video_black_frame_ratio_exceeded");
        }

        if (metrics.SampledFrameCount < MinSampledFrames || metrics.SampledFrameCount > MaxSampledFrames)
        {
            failures.Add("video_frame_sample_invalid");
        }

        if (!metrics.VlmPassed)
        {
            failures.Add("video_vlm_check_failed");
        }

        if (failures.Count > 0)
        {
            return new VideoQualityDecision(false, failures[0], failures);
        }

        return new VideoQualityDecision(true, "passed", []);
    }

    /// <summary>AI 合成创作声明强断言判定：必须找到控件、DOM 处于选中状态且已留存非空截图证据。</summary>
    public static AiDisclosureDecision EvaluateAiDisclosure(AiDisclosureCheckResult check)
    {
        if (!check.CheckboxFound)
        {
            return new AiDisclosureDecision(false, "ai_disclosure_control_missing");
        }

        if (!check.CheckboxChecked)
        {
            return new AiDisclosureDecision(false, "ai_disclosure_not_checked");
        }

        if (string.IsNullOrWhiteSpace(check.ScreenshotPath) || check.ScreenshotBytes <= 0)
        {
            return new AiDisclosureDecision(false, "ai_disclosure_screenshot_missing");
        }

        return new AiDisclosureDecision(true, "verified");
    }

    private static bool IsLoopbackHost(string host) =>
        host is "127.0.0.1" or "localhost" or "[::1]";

    private static BilibiliUrlDecision DenyUrl(string code) =>
        new(false, code, string.Empty, string.Empty);
}
