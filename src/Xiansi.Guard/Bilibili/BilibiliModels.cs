using Xiansi.Guard.Policy.Bilibili;

namespace Xiansi.Guard.Bilibili;

public sealed record OutboundPrivacyResult(
    bool Allowed,
    string Code,
    string Layer,
    IReadOnlyList<string> MatchedRules,
    string? Detail = null);

public sealed record BilibiliCircuitBreakerState(
    bool InCooldown,
    DateTimeOffset? CooldownUntil,
    string? LastReason,
    int? LastApiCode,
    DateTimeOffset? LastTrippedAt);

public sealed record BilibiliVideoInfo(
    bool Ok,
    string? Bvid,
    long? Aid,
    string? Title,
    string? Description,
    string? OwnerName,
    long? OwnerMid,
    int DurationSeconds,
    long ViewCount,
    long LikeCount,
    bool FromCache,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    int? ApiCode = null);

public sealed record BilibiliLoginStatus(
    bool Ok,
    bool LoggedIn,
    long? Mid,
    string? Username,
    string ProfileDir,
    string? ErrorCode = null,
    string? ErrorMessage = null);

public sealed record BilibiliLoginStartResult(
    bool Ok,
    string? QrUrl,
    string? QrScreenshotPath,
    string? SessionHint,
    string? ErrorCode = null,
    string? ErrorMessage = null);

public sealed record BilibiliFeedItem(
    string DynamicId,
    long AuthorMid,
    string AuthorName,
    string Text,
    string? Bvid,
    DateTimeOffset? PublishedAtUtc);

public sealed record BilibiliFeedResult(
    bool Ok,
    IReadOnlyList<BilibiliFeedItem> Items,
    string? ErrorCode = null,
    string? ErrorMessage = null);

public sealed record BilibiliActionResult(
    bool Ok,
    string? TargetId = null,
    string? ResourceUrl = null,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    int? ApiCode = null,
    bool CaptchaDetected = false);

public sealed record BilibiliDraftUploadRequest(
    string VideoPath,
    string Title,
    string Description,
    IReadOnlyList<string> Tags,
    string? CoverPath,
    string EvidenceScreenshotPath,
    bool RequireAiDisclosure = true);

public sealed record BilibiliDraftUploadResult(
    bool Ok,
    string? DraftId,
    string? DraftUrl,
    AiDisclosureCheckResult AiDisclosure,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    int? ApiCode = null,
    bool CaptchaDetected = false);

public sealed record MediaProbeResult(
    bool Ok,
    double DurationSeconds,
    int Width,
    int Height,
    bool HasAudioTrack,
    double BlackFrameRatio,
    IReadOnlyList<string> SampledFramePaths,
    string? ErrorCode = null,
    string? ErrorMessage = null);

public sealed record VlmFrameReviewResult(
    bool Passed,
    string Code,
    string? Reason = null);

public sealed record VideoQualityReport(
    bool Passed,
    string Code,
    IReadOnlyList<string> Failures,
    double DurationSeconds,
    int Width,
    int Height,
    bool HasAudioTrack,
    double BlackFrameRatio,
    IReadOnlyList<string> SampledFramePaths,
    string? VlmReason = null);

public sealed record PreparedDraftRecord(
    string DraftId,
    string VideoPath,
    string Title,
    string Description,
    IReadOnlyList<string> Tags,
    string? CoverPath,
    string? DraftUrl,
    string AiDisclosureScreenshotPath,
    long AiDisclosureScreenshotBytes,
    IReadOnlyList<string> SampledFramePaths,
    double DurationSeconds,
    int Width,
    int Height,
    double BlackFrameRatio,
    DateTimeOffset PreparedAtUtc);
