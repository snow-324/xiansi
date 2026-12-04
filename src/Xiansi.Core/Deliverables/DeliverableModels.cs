namespace Xiansi.Core.Deliverables;

/// <summary>成果卡片状态。</summary>
public static class DeliverableStatus
{
    public const string Pending = "pending";
    public const string Delivered = "delivered";
    public const string Rejected = "rejected";
    public const string Invalidated = "invalidated";

    public static bool IsValid(string? status) =>
        status is Pending or Delivered or Rejected or Invalidated;
}

/// <summary>成果交付账本操作类型。</summary>
public static class DeliverableLedgerAction
{
    public const string Proposed = "proposed";
    public const string Delivered = "delivered";
    public const string Rejected = "rejected";
    public const string Invalidated = "invalidated";
}

/// <summary>成果交付配置（生产指向自由区与桌面\闲思成果，测试一律注入临时夹具目录）。</summary>
public sealed record DeliverableOptions
{
    public string PlaygroundRoot { get; init; } = @"D:\Xiansi\playground";

    /// <summary>目标交付根目录；测试必须覆盖为 D:\Xiansi\_spike\m6-2-*\deliverables。</summary>
    public string DeliverablesRoot { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        "闲思成果");

    public int MaxTitleLength { get; init; } = 200;

    public int MaxSummaryLength { get; init; } = 2000;

    public int MaxReasonLength { get; init; } = 500;

    public int MaxFilesPerDeliverable { get; init; } = 32;

    public long MaxFileSizeBytes { get; init; } = 100L * 1024 * 1024;

    public long MaxTotalSizeBytes { get; init; } = 512L * 1024 * 1024;
}

/// <summary>单个待交付/已交付文件条目。</summary>
public sealed record DeliverableItem(
    long Id,
    string SourcePath,
    string RelativePath,
    string Sha256,
    long SizeBytes,
    string? DeliveredPath,
    string? DeliveredSha256);

/// <summary>成果卡片完整记录。</summary>
public sealed record DeliverableCard(
    string DeliverableId,
    string Title,
    string Summary,
    string? TargetSubdir,
    string Status,
    string? SourceCycleId,
    bool Tainted,
    IReadOnlyList<string> TaintSources,
    string? TaintWarning,
    IReadOnlyList<DeliverableItem> Items,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? ResolvedAt,
    string? ResolutionReason);

/// <summary>只追加成果交付审计账本条目。</summary>
public sealed record DeliverableLedgerEntry(
    long Seq,
    string DeliverableId,
    string Action,
    string Actor,
    string? FromStatus,
    string ToStatus,
    string? CycleId,
    bool Tainted,
    string? DetailJson,
    DateTimeOffset At);

/// <summary>成果操作结果。</summary>
public sealed record DeliverableOperationResult(
    bool Ok,
    DeliverableCard? Card,
    string? ErrorCode = null,
    string? ErrorMessage = null)
{
    public static DeliverableOperationResult Success(DeliverableCard card) => new(true, card);

    public static DeliverableOperationResult Failure(string code, string message, DeliverableCard? card = null) =>
        new(false, card, code, message);
}
