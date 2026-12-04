using Xiansi.Core.Memory;

namespace Xiansi.Core.Skills;

/// <summary>技能版本状态（只追加账本，旧版本归档不删）。</summary>
public static class SkillStatus
{
    public const string Active = "active";
    public const string PendingApproval = "pending_approval";
    public const string Archived = "archived";

    public static bool IsValid(string? status) =>
        status is Active or PendingApproval or Archived;
}

/// <summary>技能账本操作类型。</summary>
public static class SkillLedgerAction
{
    public const string Proposed = "proposed";
    public const string Activated = "activated";
    public const string Approved = "approved";
    public const string Rejected = "rejected";
    public const string Archived = "archived";
}

/// <summary>技能系统配置。</summary>
public sealed record SkillStoreOptions
{
    /// <summary>技能正文最大字符数（防止撑爆大脑上下文）。</summary>
    public int MaxContentLength { get; init; } = 32_768;

    /// <summary>技能简短描述最大字符数（控制 RECALL 索引 token 开销）。</summary>
    public int MaxSummaryLength { get; init; } = 300;

    /// <summary>提议/审批理由最大字符数。</summary>
    public int MaxReasonLength { get; init; } = 500;

    /// <summary>最多标签数。</summary>
    public int MaxTags { get; init; } = 16;

    /// <summary>单个标签最大字符数。</summary>
    public int MaxTagLength { get; init; } = 32;

    /// <summary>RECALL 阶段默认最多注入多少条活跃技能索引。</summary>
    public int MaxRecallIndexCount { get; init; } = 64;

    /// <summary>干净周期产出的技能是否也要求人工批准（默认 false，直接激活；受污染周期始终强制待审）。</summary>
    public bool RequireApprovalForCleanProposals { get; init; }
}

/// <summary>
/// 轻量技能索引条目（用于 RECALL 阶段注入大脑与列表展示，不含技能正文）。
/// </summary>
public sealed record SkillIndexEntry(
    string SkillId,
    string Name,
    int Version,
    string Summary,
    string Status,
    IReadOnlyList<string> Tags,
    MemoryProvenance Provenance,
    bool Tainted,
    string? SourceCycleId,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

/// <summary>完整技能记录（含正文与审计元数据，仅在按需加载或详情查询时返回）。</summary>
public sealed record SkillRecord(
    string SkillId,
    string Name,
    int Version,
    string Summary,
    string Content,
    string ContentSha256,
    string Status,
    IReadOnlyList<string> Tags,
    MemoryProvenance Provenance,
    bool Tainted,
    IReadOnlyList<string> TaintSources,
    string? SourceCycleId,
    string Reason,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? ResolvedAt,
    string? ResolutionReason);

/// <summary>只追加技能审计账本条目。</summary>
public sealed record SkillLedgerEntry(
    long Seq,
    string SkillId,
    string Name,
    int Version,
    string Action,
    string Actor,
    string? FromStatus,
    string ToStatus,
    string? CycleId,
    bool Tainted,
    MemoryProvenance Provenance,
    string ContentSha256,
    string? Reason,
    DateTimeOffset At);

/// <summary>技能操作结果。</summary>
public sealed record SkillOperationResult(
    bool Ok,
    SkillRecord? Skill,
    string? ErrorCode = null,
    string? ErrorMessage = null)
{
    public static SkillOperationResult Success(SkillRecord skill) => new(true, skill);

    public static SkillOperationResult Failure(string code, string message) => new(false, null, code, message);
}
