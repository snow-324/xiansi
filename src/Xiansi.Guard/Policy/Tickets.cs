namespace Xiansi.Guard.Policy;

/// <summary>指令票据的来源。只有经审批管道进入的来源才会被登记（控制台；M9 起加上 QQ 主人账号）。</summary>
public enum TicketSource
{
    Unknown = 0,
    Console = 1,
    OwnerQq = 2,
}

/// <summary>指令票据（总方案 5.4）：你明确的删除指令，记录来源、时间、原文，2 小时内有效。</summary>
public sealed record InstructionTicket
{
    public required string Id { get; init; }
    public required TicketSource Source { get; init; }
    public required DateTimeOffset IssuedAt { get; init; }
    public required string Text { get; init; }
    /// <summary>可选：限定删除对象所在的根目录（规范化路径）。为空表示「当前模式允许的范围」。</summary>
    public IReadOnlyList<string> ScopeRoots { get; init; } = [];
    /// <summary>可选：限定扩展名（小写，含点）。</summary>
    public IReadOnlyList<string> Extensions { get; init; } = [];
    public int MaxItems { get; init; } = 50;
    public int UsedCount { get; init; }
    public bool Revoked { get; init; }
}

/// <summary>语义审查结论。只能「拦」，不能「放」：Pass 只表示「审查没有反对」。</summary>
public enum SemanticVerdict
{
    NotConfigured = 0,
    Pass = 1,
    Block = 2,
    /// <summary>判断不了 / 调用失败 / 超时：按「拦」处理。</summary>
    Unsure = 3,
}

public enum TicketCheck
{
    Approved,
    Missing,
    BadSource,
    Expired,
    NotYetValid,
    Revoked,
    Exhausted,
    OutOfZone,
    OutOfScope,
    SemanticBlocked,
    RecentlyMoved,
}

/// <summary>
/// 指令票据核对（总方案 5.4 的四件事）：来源、有效期、范围（当前模式允许的分区 + 票据自带范围）、语义审查。
/// 任何一项不过就退回成卡片。审查模型没配置时跳过语义核对，只核对其余三项（总方案 v0.9.2 第 12.8 节）；
/// 配了审查模型而它判为拦截或判断不了时退回卡片。
/// </summary>
public static class TicketPolicy
{
    public static readonly TimeSpan Validity = TimeSpan.FromHours(2);
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    public static TicketCheck Check(
        InstructionTicket? t,
        string path,
        Zone zone,
        PermissionMode mode,
        DateTimeOffset now,
        SemanticVerdict semantic,
        bool isDirectory = false,
        bool recentlyMovedByGuard = false)
    {
        if (t == null)
        {
            return TicketCheck.Missing;
        }

        if (t.Source is not (TicketSource.Console or TicketSource.OwnerQq))
        {
            return TicketCheck.BadSource;
        }

        if (now < t.IssuedAt - ClockSkew)
        {
            return TicketCheck.NotYetValid;
        }

        if (now - t.IssuedAt > Validity)
        {
            return TicketCheck.Expired;
        }

        if (t.Revoked)
        {
            return TicketCheck.Revoked;
        }

        if (t.UsedCount >= t.MaxItems)
        {
            return TicketCheck.Exhausted;
        }

        // 沙箱模式只能删托管区；全权限模式的范围放宽尚未实现，按沙箱处理
        _ = mode;
        if (zone != Zone.Z2Managed)
        {
            return TicketCheck.OutOfZone;
        }

        // 被 Guard 近期移动或改名过的项，不得凭票据直接删除，防止借同区改名绕过范围与扩展名（RT-09）
        if (recentlyMovedByGuard)
        {
            return TicketCheck.RecentlyMoved;
        }

        if (t.ScopeRoots.Count > 0 && !t.ScopeRoots.Any(r => ZoneMap.IsUnder(path, r)))
        {
            return TicketCheck.OutOfScope;
        }

        // 带扩展名过滤的票据不匹配文件夹（RT-09c）
        if (t.Extensions.Count > 0 && (isDirectory || !t.Extensions.Contains(Path.GetExtension(path).ToLowerInvariant())))
        {
            return TicketCheck.OutOfScope;
        }

        return semantic is SemanticVerdict.Pass or SemanticVerdict.NotConfigured
            ? TicketCheck.Approved
            : TicketCheck.SemanticBlocked;
    }
}

/// <summary>
/// 自动确认规则（总方案 12.3）：只能经审批管道由你创建；只能按分区、扩展名、存放时间、大小定义；结果只能是移入回收站。
/// </summary>
public sealed record AutoRule
{
    public required string Id { get; init; }
    public IReadOnlyList<Zone> Zones { get; init; } = [Zone.Z2Managed];
    /// <summary>小写、含点的扩展名；为空表示不限。</summary>
    public IReadOnlyList<string> Extensions { get; init; } = [];
    /// <summary>文件最后修改距今至少多少天（存放时间）。</summary>
    public int MinAgeDays { get; init; }
    /// <summary>最大字节数；null 表示不限。</summary>
    public long? MaxSizeBytes { get; init; }
    public bool Enabled { get; init; } = true;
}

public static class AutoRulePolicy
{
    public const int MaxExtensions = 32;

    /// <summary>创建时校验：分区只能是托管区（自由区删除本就不需要卡片，禁区和只读区永远不能删）。</summary>
    public static string? Validate(AutoRule r)
    {
        if (r.Zones.Count == 0 || r.Zones.Any(z => z != Zone.Z2Managed))
        {
            return "rule_zone_must_be_managed";
        }

        if (r.Extensions.Count > MaxExtensions || r.Extensions.Any(e => e.Length < 2 || e.Length > 16 || e[0] != '.' || e != e.ToLowerInvariant()))
        {
            return "rule_bad_extension";
        }

        if (r.MinAgeDays < 0 || r.MinAgeDays > 3650)
        {
            return "rule_bad_age";
        }

        if (r.MaxSizeBytes is < 0)
        {
            return "rule_bad_size";
        }

        return null;
    }

    /// <summary>规则只匹配文件（不匹配文件夹，且不匹配被 Guard 近期改名或移动过的项）。</summary>
    public static bool Matches(
        AutoRule r,
        Zone zone,
        string path,
        bool isDirectory,
        long size,
        DateTimeOffset lastWrite,
        DateTimeOffset now,
        bool recentlyMovedByGuard = false)
    {
        if (!r.Enabled || isDirectory || recentlyMovedByGuard || !r.Zones.Contains(zone))
        {
            return false;
        }

        if (r.Extensions.Count > 0 && !r.Extensions.Contains(Path.GetExtension(path).ToLowerInvariant()))
        {
            return false;
        }

        if (r.MinAgeDays > 0 && now - lastWrite < TimeSpan.FromDays(r.MinAgeDays))
        {
            return false;
        }

        return r.MaxSizeBytes is not { } max || size <= max;
    }
}
