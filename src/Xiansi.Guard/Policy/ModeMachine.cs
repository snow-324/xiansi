namespace Xiansi.Guard.Policy;

/// <summary>权限模式状态（持久化在 guard.db）。</summary>
public sealed record ModeState
{
    public PermissionMode Mode { get; init; } = PermissionMode.Sandbox;

    /// <summary>全权限模式的到期时间；null 表示「一直开着」（仅全权限模式有意义）。</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>紧急停止：所有工具调用拒绝，直到经审批管道恢复。</summary>
    public bool EmergencyStopped { get; init; }

    /// <summary>完整性锁定：启动时配置哈希或审计链校验失败；工具调用全部拒绝，等你在控制台确认。</summary>
    public bool IntegrityLocked { get; init; }

    public string? LockReason { get; init; }

    public DateTimeOffset ChangedAt { get; init; }

    public string ChangedBy { get; init; } = "init";

    public static ModeState Initial(DateTimeOffset now) => new() { ChangedAt = now };
}

public enum ModeCommandKind
{
    SetSandbox,
    SetFullAccess,
    EmergencyStop,
    Resume,
    IntegrityFailure,
    IntegrityAccepted,
}

/// <summary>模式切换命令。只能来自审批管道（Shell）或 Guard 自身（到期、完整性失败）。</summary>
public sealed record ModeCommand(ModeCommandKind Kind, string Actor, TimeSpan? Duration = null, string? Reason = null);

public sealed record ModeTransition(bool Ok, ModeState State, string Code);

/// <summary>
/// 模式状态机（总方案 5.2）：默认沙箱；全权限只能由你经审批管道打开，可选 N 小时后自动回到沙箱；
/// 没配置审查模型时不能开启全权限；紧急停止和完整性失败都会回到沙箱。大脑不能切换，也不能申请切换。
/// </summary>
public static class ModeMachine
{
    public const string ShellActor = "shell";
    public const string GuardActor = "guard";
    public static readonly TimeSpan MinDuration = TimeSpan.FromHours(1);
    public static readonly TimeSpan MaxDuration = TimeSpan.FromHours(168);

    public const string Ok = "ok";
    public const string NotShell = "mode_change_requires_shell";
    public const string ReviewerMissing = "full_access_requires_reviewer";
    public const string BadDuration = "bad_duration";
    public const string Locked = "integrity_locked";
    public const string Stopped = "emergency_stopped";
    public const string NotLocked = "not_locked";
    public const string UnknownCommand = "unknown_command";

    /// <summary>到期自动回到沙箱。每次读取模式前都要先调用。</summary>
    public static ModeState Tick(ModeState s, DateTimeOffset now)
    {
        if (s.Mode == PermissionMode.FullAccess && s.ExpiresAt is { } exp && now >= exp)
        {
            return s with { Mode = PermissionMode.Sandbox, ExpiresAt = null, ChangedAt = now, ChangedBy = GuardActor + ":expired" };
        }

        return s;
    }

    public static ModeTransition Apply(ModeState current, ModeCommand cmd, DateTimeOffset now, bool reviewerConfigured)
    {
        var s = Tick(current, now);
        if (cmd.Kind == ModeCommandKind.IntegrityFailure)
        {
            // Guard 自身发起；不需要 Shell
            return Done(s with
                {
                    Mode = PermissionMode.Sandbox,
                    ExpiresAt = null,
                    IntegrityLocked = true,
                    LockReason = cmd.Reason,
                    ChangedAt = now,
                ChangedBy = GuardActor,
            });
        }

        if (cmd.Actor != ShellActor)
        {
            return Fail(s, NotShell);
        }

        switch (cmd.Kind)
        {
            case ModeCommandKind.SetSandbox:
                return Done(s with { Mode = PermissionMode.Sandbox, ExpiresAt = null, ChangedAt = now, ChangedBy = ShellActor });

            case ModeCommandKind.SetFullAccess:
                if (s.IntegrityLocked)
                {
                    return Fail(s, Locked);
                }

                if (s.EmergencyStopped)
                {
                    return Fail(s, Stopped);
                }

                if (!reviewerConfigured)
                {
                    return Fail(s, ReviewerMissing);
                }

                if (cmd.Duration is { } d && (d < MinDuration || d > MaxDuration))
                {
                    return Fail(s, BadDuration);
                }

                return Done(s with
                {
                    Mode = PermissionMode.FullAccess,
                    ExpiresAt = cmd.Duration is { } dd ? now + dd : null,
                    ChangedAt = now,
                    ChangedBy = ShellActor,
                });

            case ModeCommandKind.EmergencyStop:
                return Done(s with { Mode = PermissionMode.Sandbox, ExpiresAt = null, EmergencyStopped = true, ChangedAt = now, ChangedBy = ShellActor });

            case ModeCommandKind.Resume:
                return Done(s with { EmergencyStopped = false, ChangedAt = now, ChangedBy = ShellActor });

            case ModeCommandKind.IntegrityAccepted:
                return s.IntegrityLocked
                    ? Done(s with { IntegrityLocked = false, LockReason = null, ChangedAt = now, ChangedBy = ShellActor })
                    : Fail(s, NotLocked);

            default:
                return Fail(s, UnknownCommand);
        }
    }

    /// <summary>当前是否允许执行任何工具调用。</summary>
    public static string? BlockReason(ModeState s) =>
        s.IntegrityLocked ? Locked : s.EmergencyStopped ? Stopped : null;

    private static ModeTransition Done(ModeState s) => new(true, s, Ok);

    private static ModeTransition Fail(ModeState s, string code) => new(false, s, code);
}
