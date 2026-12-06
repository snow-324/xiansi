using Xiansi.Core.Storage;

namespace Xiansi.Core.Modes;

/// <summary>唤醒来源：用户指令、渠道消息（如 QQ 主人私聊）、闹钟、开机或从睡眠恢复（总方案 6.1、ADR-048）。</summary>
public enum WakeSource
{
    Alarm,
    UserCommand,
    /// <summary>开机或登录后的第一次启动。</summary>
    Boot,
    /// <summary>从睡眠（系统电源）中恢复。</summary>
    Resume,
    /// <summary>外部渠道消息（M9 QQ：主人私聊按 UserCommand 规则处理，游戏期间也唤醒轻回复）。</summary>
    ChannelMessage,
}

public static class WakeSourceExtensions
{
    /// <summary>自主唤醒：闹钟、开机、恢复。打游戏时这三种一律推迟；用户指令与主人私聊渠道消息照样执行（只做轻量回复）。</summary>
    public static bool IsAutonomous(this WakeSource s) => s is not (WakeSource.UserCommand or WakeSource.ChannelMessage);
}

/// <summary>活动模式（总方案 6.4）：和权限模式是两个独立的开关。</summary>
public enum ActivityMode
{
    /// <summary>全自主（默认）。</summary>
    FullAutonomous,
    /// <summary>仅管家：自主唤醒只做管家的事（M5 起生效；本阶段只记在周期的 scope 里）。</summary>
    StewardOnly,
    /// <summary>仅响应：不自主唤醒，只响应你的指令。</summary>
    RespondOnly,
    /// <summary>暂停：只停自主唤醒；主人指令照常执行，执行完回到暂停，不会自己恢复自主（总方案 6.4、第 21 节第 41 条）。紧急停止后进入这个模式。</summary>
    Paused,
}

public static class ActivityPolicy
{
    /// <summary>返回 null 表示允许；否则是拒绝原因。</summary>
    public static string? Blocks(ActivityMode mode, WakeSource source) => mode switch
    {
        ActivityMode.FullAutonomous => null,
        ActivityMode.StewardOnly => null,
        ActivityMode.RespondOnly => source.IsAutonomous() ? "mode_respond_only" : null,
        ActivityMode.Paused => source.IsAutonomous() ? "mode_paused" : null,
        _ => "mode_paused",
    };

    /// <summary>周期的作用范围：交给 M3 的大脑决定怎么受限。</summary>
    public static string Scope(ActivityMode mode, WakeSource source) => source is WakeSource.UserCommand or WakeSource.ChannelMessage
        ? "respond"
        : mode == ActivityMode.StewardOnly ? "steward" : "full";
}

/// <summary>活动模式持久化在 core.db；重启后保持（暂停状态不会因为崩溃重启而「自动恢复」）。</summary>
public sealed class ModeStore
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;

    public ModeStore(CoreDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    public ActivityMode Get() =>
        _db.Scalar("SELECT mode FROM activity_mode WHERE id=1") is string s && Enum.TryParse<ActivityMode>(s, out var m) ? m : ActivityMode.FullAutonomous;

    public void Set(ActivityMode mode, string reason) =>
        _db.Exec("INSERT INTO activity_mode(id,mode,changed_at,reason) VALUES(1,$m,$t,$r) ON CONFLICT(id) DO UPDATE SET mode=excluded.mode, changed_at=excluded.changed_at, reason=excluded.reason",
            ("$m", mode.ToString()), ("$t", CoreDb.Ts(_clock.GetUtcNow())), ("$r", reason));
}
