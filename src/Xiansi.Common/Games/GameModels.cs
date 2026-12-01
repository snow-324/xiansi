namespace Xiansi.Common.Games;

/// <summary>命中了哪一类信号（ADR-007）。</summary>
public enum GameSignal
{
    None,
    /// <summary>独占全屏或 D3D 全屏（SHQueryUserNotificationState）。</summary>
    ExclusiveFullscreen,
    /// <summary>前台是覆盖整个屏幕的无边框窗口。</summary>
    BorderlessFullscreen,
    /// <summary>命中游戏清单（Steam / Epic 游戏库、Minecraft、手动添加的程序）。</summary>
    GameList,
    /// <summary>GPU 占用（可选，默认关闭）。</summary>
    Gpu,
}

/// <summary>判定结果。<see cref="Process"/> 写明命中的是哪个进程，方便你发现误判。</summary>
public sealed record GameVerdict(bool IsGaming, GameSignal Signal, string? Process, string Detail)
{
    public static GameVerdict NotGaming { get; } = new(false, GameSignal.None, null, "no signal");

    public override string ToString() => IsGaming ? $"gaming:{Signal}:{Process ?? "?"} ({Detail})" : "not_gaming";
}

/// <summary>SHQueryUserNotificationState 的取值（与 Win32 同名同值）。</summary>
public enum UserNotificationState
{
    Unknown = 0,
    NotPresent = 1,
    Busy = 2,
    RunningD3DFullScreen = 3,
    PresentationMode = 4,
    AcceptsNotifications = 5,
    QuietTime = 6,
    App = 7,
}

/// <summary>前台窗口的事实。</summary>
public sealed record ForegroundWindowInfo(string ClassName, string? ProcessImage, bool CoversMonitor, bool Borderless)
{
    public bool CoversMonitorBorderless => CoversMonitor && Borderless;
}

/// <summary>枚举到的进程：名字（不含扩展名）、PID。</summary>
public sealed record RunningProcess(int Pid, string Name);

/// <summary>
/// 系统信号的抽象。判定逻辑（<see cref="GameDetector"/>）只依赖它，所以可以用替身做单元测试；
/// 真实实现 <see cref="Win32GameSignals"/> 只读系统状态，不对任何窗口做输入、置顶或激活。
/// </summary>
public interface IGameSignals
{
    UserNotificationState QueryNotificationState();

    ForegroundWindowInfo? GetForegroundWindow();

    IReadOnlyList<RunningProcess> EnumerateProcesses();

    string? GetProcessImagePath(int pid);

    /// <summary>进程主窗口标题（只用来识别 javaw 版 Minecraft）。</summary>
    string? GetMainWindowTitle(int pid);

    /// <summary>GPU 占用百分比；不可用返回 null。</summary>
    int? GpuUtilizationPercent();
}
