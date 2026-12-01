using Xiansi.Common.Games;
using Xiansi.Common.Power;
using Xiansi.Core.Wake;

namespace Xiansi.Core.Host;

/// <summary>真实的电源事件：系统从睡眠恢复时触发一次唤醒（唤醒来源之一）。</summary>
public sealed class SystemPowerEvents : IPowerEvents, IDisposable
{
    private readonly SuspendResumeWatcher _watcher = new();

    public SystemPowerEvents() => _watcher.Resumed += () => Resumed?.Invoke();

    public event Action? Resumed;

    public void Dispose() => _watcher.Dispose();
}

/// <summary>
/// 测试开关：标志文件存在就视为「在打游戏」。用于真实进程的混沌测试、长跑脚本、验收脚本里
/// 不必真的开游戏、不碰主桌面就能验证让路逻辑。只在 <c>--game-flag-file</c> 指定时启用。
/// </summary>
public sealed class FlagFileGameProbe
{
    private readonly string _path;

    public FlagFileGameProbe(string path) => _path = path;

    public GameVerdict Check() => File.Exists(_path)
        ? new GameVerdict(true, GameSignal.GameList, "flag-file:" + _path, "test flag file present")
        : GameVerdict.NotGaming;
}
