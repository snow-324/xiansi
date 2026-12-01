using Xiansi.Common.Games;

namespace Xiansi.Guard.Platform;

/// <summary>
/// 流水线第 7 步「游戏检查」的真实实现：包装共享库里的 <see cref="GameDetector"/>（ADR-007，Core 与 Guard 共用同一套判定）。
/// 检测器第一次使用时才创建（索引游戏库 exe 名约 1.4 秒），结果缓存 3 秒，避免每次工具调用都枚举进程。
/// </summary>
public sealed class RealGameProbe : IGameActivityProbe
{
    private readonly Lazy<GameDetector> _detector;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _ttl = TimeSpan.FromSeconds(3);
    private readonly object _lock = new();
    private DateTimeOffset _at = DateTimeOffset.MinValue;
    private bool _last;

    public RealGameProbe(Func<GameDetector>? factory = null, TimeProvider? clock = null)
    {
        _clock = clock ?? TimeProvider.System;
        _detector = new Lazy<GameDetector>(factory ?? DefaultDetector);
    }

    public GameVerdict? LastVerdict { get; private set; }

    public bool IsUserGaming()
    {
        lock (_lock)
        {
            var now = _clock.GetUtcNow();
            if (now - _at < _ttl)
            {
                return _last;
            }

            LastVerdict = _detector.Value.Detect();
            _last = LastVerdict.IsGaming;
            _at = now;
            return _last;
        }
    }

    private static GameDetector DefaultDetector() =>
        new(new Win32GameSignals(), new GameDetectorOptions { GameDirs = GameLibraryDiscovery.Discover() });
}
