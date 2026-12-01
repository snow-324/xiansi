namespace Xiansi.Supervisor.Restart;

public sealed record RestartOptions
{
    /// <summary>第一次重启前的等待。之后每连续崩溃一次翻倍（0.5 s → 1 s → 2 s …，ADR-001 实测的指数退避）。</summary>
    public TimeSpan Base { get; init; } = TimeSpan.FromMilliseconds(500);

    public TimeSpan Max { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>安全模式的窗口：10 分钟内崩溃 5 次。</summary>
    public TimeSpan CrashWindow { get; init; } = TimeSpan.FromMinutes(10);

    public int CrashLimit { get; init; } = 5;

    /// <summary>进程稳定运行超过这个时长后再崩溃，退避重新从头算。</summary>
    public TimeSpan StableAfter { get; init; } = TimeSpan.FromMinutes(2);
}

public sealed record RestartDecision(TimeSpan Delay, bool EnterSafeMode, int CrashesInWindow);

/// <summary>
/// 重启策略（纯逻辑，时间由调用方传入，便于单元测试）：
/// 每个进程独立的指数退避；Guard 与 Core 的崩溃合并计数，<see cref="RestartOptions.CrashWindow"/> 内达到
/// <see cref="RestartOptions.CrashLimit"/> 次就进入安全模式（只开 Shell，不跑 Core）。
/// </summary>
public sealed class RestartPolicy
{
    private readonly RestartOptions _o;
    private readonly Dictionary<string, int> _consecutive = [];
    private readonly Dictionary<string, DateTimeOffset> _startedAt = [];
    private readonly List<DateTimeOffset> _crashes = [];

    public RestartPolicy(RestartOptions? options = null) => _o = options ?? new RestartOptions();

    public RestartOptions Options => _o;

    public void RecordStart(string name, DateTimeOffset now) => _startedAt[name] = now;

    /// <summary>
    /// 一个进程意外退出了。<paramref name="countsTowardSafeMode"/>：是否计入安全模式的崩溃计数（Guard 与 Core 计入；
    /// Shell 崩溃循环时进入「只开 Shell」没有意义，所以只退避重启，不计入）。
    /// </summary>
    public RestartDecision OnExit(string name, DateTimeOffset now, bool countsTowardSafeMode)
    {
        var stable = _startedAt.TryGetValue(name, out var s) && now - s >= _o.StableAfter;
        var n = stable ? 1 : _consecutive.GetValueOrDefault(name) + 1;
        _consecutive[name] = n;
        if (countsTowardSafeMode)
        {
            _crashes.Add(now);
        }

        Prune(now);
        var delay = TimeSpan.FromMilliseconds(Math.Min(_o.Max.TotalMilliseconds, _o.Base.TotalMilliseconds * Math.Pow(2, Math.Min(n - 1, 20))));
        return new RestartDecision(delay, countsTowardSafeMode && _crashes.Count >= _o.CrashLimit, _crashes.Count);
    }

    public int CrashesInWindow(DateTimeOffset now)
    {
        Prune(now);
        return _crashes.Count;
    }

    /// <summary>离开安全模式（用户手动恢复）：崩溃计数和退避都清零。</summary>
    public void Reset()
    {
        _crashes.Clear();
        _consecutive.Clear();
    }

    private void Prune(DateTimeOffset now) => _crashes.RemoveAll(t => now - t > _o.CrashWindow);
}
