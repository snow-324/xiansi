using Xiansi.Common.Games;
using Xiansi.Core.Alarms;
using Xiansi.Core.Cycles;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

/// <summary>可开关的游戏状态。</summary>
public sealed class ToggleGame
{
    public volatile bool Gaming;

    public int Checks;

    public GameVerdict Check()
    {
        Interlocked.Increment(ref Checks);
        return Gaming ? new GameVerdict(true, GameSignal.GameList, @"D:\game\steam\steamapps\common\Game\game.exe", "test") : GameVerdict.NotGaming;
    }
}

public sealed class FakeTools : IToolInvoker
{
    private readonly object _lock = new();

    public List<string> Calls { get; } = [];

    /// <summary>每次调用前的钩子（可以推进时钟、翻转游戏状态、阻塞等）。</summary>
    public Func<int, CancellationToken, Task>? Hook { get; set; }

    public bool Fail { get; set; }

    public async Task<ToolResult> CallAsync(string name, System.Text.Json.Nodes.JsonObject? args, CancellationToken ct)
    {
        int n;
        lock (_lock)
        {
            Calls.Add(name);
            n = Calls.Count;
        }

        if (Hook != null)
        {
            await Hook(n, ct);
        }

        if (Fail)
        {
            throw new InvalidOperationException("tool exploded");
        }

        return new ToolResult(true, "{\"ok\":true}");
    }
}

public sealed class FakeDecider(int tools, TimeSpan nextAlarm, string reason = "test") : IDecider
{
    public List<CycleContext> Contexts { get; } = [];

    public Task<Decision> DecideAsync(CycleContext ctx, CancellationToken ct)
    {
        Contexts.Add(ctx);
        var list = ctx.Request.LightOnly ? [] : Enumerable.Range(0, tools).Select(_ => new ToolRequest("guard_status")).ToList();
        return Task.FromResult(new Decision(list, nextAlarm, reason));
    }
}

public sealed class FakePower : IPowerEvents
{
    public event Action? Resumed;

    public void Raise() => Resumed?.Invoke();
}

/// <summary>Core 测试台：真实的 core.db（临时目录）+ 手动时钟 + 替身工具/游戏/决策。</summary>
public sealed class Rig : IDisposable
{
    public M2Temp Temp = new("core");
    public ManualTimeProvider Clock = new();
    public CoreDb Db;
    public AlarmStore Alarms;
    public ModeStore Modes;
    public CycleStore Cycles;
    public FakeTools Tools = new();
    public ToggleGame Game = new();
    public FakeDecider Decider;
    public FakePower Power = new();
    public CoreRuntime Runtime = null!;
    public CycleLimits Limits;
    public TimeSpan Recheck = TimeSpan.FromMinutes(15);
    public readonly string DbPath;
    private readonly AlarmPolicy _policy;

    public Rig(int tools = 1, TimeSpan? nextAlarm = null, CycleLimits? limits = null, AlarmPolicy? policy = null)
    {
        DbPath = Path.Combine(Temp.Root, "core.db");
        Db = new CoreDb(DbPath);
        _policy = policy ?? AlarmPolicy.Default;
        Alarms = new AlarmStore(Db, Clock, _policy);
        Modes = new ModeStore(Db, Clock);
        Cycles = new CycleStore(Db, Clock);
        Decider = new FakeDecider(tools, nextAlarm ?? TimeSpan.FromMinutes(60));
        Limits = limits ?? new CycleLimits();
        Build();
    }

    private void Build()
    {
        Runtime = new CoreRuntime(Db, Clock, Alarms, Modes, Cycles,
            rt => new CycleRunner(Cycles, Alarms, Decider, Tools, Game.Check, new NoActiveWork(), Clock, Limits, () => rt.AbortReason),
            Game.Check, new CoreRuntimeOptions { GameRecheck = Recheck });
    }

    public async Task StartAsync(string reason = "restart")
    {
        Runtime.Start(reason, Power);
        await Runtime.DrainAsync();
    }

    /// <summary>推进时间并等所有处理完成。</summary>
    public async Task AdvanceAsync(TimeSpan by)
    {
        Clock.Advance(by);
        await Runtime.DrainAsync();
    }

    /// <summary>模拟进程崩溃重启：丢掉运行时与数据库连接，用同一个 core.db 重新来过。</summary>
    public void Crash()
    {
        Runtime.Dispose();
        Db.Dispose();
        Db = new CoreDb(DbPath);
        Alarms = new AlarmStore(Db, Clock, _policy);
        Modes = new ModeStore(Db, Clock);
        Cycles = new CycleStore(Db, Clock);
        Build();
    }

    public List<(string Source, string Outcome, string? Detail)> WakeLog() =>
        Db.Query("SELECT source,outcome,detail FROM wake_log ORDER BY seq", r => (r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2)));

    public IReadOnlyList<CycleRow> AllCycles() => [.. Cycles.Recent(1000).Reverse()];

    public void Dispose()
    {
        Runtime.Dispose();
        Db.Dispose();
        Temp.Dispose();
    }
}
