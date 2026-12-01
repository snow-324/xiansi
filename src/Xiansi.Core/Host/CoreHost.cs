using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Common.Processes;
using Xiansi.Common.Protocol;
using Xiansi.Core.Alarms;
using Xiansi.Core.Cycles;
using Xiansi.Core.Mcp;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;

namespace Xiansi.Core.Host;

/// <summary>Core 的命令行参数。</summary>
public sealed record CoreOptions
{
    public string DataDir { get; init; } = @"D:\Xiansi\data\core";
    /// <summary>boot（登录后第一次）、restart（Supervisor 重启了 Core）、recover（Supervisor 自己恢复后）。</summary>
    public string StartReason { get; init; } = "boot";
    /// <summary>仅供测试：把闹钟的最短间隔改成这么多秒，用来加快长跑节奏。正式运行不要用。</summary>
    public double? TestShortAlarmSeconds { get; init; }
    public int StubTools { get; init; } = 1;
    public double StubAlarmMinutes { get; init; } = 60;
    public double GameRecheckMinutes { get; init; } = 15;
    /// <summary>on：真实判定；off：永不判定为游戏（测试）。</summary>
    public string GameProbe { get; init; } = "on";
    public string? GameFlagFile { get; init; }

    public static CoreOptions Parse(string[] args)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i + 1 < args.Length; i += 2)
        {
            d[args[i].TrimStart('-')] = args[i + 1];
        }

        double? D(string k) => d.TryGetValue(k, out var v) && double.TryParse(v, System.Globalization.CultureInfo.InvariantCulture, out var x) ? x : null;
        return new CoreOptions
        {
            DataDir = d.GetValueOrDefault("data", @"D:\Xiansi\data\core"),
            StartReason = d.GetValueOrDefault("start-reason", "boot"),
            TestShortAlarmSeconds = D("test-short-alarm"),
            StubTools = (int)(D("stub-tools") ?? 1),
            StubAlarmMinutes = D("stub-alarm-minutes") ?? 60,
            GameRecheckMinutes = D("game-recheck-minutes") ?? 15,
            GameProbe = d.GetValueOrDefault("game-probe", "on"),
            GameFlagFile = d.GetValueOrDefault("game-flag-file"),
        };
    }
}

/// <summary>
/// Core 进程宿主：从标准输入读 Supervisor 的消息（继承的匿名管道，只有 Supervisor 能写），向标准输出写状态行。
/// Supervisor 消失（标准输入关闭）时退出。令牌只经这条标准输入，不落盘。
/// </summary>
public sealed class CoreHost : IDisposable
{
    private readonly CoreOptions _o;
    private readonly TextWriter _out;
    private readonly CoreDb _db;
    private readonly CoreRuntime _runtime;
    private readonly GuardMcpClient _guard;
    private readonly TimeProvider _clock = TimeProvider.System;
    private readonly SystemPowerEvents _power;
    private readonly TuningState _tuning;

    public CoreHost(CoreOptions o, TextWriter output)
    {
        _o = o;
        _out = output;
        _tuning = ProcessTuning.ApplyToSelf();
        _db = new CoreDb(Path.Combine(o.DataDir, "core.db"));
        var policy = o.TestShortAlarmSeconds is { } s ? AlarmPolicy.TestShort(TimeSpan.FromSeconds(s)) : AlarmPolicy.Default;
        var alarms = new AlarmStore(_db, _clock, policy);
        var modes = new ModeStore(_db, _clock);
        var cycles = new CycleStore(_db, _clock);
        _guard = new GuardMcpClient(m => Log("security", m));
        Func<GameVerdict> game = BuildGameProbe(o);
        var decider = new StubDecider(o.StubTools, TimeSpan.FromMinutes(o.StubAlarmMinutes));
        _runtime = new CoreRuntime(_db, _clock, alarms, modes, cycles,
            rt => new CycleRunner(cycles, alarms, decider, _guard, game, new NoActiveWork(), _clock, abortReason: () => rt.AbortReason),
            game, new CoreRuntimeOptions { GameRecheck = TimeSpan.FromMinutes(o.GameRecheckMinutes) });
        _runtime.StatusChanged += PublishStatus;
        _power = new SystemPowerEvents();
        Alarms = alarms;
        Cycles = cycles;
    }

    public AlarmStore Alarms { get; }

    public CycleStore Cycles { get; }

    public CoreRuntime Runtime => _runtime;

    private static Func<GameVerdict> BuildGameProbe(CoreOptions o)
    {
        if (o.GameFlagFile != null)
        {
            return new FlagFileGameProbe(o.GameFlagFile).Check;
        }

        if (o.GameProbe == "off")
        {
            return () => GameVerdict.NotGaming;
        }

        var detector = new Lazy<GameDetector>(() => new GameDetector(new Win32GameSignals(), new GameDetectorOptions { GameDirs = GameLibraryDiscovery.Discover() }));
        return () => detector.Value.Detect();
    }

    public async Task<int> RunAsync(Stream stdin, CancellationToken ct)
    {
        Log("start", $"pid={Environment.ProcessId} reason={_o.StartReason} below_normal={_tuning.BelowNormal} eco_qos={_tuning.EcoQos} short_alarm={_o.TestShortAlarmSeconds?.ToString() ?? "off"}");
        _runtime.Start(_o.StartReason, _power);
        var reader = new BoundedLineReader(stdin, Wire.MaxLine);
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadAsync(ct).ConfigureAwait(false);
            if (line.Kind == LineKind.Eof)
            {
                Log("stdin_closed", "Supervisor is gone; exiting");
                return 0;
            }

            if (line.Kind == LineKind.TooLong || Wire.TryParse(line.Text) is not { } msg)
            {
                Log("bad_line", "ignored");
                continue;
            }

            await HandleAsync(msg).ConfigureAwait(false);
            if (Wire.Type(msg) == Wire.Shutdown)
            {
                return 0;
            }
        }

        return 0;
    }

    private async Task HandleAsync(JsonObject msg)
    {
        switch (Wire.Type(msg))
        {
            case Wire.GuardReady:
                _guard.Configure(msg["mcp_pipe"]!.GetValue<string>(), msg["guard_pid"]!.GetValue<int>(), msg["token"]!.GetValue<string>());
                Log("guard_ready", $"guard_pid={msg["guard_pid"]}");
                break;
            case Wire.GuardDown:
                _guard.Clear();
                Log("guard_down", string.Empty);
                break;
            case Wire.UserCommand:
                var disp = _runtime.SubmitCommand(msg["id"]?.GetValue<string>() ?? Guid.NewGuid().ToString("N"), msg["text"]?.GetValue<string>() ?? string.Empty);
                Log("user_command", disp.ToString());
                break;
            case Wire.EmergencyStop:
                await _runtime.EmergencyStopAsync().ConfigureAwait(false);
                Log("emergency_stop", "cycle ended, mode=Paused");
                break;
            case Wire.Resume:
                _runtime.SetMode(ActivityMode.FullAutonomous, "manual_resume");
                Log("resume", string.Empty);
                break;
            case Wire.SetMode:
                if (Enum.TryParse<ActivityMode>(msg["mode"]?.GetValue<string>(), out var m))
                {
                    _runtime.SetMode(m, "manual");
                    Log("set_mode", m.ToString());
                }

                break;
        }
    }

    private void PublishStatus(CoreStatus s)
    {
        lock (_out)
        {
            _out.WriteLine(Wire.Line(Wire.CoreStatus,
                ("state", s.State.ToString().ToLowerInvariant()), ("mode", s.Mode.ToString()), ("game_process", s.GameProcess),
                ("next_wake", s.NextWakeAt?.ToString("O")), ("pending_alarms", s.PendingAlarms), ("deferred", s.WakeDeferred), ("paused_cycle", s.PausedCycle)));
            _out.Flush();
        }
    }

    private void Log(string kind, string detail)
    {
        lock (_out)
        {
            _out.WriteLine(Wire.Line("log", ("kind", kind), ("detail", detail)));
            _out.Flush();
        }
    }

    public void Dispose()
    {
        _power.Dispose();
        _runtime.Dispose();
        _guard.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _db.Dispose();
    }
}
