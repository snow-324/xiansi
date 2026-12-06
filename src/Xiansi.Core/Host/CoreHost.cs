using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Common.Processes;
using Xiansi.Common.Protocol;
using Xiansi.Core.Alarms;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Deliverables;
using Xiansi.Core.Mcp;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Qq;
using Xiansi.Core.Skills;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;
using Xiansi.Llm;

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
    /// <summary>on：真实判定；off：关闭游戏让路（2026-12-06 用户决策默认关闭，可用 --game-probe on 重新开启）。</summary>
    public string GameProbe { get; init; } = "off";
    public string? GameFlagFile { get; init; }
    /// <summary>自由区根目录（成果交付源文件校验边界）。</summary>
    public string PlaygroundDir { get; init; } = @"D:\Xiansi\playground";
    /// <summary>成果交付目标根目录（默认桌面\闲思成果；测试必须注入临时夹具目录）。</summary>
    public string? DeliverablesRootDir { get; init; }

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
            GameProbe = d.GetValueOrDefault("game-probe", "off"),
            GameFlagFile = d.GetValueOrDefault("game-flag-file"),
            PlaygroundDir = d.GetValueOrDefault("playground", @"D:\Xiansi\playground"),
            DeliverablesRootDir = d.GetValueOrDefault("deliverables-root"),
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
    private readonly SqliteCostStore _costStore;
    private readonly BudgetController _budget;
    private readonly LlmConfigStore _configStore;
    private readonly LlmRouter _llm;
    private readonly OllamaEmbeddingProvider _embedder;
    private readonly CoreMemoryGitStore _coreMemory;
    private readonly PublicPersonaStore _publicPersona;
    private readonly MemoryStore _memory;
    private readonly DreamEngine _dream;
    private readonly SkillStore _skills;
    private readonly DeliverableStore _deliverables;
    private readonly GameListStore _gameList;
    private readonly BrainDecider _brain;
    private readonly CycleStreamThrottler _streamThrottler;
    private readonly CoreRuntime _runtime;
    private readonly CoreRequestHandler _requests;
    private readonly GuardMcpClient _guard;
    private readonly GuardMcpClient _qqInboxGuard;
    private readonly QqInboxPoller _qqPoller;
    private readonly TimeProvider _clock = TimeProvider.System;
    private readonly SystemPowerEvents _power;
    private readonly TuningState _tuning;
    private volatile bool _disposed;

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
        // QQ 收件箱长轮询使用独立 MCP 连接，避免阻塞主 _guard 的大脑工具调用
        _qqInboxGuard = new GuardMcpClient(m => Log("security", m));
        _gameList = new GameListStore(_db, _clock);
        var (game, builtinGameCount) = BuildGameProbe(o, _gameList);

        // M3：模型路由、花费账本、分层记忆与自研轻量大脑（无配置文件时自动降级为规则引擎，绝不隐式读环境变量 Key）
        _costStore = new SqliteCostStore(_db.Connection, _db.SyncLock);
        _budget = new BudgetController(_costStore, _clock);
        _configStore = LlmConfigStore.ForCoreDataDir(o.DataDir);
        var loadedLlmCfg = _configStore.Load();
        var z0Ledger = new SqliteZ0DisclosureLedger(_db, _clock);
        var privacyFilter = new PrivacyFilter(loadedLlmCfg.Privacy, [o.DataDir], z0Ledger);
        _llm = new LlmRouter(_configStore, _budget, privacyFilter);
        _skills = new SkillStore(_db, _clock);
        var defaultDeliverablesRoot = o.DeliverablesRootDir
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "闲思成果");
        _deliverables = new DeliverableStore(_db, _clock, new DeliverableOptions
        {
            PlaygroundRoot = o.PlaygroundDir,
            DeliverablesRoot = defaultDeliverablesRoot,
        });
        cycles.JournalChanged += PublishJournalAppended;
        _embedder = new OllamaEmbeddingProvider(timeout: TimeSpan.FromSeconds(2));
        var search = new MemorySearchEngine(_db, _embedder, _clock);
        _coreMemory = new CoreMemoryGitStore(Path.Combine(o.DataDir, "memory"));
        var userPromptPath = Path.Combine(o.DataDir, "user_prompt.md");
        _publicPersona = new PublicPersonaStore(_coreMemory, userPromptPath, _clock, BrainDecider.DefaultUserPrompt);
        _memory = new MemoryStore(_db, _clock, search, _coreMemory);
        _dream = new DreamEngine(_memory, _coreMemory, _llm);
        var cards = new CardTracker(_db, _clock);
        _brain = new BrainDecider(_llm, _memory, _coreMemory, cards, _dream, new BrainOptions
        {
            DefaultAlarmDelay = TimeSpan.FromMinutes(o.StubAlarmMinutes),
            UserPromptPath = userPromptPath,
            PublicPersona = _publicPersona,
        }, _skills, _deliverables);
        _streamThrottler = new CycleStreamThrottler(WriteCycleStream);
        _brain.StreamEmitted += _streamThrottler.Push;

        _runtime = new CoreRuntime(_db, _clock, alarms, modes, cycles,
            rt => new CycleRunner(cycles, alarms, _brain, _guard, game, new NoActiveWork(), _clock, abortReason: () => rt.AbortReason),
            game,
            new CoreRuntimeOptions { GameRecheck = TimeSpan.FromMinutes(o.GameRecheckMinutes) },
            autonomousGate: _ => _budget.CheckAutonomousGate());
        _qqPoller = new QqInboxPoller(
            _db,
            new McpQqInboxClient(_qqInboxGuard),
            _runtime,
            _clock,
            debouncerOptions: new PrivateDebouncerOptions(),
            waitTimeoutMs: 25_000,
            groupOptions: new GroupDebouncerOptions(),
            airReader: new GroupAirReader(_llm),
            enableNonOwnerSessions: true);
        _requests = new CoreRequestHandler(
            cycles,
            _budget,
            _llm,
            _configStore,
            _skills,
            _deliverables,
            _memory,
            _coreMemory,
            _gameList,
            builtinGameCount,
            () =>
            {
                if (!string.IsNullOrWhiteSpace(_runtime.Status.GameProcess))
                {
                    return _runtime.Status.GameProcess;
                }

                var v = game();
                return v.IsGaming ? v.Process : null;
            },
            _clock,
            _publicPersona);
        _budget.BudgetExceeded += alert => Log("budget_alert", $"paused autonomous waking: {string.Join(",", alert.BreachedThresholds)}");
        _budget.PolicyChanged += () => _runtime.NotifyBudgetPolicyChanged();
        _runtime.StatusChanged += PublishStatus;
        _power = new SystemPowerEvents();
        Alarms = alarms;
        Cycles = cycles;
    }

    public AlarmStore Alarms { get; }

    public CycleStore Cycles { get; }

    public CoreRuntime Runtime => _runtime;

    public LlmRouter Llm => _llm;

    public BudgetController Budget => _budget;

    public MemoryStore Memory => _memory;

    public CoreMemoryGitStore CoreMemory => _coreMemory;

    public PublicPersonaStore PublicPersona => _publicPersona;

    public BrainDecider Brain => _brain;

    public LlmConfigStore ConfigStore => _configStore;

    public CoreRequestHandler Requests => _requests;

    public SkillStore Skills => _skills;

    public DeliverableStore Deliverables => _deliverables;

    public GameListStore GameList => _gameList;

    private static (Func<GameVerdict> Probe, Func<int> BuiltinCount) BuildGameProbe(CoreOptions o, GameListStore gameList)
    {
        if (o.GameFlagFile != null)
        {
            return (new FlagFileGameProbe(o.GameFlagFile).Check, () => 0);
        }

        if (o.GameProbe == "off")
        {
            return (() => GameVerdict.NotGaming, () => 0);
        }

        var detector = new Lazy<GameDetector>(() =>
        {
            var d = new GameDetector(new Win32GameSignals(), new GameDetectorOptions { GameDirs = GameLibraryDiscovery.Discover() });
            d.UpdateCustomProcesses(gameList.Get().CustomProcesses);
            return d;
        });
        gameList.Changed += custom =>
        {
            if (detector.IsValueCreated)
            {
                detector.Value.UpdateCustomProcesses(custom);
            }
        };
        return (() => detector.Value.Detect(), () => detector.Value.BuiltinCount);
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
                var mcpPipe = msg["mcp_pipe"]!.GetValue<string>();
                var guardPid = msg["guard_pid"]!.GetValue<int>();
                var guardToken = msg["token"]!.GetValue<string>();
                _guard.Configure(mcpPipe, guardPid, guardToken);
                _qqInboxGuard.Configure(mcpPipe, guardPid, guardToken);
                _qqPoller.Start();
                Log("guard_ready", $"guard_pid={guardPid}");
                break;
            case Wire.GuardDown:
                _guard.Clear();
                _qqInboxGuard.Clear();
                Log("guard_down", string.Empty);
                break;
            case Wire.UserCommand:
                var ticketId = msg["ticket_id"]?.GetValue<string>();
                var disp = _runtime.SubmitCommand(msg["id"]?.GetValue<string>() ?? Guid.NewGuid().ToString("N"), msg["text"]?.GetValue<string>() ?? string.Empty, ticketId);
                Log("user_command", string.IsNullOrWhiteSpace(ticketId) ? disp.ToString() : $"{disp} ticket_id={ticketId}");
                break;
            case Wire.CoreRequest:
                HandleCoreRequest(msg);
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

    private void HandleCoreRequest(JsonObject msg)
    {
        var reqId = msg["id"]?.DeepClone();
        var method = msg["method"]?.GetValue<string>() ?? string.Empty;
        var args = msg["params"] as JsonObject;
        // 严禁把 params（含 models.set 的明文 Key）写入任何日志
        var outcome = _requests.Handle(method, args);
        lock (_out)
        {
            if (outcome.Ok)
            {
                _out.WriteLine(Wire.Line(Wire.CoreResponse, ("id", reqId), ("ok", true), ("result", outcome.Result)));
            }
            else
            {
                var err = new JsonObject { ["code"] = outcome.ErrorCode ?? "internal_error" };
                if (!string.IsNullOrEmpty(outcome.ErrorMessage))
                {
                    err["message"] = outcome.ErrorMessage;
                }

                _out.WriteLine(Wire.Line(Wire.CoreResponse, ("id", reqId), ("ok", false), ("error", err)));
            }

            _out.Flush();
        }
    }

    private void PublishJournalAppended(string cycleId, bool completed)
    {
        if (completed)
        {
            WriteJournalAppended(cycleId);
        }
        else
        {
            _ = Task.Run(() => WriteJournalAppended(cycleId));
        }
    }

    private void WriteJournalAppended(string cycleId)
    {
        if (_disposed)
        {
            return;
        }

        lock (_out)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                _out.WriteLine(Wire.Line(Wire.JournalAppended, ("cycle_id", cycleId)));
                _out.Flush();
            }
            catch (Exception ex) when (ex is ObjectDisposedException or IOException)
            {
            }
        }
    }

    private void WriteCycleStream(CycleStreamPacket pkt)
    {
        if (_disposed)
        {
            return;
        }

        lock (_out)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                _out.WriteLine(Wire.Line(Wire.CycleStream, ("payload", pkt.ToPayloadJson())));
                _out.Flush();
            }
            catch (Exception ex) when (ex is ObjectDisposedException or IOException)
            {
            }
        }
    }

    private void PublishStatus(CoreStatus s)
    {
        lock (_out)
        {
            _out.WriteLine(Wire.Line(Wire.CoreStatus,
                ("state", s.State.ToString().ToLowerInvariant()), ("mode", s.Mode.ToString()), ("game_process", s.GameProcess),
                ("next_wake", s.NextWakeAt?.ToString("O")), ("next_wake_reason", s.NextWakeReason),
                ("next_wake_set_at", s.NextWakeSetAt?.ToString("O")), ("next_wake_cycle_id", s.NextWakeCycleId),
                ("pending_alarms", s.PendingAlarms), ("deferred", s.WakeDeferred), ("paused_cycle", s.PausedCycle)));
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
        _disposed = true;
        _brain.StreamEmitted -= _streamThrottler.Push;
        _streamThrottler.Dispose();
        _qqPoller.Dispose();
        _power.Dispose();
        _runtime.Dispose();
        _qqInboxGuard.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _guard.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _embedder.Dispose();
        _costStore.Dispose();
        _db.Dispose();
    }
}
