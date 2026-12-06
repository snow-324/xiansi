using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Common.Protocol;
using Xiansi.Core.Alarms;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Cycles;

/// <summary>认知周期：WAKE → SNAPSHOT → RECALL → DECIDE → ACT → REFLECT → COMMIT → 定闹钟 → SLEEP（总方案 6.3）。</summary>
public enum CycleState
{
    Wake,
    Snapshot,
    Recall,
    Decide,
    Act,
    Reply,
    Reflect,
    Commit,
    SetAlarm,
    Sleep,
}

public enum CycleStatus
{
    Running,
    Completed,
    /// <summary>没走完就被打断（进程崩溃或被强杀）。</summary>
    Interrupted,
    /// <summary>周期中途开始打游戏：已在工具调用的边界存档并停下。</summary>
    PausedGame,
    /// <summary>被紧急停止或其他原因主动终止。</summary>
    Aborted,
}

public sealed record ToolRequest(string Name, JsonObject? Args = null);

public sealed record Decision(IReadOnlyList<ToolRequest> Tools, TimeSpan NextAlarmDelay, string AlarmReason);

public sealed record CycleRequest(
    WakeSource Source,
    ActivityMode Mode,
    bool LightOnly,
    string? CommandId = null,
    string? CommandText = null,
    string? TicketId = null,
    string? WakeDetail = null,
    string? Channel = null,
    bool IsOwnerPrivate = false,
    string? SessionKey = null);

public sealed record CycleLimits(int MaxToolCalls = 20, TimeSpan? MaxDuration = null)
{
    public TimeSpan Duration => MaxDuration ?? TimeSpan.FromMinutes(15);
}

public sealed record CycleOutcome(string CycleId, CycleStatus Status, string? Note, int ToolCalls, GameVerdict? PausedBy = null);

public sealed record ToolResult(bool Ok, string Summary);

/// <summary>DECIDE 的实现。本阶段用替身（<see cref="StubDecider"/>）；M3 换成真正的大脑。</summary>
public interface IDecider
{
    Task<Decision> DecideAsync(CycleContext ctx, CancellationToken ct);
}

/// <summary>
/// M3 交互式大脑执行器：由 <see cref="Xiansi.Core.Brain.BrainDecider"/> 实现。
/// 在保留 <see cref="CycleRunner"/> 完整状态机与日志的前提下，支持多轮 LLM 工具调用循环、记忆检索、隐私过滤与污点传播。
/// </summary>
public interface IBrainCycleExecutor
{
    Task<Xiansi.Core.Brain.BrainCycleExecutionResult> ExecuteCycleAsync(
        CycleContext ctx,
        IToolInvoker toolInvoker,
        AlarmPolicy alarmPolicy,
        CycleLimits limits,
        Func<GameVerdict> gameProbe,
        IActiveWorkReleaser releaser,
        TimeProvider clock,
        Action<string, string?> logEvent,
        Action<CycleState, string?> logStep,
        Action<int> setToolCalls,
        CancellationToken ct);
}

/// <summary>大脑唯一能用的行动方式：经 Guard 的 MCP 工具。本阶段只调用 <c>guard_status</c> 验证连通。</summary>
public interface IToolInvoker
{
    Task<ToolResult> CallAsync(string name, JsonObject? args, CancellationToken ct);
}

/// <summary>游戏让路时「结束活跃的沙箱和浏览器进程、释放内存」。M5/M6 之前没有这类进程，替身什么都不做。</summary>
public interface IActiveWorkReleaser
{
    Task ReleaseAsync(CancellationToken ct);
}

public sealed class NoActiveWork : IActiveWorkReleaser
{
    public Task ReleaseAsync(CancellationToken ct) => Task.CompletedTask;
}

public sealed record CycleContext(string CycleId, CycleRequest Request, string Scope, GameVerdict Game, int PendingAlarms);

/// <summary>本阶段的 DECIDE 替身：调用若干次 guard_status，然后定下一个闹钟。</summary>
public sealed class StubDecider : IDecider
{
    private readonly int _tools;
    private readonly TimeSpan _next;

    public StubDecider(int tools, TimeSpan nextAlarm)
    {
        _tools = tools;
        _next = nextAlarm;
    }

    public Task<Decision> DecideAsync(CycleContext ctx, CancellationToken ct)
    {
        // 打游戏时来的指令：只做轻量回复，不调用工具（具体怎么做留给 M3）
        var tools = ctx.Request.LightOnly ? [] : Enumerable.Range(0, _tools).Select(_ => new ToolRequest("guard_status")).ToList();
        return Task.FromResult(new Decision(tools, _next, "stub: regular wake"));
    }
}

/// <summary>周期与周期日志的持久化（core.db）。</summary>
public sealed class CycleStore
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;

    public CycleStore(CoreDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    public event Action<string, bool>? JournalChanged;

    public string Begin(CycleRequest r, string scope)
    {
        var id = "C" + Guid.NewGuid().ToString("N")[..12];
        var detail = r.WakeDetail ?? r.CommandText;
        _db.Exec("INSERT INTO cycles(cycle_id,source,scope,light_only,status,state,started_at,wake_detail,ticket_id) VALUES($i,$s,$c,$l,'running','Wake',$t,$wd,$tid)",
            ("$i", id), ("$s", r.Source.ToString()), ("$c", scope), ("$l", r.LightOnly ? 1 : 0), ("$t", CoreDb.Ts(_clock.GetUtcNow())), ("$wd", detail), ("$tid", r.TicketId));
        return id;
    }

    public void Step(string cycleId, CycleState state, string? detail = null)
    {
        _db.InTransaction(() =>
        {
            _db.Exec("UPDATE cycles SET state=$s WHERE cycle_id=$i", ("$s", state.ToString()), ("$i", cycleId));
            _db.Exec("INSERT INTO cycle_log(cycle_id,step,at,detail) VALUES($i,$s,$t,$d)", ("$i", cycleId), ("$s", state.ToString().ToUpperInvariant()), ("$t", CoreDb.Ts(_clock.GetUtcNow())), ("$d", detail));
            return 0;
        });
        JournalChanged?.Invoke(cycleId, false);
    }

    public void Event(string cycleId, string step, string? detail = null)
    {
        _db.Exec("INSERT INTO cycle_log(cycle_id,step,at,detail) VALUES($i,$s,$t,$d)", ("$i", cycleId), ("$s", step), ("$t", CoreDb.Ts(_clock.GetUtcNow())), ("$d", detail));
        JournalChanged?.Invoke(cycleId, false);
    }

    public void SetToolCalls(string cycleId, int n) => _db.Exec("UPDATE cycles SET tool_calls=$n WHERE cycle_id=$i", ("$n", n), ("$i", cycleId));

    public void Finish(string cycleId, CycleStatus status, string? note)
    {
        _db.Exec("UPDATE cycles SET status=$s, note=$n, ended_at=$t, checkpoint=NULL WHERE cycle_id=$i", ("$s", ToDb(status)), ("$n", note), ("$t", CoreDb.Ts(_clock.GetUtcNow())), ("$i", cycleId));
        JournalChanged?.Invoke(cycleId, true);
    }

    public void Pause(string cycleId, string checkpoint, string? note)
    {
        _db.Exec("UPDATE cycles SET status='paused_game', checkpoint=$c, note=$n WHERE cycle_id=$i", ("$c", checkpoint), ("$n", note), ("$i", cycleId));
        JournalChanged?.Invoke(cycleId, true);
    }

    public void Resumed(string cycleId) => _db.Exec("UPDATE cycles SET status='running' WHERE cycle_id=$i", ("$i", cycleId));

    /// <summary>启动时：没完成的周期（状态仍是 running）标为「中断」。存档着的（paused_game）保留，可继续。返回被标记的个数。</summary>
    public int MarkInterrupted() =>
        _db.Exec("UPDATE cycles SET status='interrupted', ended_at=$t, note=COALESCE(note,'process_stopped_mid_cycle') WHERE status='running'", ("$t", CoreDb.Ts(_clock.GetUtcNow())));

    public (string CycleId, string Checkpoint, bool LightOnly, string Source)? PausedCycle() =>
        _db.Query("SELECT cycle_id,checkpoint,light_only,source FROM cycles WHERE status='paused_game' ORDER BY started_at LIMIT 1",
            r => ((string, string, bool, string)?)(r.GetString(0), r.GetString(1), r.GetInt32(2) != 0, r.GetString(3))).FirstOrDefault();

    public CycleRow? Get(string cycleId) =>
        _db.Query("SELECT cycle_id,source,scope,light_only,status,state,tool_calls,note FROM cycles WHERE cycle_id=$i", Row, ("$i", cycleId)).FirstOrDefault();

    public IReadOnlyList<CycleRow> Recent(int limit = 50) =>
        _db.Query("SELECT cycle_id,source,scope,light_only,status,state,tool_calls,note FROM cycles ORDER BY started_at DESC, rowid DESC LIMIT $n", Row, ("$n", limit));

    public IReadOnlyList<string> Steps(string cycleId) =>
        _db.Query("SELECT step FROM cycle_log WHERE cycle_id=$i ORDER BY seq", r => r.GetString(0), ("$i", cycleId));

    public IReadOnlyList<(string Step, string? Detail)> StepsWithDetail(string cycleId) =>
        _db.Query("SELECT step,detail FROM cycle_log WHERE cycle_id=$i ORDER BY seq", r => (r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1)), ("$i", cycleId));

    public IReadOnlyList<(string Step, string At, string? Detail)> StepsWithTime(string cycleId) =>
        _db.Query("SELECT step,at,detail FROM cycle_log WHERE cycle_id=$i ORDER BY seq", r => (r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2)), ("$i", cycleId));

    public string? GetTicketId(string cycleId) =>
        _db.Scalar("SELECT ticket_id FROM cycles WHERE cycle_id=$i", ("$i", cycleId)) as string;

    public (IReadOnlyList<CycleJournalRow> Rows, bool HasMore) ListForJournal(string? dbStatusFilter, int limit, string? beforeCycleId)
    {
        var take = Math.Clamp(limit, 1, 100);
        long? beforeRowId = null;
        if (!string.IsNullOrWhiteSpace(beforeCycleId))
        {
            var found = _db.Scalar("SELECT rowid FROM cycles WHERE cycle_id=$i", ("$i", beforeCycleId));
            if (found is null)
            {
                return ([], false);
            }

            beforeRowId = Convert.ToInt64(found, System.Globalization.CultureInfo.InvariantCulture);
        }

        var where = new List<string>();
        var args = new List<(string, object?)>();
        if (!string.IsNullOrWhiteSpace(dbStatusFilter))
        {
            where.Add("status=$st");
            args.Add(("$st", dbStatusFilter));
        }

        if (beforeRowId is { } br)
        {
            where.Add("rowid < $br");
            args.Add(("$br", br));
        }

        args.Add(("$lim", take + 1));
        var whereSql = where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : string.Empty;
        var sql = $"SELECT cycle_id,source,scope,light_only,status,state,started_at,ended_at,tool_calls,note,wake_detail,ticket_id FROM cycles {whereSql} ORDER BY rowid DESC LIMIT $lim";
        var rows = _db.Query(sql, r => new CycleJournalRow(
            r.GetString(0),
            r.GetString(1),
            r.GetString(2),
            r.GetInt32(3) != 0,
            r.GetString(4),
            r.GetString(5),
            r.GetString(6),
            r.IsDBNull(7) ? null : r.GetString(7),
            r.GetInt32(8),
            r.IsDBNull(9) ? null : r.GetString(9),
            r.IsDBNull(10) ? null : r.GetString(10),
            r.IsDBNull(11) ? null : r.GetString(11)), [.. args]);

        var hasMore = rows.Count > take;
        if (hasMore)
        {
            rows.RemoveAt(rows.Count - 1);
        }

        return (rows, hasMore);
    }

    public (string At, string SetAt, string Reason, string? CycleId)? AlarmSetByCycle(string cycleId) =>
        _db.Query("SELECT due_at,set_at,reason,cycle_id FROM alarms WHERE cycle_id=$i ORDER BY id DESC LIMIT 1",
            r => ((string, string, string, string?)?)(r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3)), ("$i", cycleId)).FirstOrDefault();

    public decimal CostForCycle(string cycleId)
    {
        var val = _db.Scalar("SELECT COALESCE(SUM(cost_cny), 0) FROM llm_usage WHERE cycle_id=$i", ("$i", cycleId));
        return val is null ? 0m : Convert.ToDecimal(val, System.Globalization.CultureInfo.InvariantCulture);
    }

    public static string ToDb(CycleStatus s) => s switch
    {
        CycleStatus.PausedGame => "paused_game",
        _ => s.ToString().ToLowerInvariant(),
    };

    public static string ToPhase(CycleState state) => state switch
    {
        CycleState.Wake => "wake",
        CycleState.Snapshot => "snapshot",
        CycleState.Recall => "recall",
        CycleState.Decide => "decide",
        CycleState.Act => "act",
        CycleState.Reply => "reply",
        CycleState.Reflect => "reflect",
        CycleState.Commit => "commit",
        CycleState.SetAlarm => "set_alarm",
        CycleState.Sleep => "sleep",
        _ => throw new ArgumentOutOfRangeException(nameof(state), state, "未映射的 CycleState 枚举值"),
    };

    private static CycleRow Row(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3) != 0, r.GetString(4), r.GetString(5), r.GetInt32(6), r.IsDBNull(7) ? null : r.GetString(7));
}

public sealed record CycleRow(string CycleId, string Source, string Scope, bool LightOnly, string Status, string State, int ToolCalls, string? Note);

public sealed record CycleJournalRow(
    string CycleId,
    string Source,
    string Scope,
    bool LightOnly,
    string Status,
    string State,
    string StartedAt,
    string? EndedAt,
    int ToolCalls,
    string? Note,
    string? WakeDetail,
    string? TicketId);

/// <summary>
/// 认知周期状态机。每走一步写一次日志；没完成的周期标为「中断」。
/// 单周期上限：20 次工具调用、15 分钟（防止单个周期卡死的工程约束，不限制它跨周期做什么）。
/// 周期进行中开始打游戏：在下一个工具调用的边界存档并停下；游戏结束后从存档继续。
/// </summary>
public sealed class CycleRunner
{
    private readonly CycleStore _store;
    private readonly AlarmStore _alarms;
    private readonly IDecider _decider;
    private readonly IToolInvoker _tools;
    private readonly Func<GameVerdict> _game;
    private readonly IActiveWorkReleaser _releaser;
    private readonly TimeProvider _clock;
    private readonly CycleLimits _limits;
    private readonly Func<string?> _abortReason;

    public CycleRunner(CycleStore store, AlarmStore alarms, IDecider decider, IToolInvoker tools, Func<GameVerdict> game, IActiveWorkReleaser releaser, TimeProvider clock, CycleLimits? limits = null, Func<string?>? abortReason = null)
    {
        _abortReason = abortReason ?? (() => null);
        _store = store;
        _alarms = alarms;
        _decider = decider;
        _tools = tools;
        _game = game;
        _releaser = releaser;
        _clock = clock;
        _limits = limits ?? new CycleLimits();
    }

    public async Task<CycleOutcome> RunAsync(CycleRequest req, string scope, CancellationToken ct)
    {
        var id = _store.Begin(req, scope);
        var snapshotGame = _game();
        _store.Step(id, CycleState.Wake, $"source={req.Source} mode={req.Mode} scope={scope} light_only={req.LightOnly}");
        _store.Step(id, CycleState.Snapshot, $"game={snapshotGame}; pending_alarms={_alarms.Pending().Count}"
            + (req.CommandText != null ? $"; command_id={req.CommandId}" : string.Empty)
            + (req.TicketId != null ? $"; ticket_id={req.TicketId}" : string.Empty));
        var ctx = new CycleContext(id, req, scope, snapshotGame, _alarms.Pending().Count);
        if (_decider is IBrainCycleExecutor brain)
        {
            return await GuardedAsync(id, async () =>
            {
                var r = await brain.ExecuteCycleAsync(
                    ctx,
                    _tools,
                    _alarms.Policy,
                    _limits,
                    _game,
                    _releaser,
                    _clock,
                    (step, detail) => _store.Event(id, step, detail),
                    (state, detail) => _store.Step(id, state, detail),
                    n => _store.SetToolCalls(id, n),
                    ct).ConfigureAwait(false);

                if (r.PausedByGame is { } verdict)
                {
                    var cp = Checkpoint(req, new Decision([], r.NextAlarmDelay, r.AlarmReason), 0, r.ToolCalls, TimeSpan.Zero);
                    _store.SetToolCalls(id, r.ToolCalls);
                    _store.Pause(id, cp, "yielded_to_game");
                    return new CycleOutcome(id, CycleStatus.PausedGame, "yielded_to_game", r.ToolCalls, verdict);
                }

                var alarm = _alarms.Set(r.NextAlarmDelay, r.AlarmReason, id, AlarmReplaceScope.CycleAndRecovery);
                _store.Step(id, CycleState.SetAlarm, alarm.Ok ? $"alarm #{alarm.Alarm!.Id} due {alarm.Alarm.Due:O}" : "alarm_rejected:" + alarm.Rejection);
                _store.Step(id, CycleState.Sleep);
                var note = r.LimitNote ?? (alarm.Ok ? null : "alarm_rejected:" + alarm.Rejection);
                _store.Finish(id, CycleStatus.Completed, note);
                return new CycleOutcome(id, CycleStatus.Completed, note, r.ToolCalls);
            }).ConfigureAwait(false);
        }

        _store.Step(id, CycleState.Recall, "stub: no memory yet");
        return await GuardedAsync(id, async () =>
        {
            _store.Step(id, CycleState.Decide);
            var decision = await _decider.DecideAsync(ctx, ct).ConfigureAwait(false);
            _store.Event(id, "DECISION", $"tools={decision.Tools.Count} next_alarm_s={decision.NextAlarmDelay.TotalSeconds:F0}");
            return await ActAndFinishAsync(id, req, decision, 0, 0, TimeSpan.Zero, ct).ConfigureAwait(false);
        }).ConfigureAwait(false);
    }

    /// <summary>从存档继续一个因游戏而停下的周期。</summary>
    public async Task<CycleOutcome> ResumeAsync(string cycleId, string checkpointJson, CancellationToken ct)
    {
        var cp = JsonNode.Parse(checkpointJson)!.AsObject();
        var decision = new Decision(
            [.. cp["tools"]!.AsArray().Select(t => new ToolRequest(t!["name"]!.GetValue<string>(), t["args"] as JsonObject))],
            TimeSpan.FromSeconds(cp["alarm_delay_s"]!.GetValue<double>()), cp["alarm_reason"]!.GetValue<string>());
        var req = new CycleRequest(Enum.Parse<WakeSource>(cp["source"]!.GetValue<string>()), Enum.Parse<ActivityMode>(cp["mode"]!.GetValue<string>()), false);
        _store.Resumed(cycleId);
        _store.Event(cycleId, "RESUME", $"from tool #{cp["next_tool"]}");
        return await GuardedAsync(cycleId, () => ActAndFinishAsync(cycleId, req, decision, cp["next_tool"]!.GetValue<int>(), cp["tool_calls"]!.GetValue<int>(),
            TimeSpan.FromSeconds(cp["elapsed_s"]!.GetValue<double>()), ct)).ConfigureAwait(false);
    }

    private async Task<CycleOutcome> GuardedAsync(string id, Func<Task<CycleOutcome>> body)
    {
        try
        {
            return await body().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_abortReason() is { } reason)
        {
            // 紧急停止等主动终止：立即结束当前周期并记录原因。（进程被停止时没有 abort 原因，周期保持 running，下次启动标为「中断」。）
            _store.Event(id, "ABORT", reason);
            _store.Finish(id, CycleStatus.Aborted, reason);
            return new CycleOutcome(id, CycleStatus.Aborted, reason, _store.Get(id)?.ToolCalls ?? 0);
        }
        catch (Exception ex)
        {
            _store.Event(id, "ERROR", ex.GetType().Name + ": " + ex.Message);
            _store.Finish(id, CycleStatus.Aborted, "error:" + ex.GetType().Name);
            return new CycleOutcome(id, CycleStatus.Aborted, "error:" + ex.GetType().Name, _store.Get(id)?.ToolCalls ?? 0);
        }
    }

    private async Task<CycleOutcome> ActAndFinishAsync(string id, CycleRequest req, Decision d, int startTool, int toolCalls, TimeSpan elapsedBefore, CancellationToken ct)
    {
        var started = _clock.GetUtcNow();
        var deadline = started + (_limits.Duration - elapsedBefore);
        string? note = null;
        _store.Step(id, CycleState.Act, $"tools={d.Tools.Count} from={startTool}");
        for (var i = startTool; i < d.Tools.Count; i++)
        {
            ct.ThrowIfCancellationRequested();

            // 工具调用的边界：先看上限，再看游戏
            if (toolCalls >= _limits.MaxToolCalls)
            {
                note = "tool_call_limit";
                _store.Event(id, "LIMIT", $"tool calls reached {_limits.MaxToolCalls}");
                break;
            }

            if (_clock.GetUtcNow() >= deadline)
            {
                note = "time_limit";
                _store.Event(id, "LIMIT", $"cycle exceeded {_limits.Duration.TotalMinutes:F0} minutes");
                break;
            }

            if (!req.LightOnly && _game() is { IsGaming: true } verdict)
            {
                var elapsed = elapsedBefore + (_clock.GetUtcNow() - started);
                var cp = Checkpoint(req, d, i, toolCalls, elapsed);
                await _releaser.ReleaseAsync(ct).ConfigureAwait(false);
                _store.SetToolCalls(id, toolCalls);
                _store.Event(id, "YIELD", $"game detected before tool #{i}: {verdict}");
                _store.Pause(id, cp, "yielded_to_game");
                return new CycleOutcome(id, CycleStatus.PausedGame, "yielded_to_game", toolCalls, verdict);
            }

            var t = d.Tools[i];
            ToolResult result;
            try
            {
                result = await _tools.CallAsync(t.Name, t.Args, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result = new ToolResult(false, "exception: " + ex.GetType().Name + ": " + ex.Message);
            }

            toolCalls++;
            _store.SetToolCalls(id, toolCalls);
            _store.Event(id, "TOOL", $"#{toolCalls} {t.Name} ok={result.Ok} {Trim(result.Summary)}");
        }

        _store.Step(id, CycleState.Reflect, note ?? "stub");
        _store.Step(id, CycleState.Commit, "stub: nothing to commit");
        var alarm = _alarms.Set(d.NextAlarmDelay, d.AlarmReason, id, AlarmReplaceScope.CycleAndRecovery);
        _store.Step(id, CycleState.SetAlarm, alarm.Ok ? $"alarm #{alarm.Alarm!.Id} due {alarm.Alarm.Due:O}" : "alarm_rejected:" + alarm.Rejection);
        _store.Step(id, CycleState.Sleep);
        _store.Finish(id, CycleStatus.Completed, note ?? (alarm.Ok ? null : "alarm_rejected:" + alarm.Rejection));
        return new CycleOutcome(id, CycleStatus.Completed, note, toolCalls);
    }

    private static string Checkpoint(CycleRequest req, Decision d, int nextTool, int toolCalls, TimeSpan elapsed) =>
        new JsonObject
        {
            ["source"] = req.Source.ToString(),
            ["mode"] = req.Mode.ToString(),
            ["tools"] = new JsonArray(d.Tools.Select(t => (JsonNode)new JsonObject { ["name"] = t.Name, ["args"] = t.Args?.DeepClone() }).ToArray()),
            ["alarm_delay_s"] = d.NextAlarmDelay.TotalSeconds,
            ["alarm_reason"] = d.AlarmReason,
            ["next_tool"] = nextTool,
            ["tool_calls"] = toolCalls,
            ["elapsed_s"] = elapsed.TotalSeconds,
        }.ToJsonString(Wire.RelaxedJsonOptions);

    private static string Trim(string s) => s.Length <= 200 ? s : s[..200] + "…";
}
