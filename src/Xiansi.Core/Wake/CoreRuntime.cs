using System.Collections.Concurrent;
using Xiansi.Common.Games;
using Xiansi.Core.Alarms;
using Xiansi.Core.Cycles;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Wake;

public enum CoreState
{
    /// <summary>睡觉：只有一个计时器在等。</summary>
    Sleeping,
    /// <summary>醒着：有一个周期在运行。</summary>
    Awake,
    /// <summary>让路：自主唤醒被推迟，或周期因游戏而存档停下。</summary>
    Yielding,
    /// <summary>暂停（活动模式）。</summary>
    Paused,
}

public sealed record CoreStatus(CoreState State, ActivityMode Mode, string? GameProcess, DateTimeOffset? NextWakeAt, string? ActiveCycle, int PendingAlarms, bool WakeDeferred, string? PausedCycle, string? NextWakeReason = null, DateTimeOffset? NextWakeSetAt = null, string? NextWakeCycleId = null);

public enum CommandDisposition
{
    Accepted,
    Queued,
    /// <summary>保留向后兼容；按总方案 6.4 及第 21 节第 41 条，暂停模式仅停自主唤醒，主人指令照常执行。</summary>
    RejectedPaused,
}

/// <summary>系统电源事件（从睡眠恢复）。真实实现见 <see cref="SystemPowerEvents"/>，测试里用替身。</summary>
public interface IPowerEvents
{
    event Action? Resumed;
}

public sealed record CoreRuntimeOptions
{
    public TimeSpan GameRecheck { get; init; } = TimeSpan.FromMinutes(15);
}

/// <summary>
/// Core 运行时：唤醒的调度与让路。
/// <list type="bullet">
/// <item>唤醒来源只有三种：用户指令、闹钟、开机或从睡眠恢复。睡着时<b>不轮询</b>，只有一个计时器在等（下一个闹钟或下一次游戏复查，取较早者）。</item>
/// <item>醒来时在打游戏：推迟唤醒，每 15 分钟复查一次。你打游戏时发来的指令照样执行，但标成「只做轻量回复」。</item>
/// <item>周期进行中开始打游戏：在下一个工具调用的边界存档并停下；游戏结束后从存档继续。只有存在活跃任务时才做这种复查。</item>
/// <item>紧急停止：立即结束当前周期，活动模式切到「暂停」，自主唤醒停止，等你手动恢复。</item>
/// </list>
/// 所有状态变化都经一个串行的 pump，一次只跑一个周期；测试可以用 <see cref="DrainAsync"/> 等它空闲。
/// </summary>
public sealed class CoreRuntime : IDisposable
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;
    private readonly AlarmStore _alarms;
    private readonly ModeStore _modes;
    private readonly CycleStore _cycles;
    private readonly Func<CoreRuntime, CycleRunner> _runnerFactory;
    private readonly Func<GameVerdict> _game;
    private readonly Func<WakeSource, string?>? _autonomousGate;
    private readonly CoreRuntimeOptions _o;
    private readonly object _sync = new();
    private readonly HashSet<WakeSource> _autoPending = [];
    private readonly Queue<(string Id, string Text, string? TicketId, WakeSource Source, string? Channel, bool IsOffline, bool IsOwnerPrivate, string? SessionKey)> _commands = new();
    private string? _lastAlarmReason;
    private readonly ConcurrentBag<Task> _inflight = [];
    private ITimer? _timer;
    private CycleRunner? _runner;
    private bool _pumping;
    private Task _pumpTask = Task.CompletedTask;
    private bool _deferred;
    private bool _budgetPaused;
    private string? _budgetPauseReason;
    private DateTimeOffset? _recheckAt;
    private DateTimeOffset? _recheckSetAt;
    private (string Id, string Checkpoint)? _paused;
    private CancellationTokenSource? _cycleCts;
    private string? _abortReason;
    private string? _activeCycle;
    private GameVerdict _lastGame = GameVerdict.NotGaming;
    private CoreStatus? _lastPublished;
    private bool _disposed;

    public CoreRuntime(CoreDb db, TimeProvider clock, AlarmStore alarms, ModeStore modes, CycleStore cycles, Func<CoreRuntime, CycleRunner> runnerFactory, Func<GameVerdict> game, CoreRuntimeOptions? options = null, Func<WakeSource, string?>? autonomousGate = null)
    {
        _db = db;
        _clock = clock;
        _alarms = alarms;
        _modes = modes;
        _cycles = cycles;
        _runnerFactory = runnerFactory;
        _game = game;
        _autonomousGate = autonomousGate;
        _o = options ?? new CoreRuntimeOptions();
    }

    public bool IsBudgetPaused
    {
        get
        {
            lock (_sync)
            {
                return _budgetPaused;
            }
        }
    }

    public string? BudgetPauseReason
    {
        get
        {
            lock (_sync)
            {
                return _budgetPauseReason;
            }
        }
    }

    /// <summary>花费阈值更新、关闭或临时放行后调用：立即解除预算暂停并恢复待处理的自主唤醒。</summary>
    public void NotifyBudgetPolicyChanged()
    {
        lock (_sync)
        {
            _budgetPaused = false;
            _budgetPauseReason = null;
        }

        EnsureAlarm("budget policy changed without a pending alarm");
        Rearm();
        Post(TickAsync);
    }

    public event Action<CoreStatus>? StatusChanged;

    /// <summary>给 <see cref="CycleRunner"/> 用：紧急停止时的终止原因（没有则为 null，表示只是进程被停）。</summary>
    public string? AbortReason => _abortReason;

    public CoreStatus Status => BuildStatus();

    /// <summary>启动：把没走完的周期标为「中断」，处理时钟回拨，按启动原因决定是否做一次开机唤醒，然后启动计时器。</summary>
    public void Start(string startReason, IPowerEvents? power = null)
    {
        _runner = _runnerFactory(this);
        var interrupted = _cycles.MarkInterrupted();
        if (_alarms.HasNonRecoveryPending())
        {
            _alarms.CancelRecoveryPending();
        }

        _alarms.CancelSupersededCyclePending();
        var rollback = _alarms.DetectRollback(_clock.GetUtcNow());
        var paused = _cycles.PausedCycle();
        lock (_sync)
        {
            if (paused is { } p)
            {
                _paused = (p.CycleId, p.Checkpoint);
                var now = _clock.GetUtcNow();
                _recheckSetAt = now;
                _recheckAt = now + _o.GameRecheck;
            }

            if (startReason == "boot")
            {
                _autoPending.Add(WakeSource.Boot);
            }
        }

        EnsureAlarm("restart without a pending alarm");
        WakeLog("start", $"reason={startReason} interrupted_cycles={interrupted} clock_rollback={rollback?.ToString() ?? "-"} paused_cycle={paused?.CycleId ?? "-"}");
        if (power != null)
        {
            power.Resumed += NotifyResume;
        }

        Rearm();
        Post(TickAsync);
    }

    // ------------------------------------------------------------------ 唤醒入口

    /// <summary>系统从睡眠中恢复。</summary>
    public void NotifyResume()
    {
        lock (_sync)
        {
            _autoPending.Add(WakeSource.Resume);
        }

        Post(PumpAsync);
    }

    /// <summary>用户指令（由 Shell 经 Supervisor 转发）。暂停模式只停自主唤醒，用户指令照常执行（总方案 6.4、第 21 节第 41 条）；正在跑周期时排队。</summary>
    public CommandDisposition SubmitCommand(string id, string text, string? ticketId = null)
    {
        bool busy;
        lock (_sync)
        {
            _commands.Enqueue((id, text, ticketId, WakeSource.UserCommand, null, false, false, null));
            busy = _pumping;
        }

        Post(PumpAsync);
        return busy ? CommandDisposition.Queued : CommandDisposition.Accepted;
    }

    /// <summary>
    /// M9 渠道消息唤醒入口（ADR-048 第 6.1 节）：
    /// - 主人私聊（isOwnerPrivate=true）：按 UserCommand 规则处理，游戏期间照常唤醒（只做轻量回复）；
    /// - 非主人来源（isOwnerPrivate=false，群聊或他人私聊）：游戏期间同样允许唤醒，但仍受预算闸门（autonomousGate）约束。
    /// </summary>
    public CommandDisposition SubmitChannelMessage(
        string id,
        string text,
        string channel,
        bool isOwnerPrivate = true,
        bool isOfflineCatchup = false,
        string? ticketId = null,
        string? sessionKey = null)
    {
        if (!isOwnerPrivate && _autonomousGate?.Invoke(WakeSource.ChannelMessage) is { } gateWhy)
        {
            lock (_sync)
            {
                _budgetPaused = true;
                _budgetPauseReason = gateWhy;
            }

            WakeLog("budget_paused", $"channel={channel} id={id} {gateWhy}", WakeSource.ChannelMessage);
            Publish();
            return CommandDisposition.RejectedPaused;
        }

        bool busy;
        lock (_sync)
        {
            _commands.Enqueue((id, text, ticketId, WakeSource.ChannelMessage, channel, isOfflineCatchup, isOwnerPrivate, sessionKey));
            busy = _pumping;
        }

        Post(PumpAsync);
        return busy ? CommandDisposition.Queued : CommandDisposition.Accepted;
    }

    /// <summary>紧急停止：立即结束当前周期；活动模式 → 暂停；清掉待处理的唤醒；自主唤醒停止，等手动恢复。</summary>
    public async Task EmergencyStopAsync()
    {
        CancellationTokenSource? cts;
        lock (_sync)
        {
            _abortReason = "emergency_stop";
            cts = _cycleCts;
            _autoPending.Clear();
            var dropped = _commands.Count;
            _commands.Clear();
            _deferred = false;
            _recheckAt = null;
            _recheckSetAt = null;
            if (_paused is { } p)
            {
                _cycles.Event(p.Id, "ABORT", "emergency_stop");
                _cycles.Finish(p.Id, CycleStatus.Aborted, "emergency_stop");
                _paused = null;
            }

            _modes.Set(ActivityMode.Paused, "emergency_stop");
            WakeLog("emergency_stop", $"dropped_commands={dropped}");
        }

        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // 周期刚好结束
        }

        Rearm();
        await DrainAsync().ConfigureAwait(false);
        lock (_sync)
        {
            _abortReason = null;
        }

        Publish();
    }

    /// <summary>手动切换活动模式（含从暂停恢复）。切到允许自主唤醒的模式后，已经过期的闹钟会立刻触发一次唤醒。</summary>
    public void SetMode(ActivityMode mode, string reason)
    {
        var old = _modes.Get();
        _modes.Set(mode, reason);
        WakeLog("mode", $"{old} -> {mode}: {reason}");
        EnsureAlarm("mode change without a pending alarm");
        Rearm();
        Post(TickAsync);
        Publish();
    }

    /// <summary>
    /// 保证睡着时总有一个闹钟在等：周期在「定闹钟」之前被打断（崩溃、被强杀）时，唤醒它的闹钟已经用掉了，
    /// 如果不补一个，Core 就会一直睡下去（只剩用户指令能叫醒它）。补的是最短间隔的恢复闹钟，理由写明原因。
    /// </summary>
    private void EnsureAlarm(string why)
    {
        if (ActivityPolicy.Blocks(_modes.Get(), WakeSource.Alarm) != null || _alarms.Pending().Count > 0)
        {
            return;
        }

        var r = _alarms.Set(_alarms.Policy.MinDelay, "recovery: " + why);
        WakeLog("recovery_alarm", r.Ok ? $"#{r.Alarm!.Id} due {r.Alarm.Due:O}" : "rejected:" + r.Rejection);
    }

    // ------------------------------------------------------------------ 计时器（睡着时唯一在等的东西）

    private void Rearm()
    {
        if (_disposed)
        {
            return;
        }

        DateTimeOffset? target = null;
        var mode = _modes.Get();
        if (ActivityPolicy.Blocks(mode, WakeSource.Alarm) == null && _alarms.NextDue() is { } a)
        {
            target = a.Due;
        }

        lock (_sync)
        {
            if (_recheckAt is { } r && (target == null || r < target))
            {
                target = r;
            }
        }

        lock (_sync)
        {
            if (target == null)
            {
                _timer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
            else
            {
                var wait = target.Value - _clock.GetUtcNow();
                if (wait < TimeSpan.Zero)
                {
                    wait = TimeSpan.Zero;
                }

                if (_timer == null)
                {
                    _timer = _clock.CreateTimer(_ => Post(TickAsync), null, wait, Timeout.InfiniteTimeSpan);
                }
                else
                {
                    _timer.Change(wait, Timeout.InfiniteTimeSpan);
                }
            }
        }

        Publish();
    }

    /// <summary>计时器到点：取出到期的闹钟，检查游戏复查，然后启动 pump。</summary>
    public async Task TickAsync()
    {
        var now = _clock.GetUtcNow();
        _alarms.ClampToDurations(now);
        _alarms.Touch(now);
        if (ActivityPolicy.Blocks(_modes.Get(), WakeSource.Alarm) == null)
        {
            var due = _alarms.TakeDue(now);
            if (due.Count > 0)
            {
                var summary = string.Join("; ", due.Select(a => a.Reason));
                WakeLog("alarm_due", string.Join("; ", due.Select(a => $"#{a.Id} {a.Reason}")), WakeSource.Alarm);
                lock (_sync)
                {
                    _lastAlarmReason = summary;
                    _autoPending.Add(WakeSource.Alarm);
                }
            }
        }

        await PumpAsync().ConfigureAwait(false);
    }

    // ------------------------------------------------------------------ pump：一次只跑一个周期

    private async Task PumpAsync()
    {
        TaskCompletionSource done;
        lock (_sync)
        {
            if (_pumping || _disposed)
            {
                return;
            }

            _pumping = true;
            done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _pumpTask = done.Task;
        }

        try
        {
            while (await StepAsync().ConfigureAwait(false))
            {
            }
        }
        finally
        {
            lock (_sync)
            {
                _pumping = false;
            }

            done.SetResult();
            Rearm();
        }
    }

    /// <summary>处理一件待办。返回 true 表示做了事、还要再看一遍。</summary>
    private async Task<bool> StepAsync()
    {
        // 1) 用户指令与渠道消息优先
        (string Id, string Text, string? TicketId, WakeSource Source, string? Channel, bool IsOffline, bool IsOwnerPrivate, string? SessionKey)? cmd = null;
        lock (_sync)
        {
            if (_commands.Count > 0)
            {
                cmd = _commands.Dequeue();
            }
        }

        if (cmd is { } c)
        {
            await RunCommandAsync(c).ConfigureAwait(false);
            return true;
        }

        var mode = _modes.Get();

        // 2) 因游戏存档着的周期：到了复查时间，游戏结束了就继续
        (string Id, string Checkpoint)? paused;
        DateTimeOffset? recheck;
        lock (_sync)
        {
            paused = _paused;
            recheck = _recheckAt;
        }

        if (paused is { } p && recheck is { } at && _clock.GetUtcNow() >= at && mode != ActivityMode.Paused)
        {
            var verdict = Game();
            if (verdict.IsGaming)
            {
                lock (_sync)
                {
                    var now = _clock.GetUtcNow();
                    _recheckSetAt = now;
                    _recheckAt = now + _o.GameRecheck;
                }

                WakeLog("still_yielding", verdict.ToString());
                return false;
            }

            await RunCycleAsync(() => _runner!.ResumeAsync(p.Id, p.Checkpoint, _cycleCts!.Token), "resume_paused_cycle").ConfigureAwait(false);
            return true;
        }

        // 3) 自主唤醒（闹钟 / 开机 / 恢复）
        WakeSource? src = null;
        lock (_sync)
        {
            // 推迟中（因游戏）：没到复查时间就不再重新判断，每 15 分钟复查一次
            var waiting = _deferred && _recheckAt is { } d && _clock.GetUtcNow() < d;
            if (!waiting && _autoPending.Count > 0)
            {
                src = _autoPending.Contains(WakeSource.Boot) ? WakeSource.Boot
                    : _autoPending.Contains(WakeSource.Resume) ? WakeSource.Resume
                    : WakeSource.Alarm;
            }
        }

        if (src is not { } source)
        {
            return false;
        }

        if (ActivityPolicy.Blocks(mode, source) is { } why)
        {
            lock (_sync)
            {
                _autoPending.Clear();
                _deferred = false;
                if (_paused == null)
                {
                    _recheckAt = null;
                    _recheckSetAt = null;
                }
            }

            WakeLog("ignored", why, source);
            return false;
        }

        if (_autonomousGate?.Invoke(source) is { } gateWhy)
        {
            // 花费触发日/月上限或小时熔断：暂停自主唤醒（保留待处理状态，等阈值放宽/关闭/临时放行或周期重置后恢复；用户指令照常执行）
            lock (_sync)
            {
                _budgetPaused = true;
                _budgetPauseReason = gateWhy;
            }

            WakeLog("budget_paused", gateWhy, source);
            Publish();
            return false;
        }

        lock (_sync)
        {
            _budgetPaused = false;
            _budgetPauseReason = null;
        }

        var game = Game();
        if (game.IsGaming)
        {
            // 醒来时在打游戏：推迟唤醒，每 15 分钟复查一次。待处理的唤醒保留，等游戏结束再执行。
            lock (_sync)
            {
                _deferred = true;
                var now = _clock.GetUtcNow();
                _recheckSetAt = now;
                _recheckAt = now + _o.GameRecheck;
            }

            WakeLog("deferred", game.ToString(), source);
            return false;
        }

        string? alarmDetail = null;
        lock (_sync)
        {
            if (source == WakeSource.Alarm)
            {
                alarmDetail = _lastAlarmReason;
                _lastAlarmReason = null;
            }

            _autoPending.Clear();
            _deferred = false;
            if (_paused == null)
            {
                _recheckAt = null;
                _recheckSetAt = null;
            }
        }

        var req = new CycleRequest(source, mode, false, WakeDetail: alarmDetail);
        await RunCycleAsync(() => _runner!.RunAsync(req, ActivityPolicy.Scope(mode, source), _cycleCts!.Token), "run_cycle").ConfigureAwait(false);
        return true;
    }

    private async Task RunCommandAsync((string Id, string Text, string? TicketId, WakeSource Source, string? Channel, bool IsOffline, bool IsOwnerPrivate, string? SessionKey) cmd)
    {
        var mode = _modes.Get();
        if (ActivityPolicy.Blocks(mode, cmd.Source) is { } why)
        {
            WakeLog("rejected", why, cmd.Source);
            return;
        }

        var gaming = Game().IsGaming;
        // ADR-048 第 5.7、6.1 节：主人私聊游戏期间只做轻量回复；非主人 QQ 群/私聊游戏期间同样允许唤醒发消息
        var lightOnly = gaming && (cmd.Source != WakeSource.ChannelMessage || cmd.IsOwnerPrivate);
        var detail = string.IsNullOrWhiteSpace(cmd.TicketId) ? $"id={cmd.Id}" : $"id={cmd.Id} ticket_id={cmd.TicketId}";
        if (cmd.IsOffline)
        {
            detail += " offline_catchup=true";
        }

        WakeLog(lightOnly ? "light_reply" : (cmd.Source == WakeSource.ChannelMessage ? "channel_message" : "command"), detail, cmd.Source);
        var req = new CycleRequest(cmd.Source, mode, lightOnly, cmd.Id, cmd.Text, cmd.TicketId, cmd.Text, cmd.Channel, cmd.IsOwnerPrivate, cmd.SessionKey);
        await RunCycleAsync(() => _runner!.RunAsync(req, ActivityPolicy.Scope(mode, cmd.Source), _cycleCts!.Token), cmd.Source == WakeSource.ChannelMessage ? "channel_message" : "command").ConfigureAwait(false);
    }

    private async Task RunCycleAsync(Func<Task<CycleOutcome>> run, string what)
    {
        CycleOutcome? outcome = null;
        lock (_sync)
        {
            _cycleCts = new CancellationTokenSource();
            _activeCycle = what;
        }

        Publish();
        try
        {
            outcome = await run().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // 进程正在停止：周期保持 running，下次启动标为「中断」
        }
        finally
        {
            lock (_sync)
            {
                _cycleCts?.Dispose();
                _cycleCts = null;
                _activeCycle = null;
            }
        }

        if (outcome is { } o)
        {
            lock (_sync)
            {
                switch (o.Status)
                {
                    case CycleStatus.PausedGame:
                        _paused = (o.CycleId, _cycles.PausedCycle()!.Value.Checkpoint);
                        var now = _clock.GetUtcNow();
                        _recheckSetAt = now;
                        _recheckAt = now + _o.GameRecheck;
                        break;
                    default:
                        if (_paused is { } p && p.Id == o.CycleId)
                        {
                            _paused = null;
                            if (!_deferred)
                            {
                                _recheckAt = null;
                                _recheckSetAt = null;
                            }
                        }

                        break;
                }
            }

            if (o.Status == CycleStatus.PausedGame)
            {
                WakeLog("yielded_cycle", o.PausedBy?.ToString());
            }
        }

        Publish();
    }

    // ------------------------------------------------------------------ 状态

    private GameVerdict Game()
    {
        _lastGame = _game();
        return _lastGame;
    }

    private CoreStatus BuildStatus()
    {
        var mode = _modes.Get();
        lock (_sync)
        {
            var state = _activeCycle != null ? CoreState.Awake
                : mode == ActivityMode.Paused ? CoreState.Paused
                : _deferred || _paused != null ? CoreState.Yielding
                : CoreState.Sleeping;
            DateTimeOffset? next = null;
            string? nextReason = null;
            DateTimeOffset? nextSetAt = null;
            string? nextCycleId = null;
            if (ActivityPolicy.Blocks(mode, WakeSource.Alarm) == null && _alarms.NextDue() is { } a)
            {
                next = a.Due;
                nextReason = a.Reason;
                nextSetAt = a.SetAt;
                nextCycleId = a.CycleId;
            }

            if (_recheckAt is { } r && (next == null || r < next))
            {
                next = r;
                nextReason = "游戏结束后复查";
                nextSetAt = _recheckSetAt;
                nextCycleId = null;
            }

            return new CoreStatus(state, mode, _lastGame.IsGaming ? _lastGame.Process : null, next, _activeCycle, _alarms.Pending().Count, _deferred, _paused?.Id, nextReason, nextSetAt, nextCycleId);
        }
    }

    private void Publish()
    {
        var s = BuildStatus();
        lock (_sync)
        {
            if (Equals(_lastPublished, s))
            {
                return;
            }

            _lastPublished = s;
        }

        StatusChanged?.Invoke(s);
    }

    private void WakeLog(string outcome, string? detail, WakeSource? source = null) =>
        _db.Exec("INSERT INTO wake_log(at,source,outcome,detail) VALUES($t,$s,$o,$d)", ("$t", CoreDb.Ts(_clock.GetUtcNow())), ("$s", source?.ToString() ?? "-"), ("$o", outcome), ("$d", detail));

    private void Post(Func<Task> work)
    {
        if (_disposed)
        {
            return;
        }

        _inflight.Add(Task.Run(async () =>
        {
            try
            {
                await work().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is ObjectDisposedException or Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
            {
                WakeLogSafe("error", ex.GetType().Name + ": " + ex.Message);
            }
        }));
    }

    private void WakeLogSafe(string outcome, string detail)
    {
        try
        {
            WakeLog(outcome, detail);
        }
        catch (Exception ex) when (ex is ObjectDisposedException or Microsoft.Data.Sqlite.SqliteException)
        {
            // 库已关闭
        }
    }

    /// <summary>等待所有已发起的处理完成（测试用；生产里进程停止时调用）。</summary>
    public async Task DrainAsync()
    {
        while (true)
        {
            var tasks = _inflight.ToArray();
            Task pump;
            lock (_sync)
            {
                pump = _pumpTask;
            }

            await Task.WhenAll(tasks.Append(pump)).ConfigureAwait(false);
            if (_inflight.Count == tasks.Length)
            {
                lock (_sync)
                {
                    if (!_pumping)
                    {
                        return;
                    }
                }
            }
        }
    }

    /// <summary>停止计时器并取消当前周期（不标记为终止：周期保持 running，下次启动标为「中断」）。</summary>
    public void Dispose()
    {
        CancellationTokenSource? cts;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            cts = _cycleCts;
        }

        _timer?.Dispose();
        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // 周期刚好结束
        }
    }
}
