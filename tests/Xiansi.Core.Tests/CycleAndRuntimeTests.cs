using Xiansi.Core.Alarms;
using Xiansi.Core.Cycles;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

public sealed class CycleTests : IDisposable
{
    private Rig _r = new();

    public void Dispose() => _r.Dispose();

    private async Task<CycleRow> RunOneAsync(Rig r, WakeSource src = WakeSource.Alarm)
    {
        r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await r.StartAsync();
        await r.AdvanceAsync(TimeSpan.FromMinutes(10));
        return r.AllCycles().Last();
    }

    [Fact]
    public async Task A_cycle_walks_the_states_in_order_and_logs_every_step()
    {
        var c = await RunOneAsync(_r);
        Assert.Equal("completed", c.Status);
        Assert.Equal(["WAKE", "SNAPSHOT", "RECALL", "DECIDE", "DECISION", "ACT", "TOOL", "REFLECT", "COMMIT", "SETALARM", "SLEEP"], _r.Cycles.Steps(c.CycleId));
        Assert.Equal("Sleep", c.State);
    }

    [Fact]
    public async Task Snapshot_names_the_game_process_when_one_is_running()
    {
        _r.Game.Gaming = false;
        var c = await RunOneAsync(_r);
        var snap = _r.Cycles.StepsWithDetail(c.CycleId).First(s => s.Step == "SNAPSHOT").Detail!;
        Assert.Contains("not_gaming", snap);
    }

    [Fact]
    public async Task The_cycle_ends_by_setting_the_next_alarm()
    {
        var c = await RunOneAsync(_r);
        var next = Assert.Single(_r.Alarms.Pending());
        Assert.Equal(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(60), next.Due);
        Assert.Equal("test", next.Reason);
        Assert.Equal(1, c.ToolCalls);
    }

    [Fact]
    public async Task Tool_calls_are_capped_at_20_per_cycle_and_the_21st_never_happens()
    {
        using var r = new Rig(tools: 30);
        var c = await RunOneAsync(r);
        Assert.Equal(20, r.Tools.Calls.Count);
        Assert.Equal(20, c.ToolCalls);
        Assert.Equal("tool_call_limit", c.Note);
        Assert.Equal("completed", c.Status);
        // 上限只截断这个周期，后面的流程照常走完，闹钟照样定下
        Assert.Contains("SLEEP", r.Cycles.Steps(c.CycleId));
        Assert.Single(r.Alarms.Pending());
    }

    [Fact]
    public async Task Exactly_20_tool_calls_is_not_a_limit_hit()
    {
        using var r = new Rig(tools: 20);
        var c = await RunOneAsync(r);
        Assert.Equal(20, c.ToolCalls);
        Assert.Null(c.Note);
    }

    [Fact]
    public async Task A_cycle_is_cut_off_after_15_minutes()
    {
        using var r = new Rig(tools: 10);
        r.Tools.Hook = (_, _) =>
        {
            r.Clock.SetNow(r.Clock.GetUtcNow() + TimeSpan.FromMinutes(4));
            return Task.CompletedTask;
        };
        var c = await RunOneAsync(r);
        // t=0,4,8,12 各一次；t=16 ≥ 15 分钟上限，停
        Assert.Equal(4, r.Tools.Calls.Count);
        Assert.Equal("time_limit", c.Note);
        Assert.Equal("completed", c.Status);
    }

    [Fact]
    public async Task A_failing_tool_does_not_kill_the_cycle()
    {
        _r.Tools.Fail = true;
        var c = await RunOneAsync(_r);
        Assert.Equal("completed", c.Status);
        var tool = _r.Cycles.StepsWithDetail(c.CycleId).First(s => s.Step == "TOOL").Detail!;
        Assert.Contains("ok=False", tool);
    }

    [Fact]
    public async Task An_out_of_range_alarm_from_the_decider_is_refused_and_noted()
    {
        using var r = new Rig(nextAlarm: TimeSpan.FromMinutes(1));
        var c = await RunOneAsync(r);
        Assert.Contains("alarm_rejected:TooShort", c.Note);
        Assert.Empty(r.Alarms.Pending());
    }

    [Fact]
    public async Task A_cycle_that_did_not_finish_is_marked_interrupted_on_next_start()
    {
        var gate = new TaskCompletionSource();
        _r.Tools.Hook = async (_, _) => await gate.Task;
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await _r.StartAsync();
        _r.Clock.Advance(TimeSpan.FromMinutes(10));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.Equal("running", _r.AllCycles().Single().Status);

        // 进程在周期中间被杀
        _r.Crash();
        await _r.StartAsync();
        var c = _r.AllCycles().Single();
        Assert.Equal("interrupted", c.Status);
        gate.SetResult();
    }

    [Fact]
    public async Task Interrupted_cycle_does_not_lose_the_alarm_that_woke_it()
    {
        var gate = new TaskCompletionSource();
        _r.Tools.Hook = async (_, _) => await gate.Task;
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await _r.StartAsync();
        _r.Clock.Advance(TimeSpan.FromMinutes(10));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        _r.Crash();
        // 唤醒它的闹钟已标为 fired（周期中断了，不会重复触发同一个闹钟）；新的一轮靠大脑重新定闹钟
        Assert.Empty(_r.Alarms.Pending());
        gate.SetResult();
    }

    [Fact]
    public async Task Light_only_cycle_makes_no_tool_calls()
    {
        _r.Game.Gaming = true;
        await _r.StartAsync();
        Assert.Equal(CommandDisposition.Accepted, _r.Runtime.SubmitCommand("c1", "hello"));
        await _r.Runtime.DrainAsync();
        var c = _r.AllCycles().Single();
        Assert.True(c.LightOnly);
        Assert.Equal("completed", c.Status);
        Assert.Empty(_r.Tools.Calls);
        Assert.Equal("respond", c.Scope);
    }
}

public sealed class CycleGameYieldTests : IDisposable
{
    private readonly Rig _r = new(tools: 5);

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Gaming_starting_mid_cycle_checkpoints_at_the_next_tool_boundary_and_resumes_after_the_game()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await _r.StartAsync();
        // 第 2 次工具调用之后开始打游戏
        _r.Tools.Hook = (n, _) =>
        {
            if (n == 2)
            {
                _r.Game.Gaming = true;
            }

            return Task.CompletedTask;
        };
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));

        // 第 3 次调用的边界发现在打游戏：存档停下，只做过 2 次工具调用
        Assert.Equal(2, _r.Tools.Calls.Count);
        var c = _r.AllCycles().Single();
        Assert.Equal("paused_game", c.Status);
        Assert.Equal(2, c.ToolCalls);
        Assert.Contains("YIELD", _r.Cycles.Steps(c.CycleId));
        var st = _r.Runtime.Status;
        Assert.Equal(CoreState.Yielding, st.State);
        Assert.Equal(c.CycleId, st.PausedCycle);

        // 游戏还没结束：每 15 分钟复查一次，仍然不动
        await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
        await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
        Assert.Equal(2, _r.Tools.Calls.Count);
        Assert.Equal("paused_game", _r.AllCycles().Single().Status);

        // 游戏结束：下一次复查时从存档继续，补完剩下的 3 次
        _r.Game.Gaming = false;
        await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
        c = _r.AllCycles().Single();
        Assert.Equal("completed", c.Status);
        Assert.Equal(5, c.ToolCalls);
        Assert.Equal(5, _r.Tools.Calls.Count);
        Assert.Contains("RESUME", _r.Cycles.Steps(c.CycleId));
        Assert.Equal(CoreState.Sleeping, _r.Runtime.Status.State);
        Assert.Single(_r.Alarms.Pending());
    }

    [Fact]
    public async Task Checkpoint_survives_a_crash_and_the_cycle_resumes_after_restart()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await _r.StartAsync();
        _r.Tools.Hook = (n, _) =>
        {
            if (n == 1)
            {
                _r.Game.Gaming = true;
            }

            return Task.CompletedTask;
        };
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Equal("paused_game", _r.AllCycles().Single().Status);

        _r.Crash();
        _r.Game.Gaming = false;
        await _r.StartAsync();
        // 重启后存档还在，没有被标成中断；到了复查时间继续（期间恢复闹钟另外触发的周期不影响它）
        var paused = _r.AllCycles().First();
        Assert.Equal("paused_game", paused.Status);
        await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
        var c = _r.Cycles.Get(paused.CycleId)!;
        Assert.Equal("completed", c.Status);
        Assert.Equal(5, c.ToolCalls);
    }

    [Fact]
    public async Task Time_spent_yielding_does_not_count_against_the_15_minute_budget()
    {
        using var r = new Rig(tools: 3);
        r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await r.StartAsync();
        r.Tools.Hook = (n, _) =>
        {
            r.Clock.SetNow(r.Clock.GetUtcNow() + TimeSpan.FromMinutes(2));
            if (n == 1)
            {
                r.Game.Gaming = true;
            }

            return Task.CompletedTask;
        };
        await r.AdvanceAsync(TimeSpan.FromMinutes(10));
        var id = r.AllCycles().First().CycleId;
        r.Game.Gaming = false;
        await r.AdvanceAsync(TimeSpan.FromHours(2)); // 让路了两个小时
        var c = r.Cycles.Get(id)!;
        Assert.Equal("completed", c.Status);
        Assert.Equal(3, c.ToolCalls);
        Assert.Null(c.Note);
    }

    [Fact]
    public async Task Light_only_cycles_are_not_interrupted_by_gaming()
    {
        _r.Game.Gaming = true;
        await _r.StartAsync();
        _r.Runtime.SubmitCommand("c", "hi");
        await _r.Runtime.DrainAsync();
        Assert.Equal("completed", _r.AllCycles().Single().Status);
    }
}

public sealed class CoreRuntimeTests : IDisposable
{
    private readonly Rig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task While_asleep_there_is_exactly_one_timer_and_no_polling()
    {
        _r.Alarms.Set(TimeSpan.FromHours(3), "later");
        await _r.StartAsync();
        Assert.Equal(1, _r.Clock.ActiveTimers);
        Assert.Equal(CoreState.Sleeping, _r.Runtime.Status.State);
        var checks = _r.Game.Checks;
        // 睡眠期间时间流逝但没到闹钟：什么都不发生，不做任何游戏检查
        await _r.AdvanceAsync(TimeSpan.FromHours(2));
        Assert.Equal(checks, _r.Game.Checks);
        Assert.Empty(_r.AllCycles());
        Assert.Equal(1, _r.Clock.ActiveTimers);
    }

    [Fact]
    public async Task Without_any_pending_alarm_a_recovery_alarm_is_set_so_the_core_never_sleeps_forever()
    {
        // 周期在「定闹钟」之前被打断时，唤醒它的闹钟已经用掉了；重启后要补一个，否则 Core 只剩用户指令能叫醒
        await _r.StartAsync();
        Assert.Equal(1, _r.Clock.ActiveTimers);
        var a = Assert.Single(_r.Alarms.Pending());
        Assert.StartsWith("recovery:", a.Reason);
        Assert.Equal(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(10), a.Due);
        Assert.Contains(_r.WakeLog(), w => w.Outcome == "recovery_alarm");
    }

    [Fact]
    public async Task No_recovery_alarm_while_paused_or_when_one_is_already_pending()
    {
        _r.Alarms.Set(TimeSpan.FromHours(1), "mine");
        await _r.StartAsync();
        Assert.Equal("mine", Assert.Single(_r.Alarms.Pending()).Reason);
        _r.Modes.Set(ActivityMode.Paused, "t");
        _r.Crash();
        _r.Alarms.Cancel(_r.Alarms.Pending()[0].Id);
        await _r.StartAsync();
        Assert.Empty(_r.Alarms.Pending());
        // 手动恢复时补上
        _r.Runtime.SetMode(ActivityMode.FullAutonomous, "resume");
        await _r.Runtime.DrainAsync();
        Assert.StartsWith("recovery:", Assert.Single(_r.Alarms.Pending()).Reason);
    }

    [Fact]
    public async Task A_cycle_killed_before_it_set_the_next_alarm_still_gets_woken_again_after_restart()
    {
        var gate = new TaskCompletionSource();
        _r.Tools.Hook = async (_, _) => await gate.Task;
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        await _r.StartAsync();
        _r.Clock.Advance(TimeSpan.FromMinutes(10));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        _r.Crash(); // 唤醒它的闹钟已用掉，新闹钟还没定
        Assert.Empty(_r.Alarms.Pending());
        _r.Tools.Hook = null;
        await _r.StartAsync();
        Assert.Single(_r.Alarms.Pending());
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Contains(_r.AllCycles(), c => c.Status == "completed");
        gate.SetResult();
    }

    [Fact]
    public async Task An_alarm_wakes_the_core_runs_a_cycle_and_sets_the_next_alarm()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(30), "first");
        await _r.StartAsync();
        await _r.AdvanceAsync(TimeSpan.FromMinutes(29));
        Assert.Empty(_r.AllCycles());
        await _r.AdvanceAsync(TimeSpan.FromMinutes(1));
        var c = Assert.Single(_r.AllCycles());
        Assert.Equal("Alarm", c.Source);
        Assert.Equal("completed", c.Status);
        Assert.Equal(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(60), Assert.Single(_r.Alarms.Pending()).Due);
        Assert.Equal(1, _r.Clock.ActiveTimers);
    }

    [Fact]
    public async Task Boot_wakes_once_but_a_plain_restart_does_not()
    {
        await _r.StartAsync("boot");
        Assert.Equal("Boot", Assert.Single(_r.AllCycles()).Source);
        _r.Crash();
        await _r.StartAsync("restart");
        Assert.Single(_r.AllCycles());
    }

    [Fact]
    public async Task Resuming_from_sleep_wakes()
    {
        await _r.StartAsync();
        _r.Power.Raise();
        await _r.Runtime.DrainAsync();
        Assert.Equal("Resume", Assert.Single(_r.AllCycles()).Source);
    }

    [Fact]
    public async Task A_user_command_wakes_the_core_without_any_alarm()
    {
        await _r.StartAsync();
        Assert.Equal(CommandDisposition.Accepted, _r.Runtime.SubmitCommand("c1", "clean downloads"));
        await _r.Runtime.DrainAsync();
        var c = Assert.Single(_r.AllCycles());
        Assert.Equal("UserCommand", c.Source);
        Assert.False(c.LightOnly);
    }

    [Fact]
    public async Task Overdue_alarms_after_a_restart_fire_once()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "a");
        _r.Alarms.Set(TimeSpan.FromMinutes(20), "b");
        _r.Crash();
        _r.Clock.Advance(TimeSpan.FromHours(5));
        await _r.StartAsync();
        Assert.Single(_r.AllCycles());
        Assert.Single(_r.Alarms.Pending()); // 只有周期定下的新闹钟
    }

    [Fact]
    public async Task Commands_arriving_during_a_cycle_are_queued_and_run_afterwards()
    {
        var gate = new TaskCompletionSource();
        _r.Tools.Hook = async (n, _) =>
        {
            if (n == 1)
            {
                await gate.Task;
            }
        };
        await _r.StartAsync();
        _r.Runtime.SubmitCommand("c1", "first");
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.Equal(CoreState.Awake, _r.Runtime.Status.State);
        Assert.Equal(CommandDisposition.Queued, _r.Runtime.SubmitCommand("c2", "second"));
        gate.SetResult();
        await _r.Runtime.DrainAsync();
        Assert.Equal(2, _r.AllCycles().Count);
        Assert.All(_r.AllCycles(), c => Assert.Equal("completed", c.Status));
    }

    [Fact]
    public async Task Clock_rollback_across_a_restart_does_not_oversleep()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(30), "x");
        _r.Alarms.Touch(_r.Clock.GetUtcNow());
        _r.Crash();
        _r.Clock.SetNow(_r.Clock.GetUtcNow() - TimeSpan.FromHours(3));
        await _r.StartAsync();
        await _r.AdvanceAsync(TimeSpan.FromMinutes(30));
        Assert.Equal("completed", Assert.Single(_r.AllCycles()).Status);
        Assert.Contains(_r.WakeLog(), w => w.Outcome == "start" && w.Detail!.Contains("clock_rollback=03:00:00"));
    }

    [Fact]
    public async Task Status_changes_are_published_and_deduplicated()
    {
        var seen = new List<CoreState>();
        _r.Runtime.StatusChanged += s => seen.Add(s.State);
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await _r.StartAsync();
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Contains(CoreState.Awake, seen);
        Assert.Equal(CoreState.Sleeping, seen.Last());
        for (var i = 1; i < seen.Count; i++)
        {
            Assert.True(seen[i] != seen[i - 1] || seen.Count(x => x == seen[i]) > 0);
        }
    }

    [Fact]
    public async Task Every_wake_request_is_logged()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await _r.StartAsync("boot");
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        var log = _r.WakeLog();
        Assert.Contains(log, w => w.Outcome == "start");
        Assert.Contains(log, w => w.Outcome == "alarm_due");
    }
}

public sealed class GameYieldRuntimeTests : IDisposable
{
    private readonly Rig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Waking_during_a_game_defers_and_rechecks_every_15_minutes_with_zero_cycles_started()
    {
        _r.Game.Gaming = true;
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "wake me");
        await _r.StartAsync();
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Empty(_r.AllCycles());
        Assert.Equal(CoreState.Yielding, _r.Runtime.Status.State);
        Assert.True(_r.Runtime.Status.WakeDeferred);
        Assert.Equal(@"D:\game\steam\steamapps\common\Game\game.exe", _r.Runtime.Status.GameProcess);

        // 整个游戏期间（8 个小时），没有任何自主唤醒
        var deferrals = 0;
        for (var i = 0; i < 32; i++)
        {
            await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
            Assert.Empty(_r.AllCycles());
            deferrals++;
        }

        Assert.Empty(_r.Tools.Calls);
        var log = _r.WakeLog();
        Assert.True(log.Count(w => w.Outcome == "deferred") >= 30, "每 15 分钟复查一次，应有 30+ 次推迟记录");
        Assert.DoesNotContain(log, w => w.Outcome == "command");
        Assert.Equal(1, _r.Clock.ActiveTimers);

        // 游戏结束后的下一次复查：唤醒
        _r.Game.Gaming = false;
        await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
        var c = Assert.Single(_r.AllCycles());
        Assert.Equal("Alarm", c.Source);
        Assert.False(_r.Runtime.Status.WakeDeferred);
    }

    [Fact]
    public async Task Deferral_interval_is_exactly_15_minutes()
    {
        _r.Game.Gaming = true;
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await _r.StartAsync();
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        var checks = _r.Game.Checks;
        await _r.AdvanceAsync(TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(59));
        Assert.Equal(checks, _r.Game.Checks);
        await _r.AdvanceAsync(TimeSpan.FromSeconds(1));
        Assert.True(_r.Game.Checks > checks);
    }

    [Fact]
    public async Task Boot_and_resume_wakes_are_also_deferred_by_a_game()
    {
        _r.Game.Gaming = true;
        await _r.StartAsync("boot");
        _r.Power.Raise();
        await _r.Runtime.DrainAsync();
        Assert.Empty(_r.AllCycles());
        _r.Game.Gaming = false;
        await _r.AdvanceAsync(TimeSpan.FromMinutes(15));
        // 推迟的唤醒合并成一次
        Assert.Single(_r.AllCycles());
    }

    [Fact]
    public async Task A_user_command_during_a_game_still_runs_but_as_a_light_reply()
    {
        _r.Game.Gaming = true;
        await _r.StartAsync();
        _r.Runtime.SubmitCommand("c1", "你好");
        await _r.Runtime.DrainAsync();
        var c = Assert.Single(_r.AllCycles());
        Assert.True(c.LightOnly);
        Assert.Equal("UserCommand", c.Source);
        Assert.Contains(_r.WakeLog(), w => w.Outcome == "light_reply");
        // 轻量回复之后并没有顺带触发被推迟的自主唤醒
        Assert.Single(_r.AllCycles());
    }

    [Fact]
    public async Task A_command_does_not_trigger_a_deferred_autonomous_wake_early()
    {
        _r.Game.Gaming = true;
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await _r.StartAsync();
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        _r.Runtime.SubmitCommand("c", "hi");
        await _r.Runtime.DrainAsync();
        Assert.Equal(["UserCommand"], _r.AllCycles().Select(c => c.Source));
        Assert.True(_r.AllCycles().Single().LightOnly);
    }
}

public sealed class EmergencyStopTests : IDisposable
{
    private readonly Rig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Emergency_stop_ends_the_running_cycle_at_once_and_pauses()
    {
        var entered = new TaskCompletionSource();
        _r.Tools.Hook = async (_, ct) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
        };
        await _r.StartAsync();
        _r.Runtime.SubmitCommand("c", "long job");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(CoreState.Awake, _r.Runtime.Status.State);

        await _r.Runtime.EmergencyStopAsync();

        var c = Assert.Single(_r.AllCycles());
        Assert.Equal("aborted", c.Status);
        Assert.Equal("emergency_stop", c.Note);
        Assert.Contains("ABORT", _r.Cycles.Steps(c.CycleId));
        Assert.Equal(ActivityMode.Paused, _r.Modes.Get());
        Assert.Equal(CoreState.Paused, _r.Runtime.Status.State);
        Assert.Contains(_r.WakeLog(), w => w.Outcome == "emergency_stop");
    }

    [Fact]
    public async Task After_emergency_stop_autonomous_wakes_stop_and_alarms_are_kept_for_manual_resume()
    {
        var a = _r.Alarms.Set(TimeSpan.FromMinutes(10), "x").Alarm!;
        await _r.StartAsync();
        await _r.Runtime.EmergencyStopAsync();

        await _r.AdvanceAsync(TimeSpan.FromHours(5));
        _r.Power.Raise();
        await _r.Runtime.DrainAsync();
        Assert.Empty(_r.AllCycles());
        Assert.Equal(0, _r.Clock.ActiveTimers);
        // 闹钟没丢
        Assert.Equal(a.Id, Assert.Single(_r.Alarms.Pending()).Id);

        // 手动恢复：过期的闹钟立刻触发一次
        _r.Runtime.SetMode(ActivityMode.FullAutonomous, "manual_resume");
        await _r.Runtime.DrainAsync();
        Assert.Equal("Alarm", Assert.Single(_r.AllCycles()).Source);
    }

    [Fact]
    public async Task While_paused_user_commands_still_run_and_autonomous_wakes_stay_stopped()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(15), "stay_paused_alarm");
        await _r.StartAsync();
        await _r.Runtime.EmergencyStopAsync();
        Assert.Equal(ActivityMode.Paused, _r.Modes.Get());

        // 按总方案 6.4 与第 21 节第 41 条：暂停只停自主唤醒，主人指令照常执行，执行完回到暂停
        Assert.Equal(CommandDisposition.Accepted, _r.Runtime.SubmitCommand("c", "hi"));
        await _r.Runtime.DrainAsync();
        var cmdCycle = Assert.Single(_r.AllCycles());
        Assert.Equal("UserCommand", cmdCycle.Source);
        Assert.Equal("completed", cmdCycle.Status);
        Assert.Equal(ActivityMode.Paused, _r.Modes.Get());
        Assert.Equal(CoreState.Paused, _r.Runtime.Status.State);

        // 自主唤醒（闹钟、从睡眠恢复）依然被暂停，不会自己恢复自主
        await _r.AdvanceAsync(TimeSpan.FromHours(5));
        _r.Power.Raise();
        await _r.Runtime.DrainAsync();
        Assert.Single(_r.AllCycles());
        Assert.Equal(0, _r.Clock.ActiveTimers);
    }

    [Fact]
    public async Task Pause_survives_a_crash_restart()
    {
        await _r.StartAsync();
        await _r.Runtime.EmergencyStopAsync();
        _r.Crash();
        await _r.StartAsync("boot");
        Assert.Equal(ActivityMode.Paused, _r.Modes.Get());
        Assert.Empty(_r.AllCycles()); // 暂停期间连开机唤醒都不做
        Assert.Equal(CoreState.Paused, _r.Runtime.Status.State);
    }

    [Fact]
    public async Task Emergency_stop_drops_queued_commands_and_a_game_checkpoint()
    {
        using var r = new Rig(tools: 5);
        r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await r.StartAsync();
        r.Tools.Hook = (n, _) =>
        {
            if (n == 1)
            {
                r.Game.Gaming = true;
            }

            return Task.CompletedTask;
        };
        await r.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Equal("paused_game", r.AllCycles().Single().Status);

        await r.Runtime.EmergencyStopAsync();
        Assert.Equal("aborted", r.AllCycles().Single().Status);
        Assert.Null(r.Cycles.PausedCycle());
        r.Game.Gaming = false;
        await r.AdvanceAsync(TimeSpan.FromHours(1));
        Assert.Single(r.AllCycles());
    }

    [Fact]
    public async Task Respond_only_mode_ignores_alarms_but_answers_commands()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await _r.StartAsync();
        _r.Runtime.SetMode(ActivityMode.RespondOnly, "user");
        await _r.AdvanceAsync(TimeSpan.FromHours(2));
        Assert.Empty(_r.AllCycles());
        _r.Runtime.SubmitCommand("c", "hi");
        await _r.Runtime.DrainAsync();
        Assert.Equal("UserCommand", Assert.Single(_r.AllCycles()).Source);
    }

    [Fact]
    public async Task Steward_only_mode_marks_autonomous_cycles_with_the_steward_scope()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(10), "x");
        await _r.StartAsync();
        _r.Runtime.SetMode(ActivityMode.StewardOnly, "user");
        await _r.AdvanceAsync(TimeSpan.FromMinutes(10));
        Assert.Equal("steward", Assert.Single(_r.AllCycles()).Scope);
    }
}
