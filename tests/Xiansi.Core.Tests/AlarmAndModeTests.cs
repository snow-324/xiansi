using Xiansi.Core.Alarms;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

public sealed class AlarmTests : IDisposable
{
    private readonly Rig _r = new();

    public void Dispose() => _r.Dispose();

    [Theory]
    [InlineData(0, AlarmRejection.TooShort)]
    [InlineData(9 * 60 + 59, AlarmRejection.TooShort)]
    [InlineData(10 * 60, AlarmRejection.None)]
    [InlineData(24 * 3600, AlarmRejection.None)]
    [InlineData(24 * 3600 + 1, AlarmRejection.TooLong)]
    [InlineData(-5, AlarmRejection.TooShort)]
    [InlineData(7 * 24 * 3600, AlarmRejection.TooLong)]
    public void Range_is_10_minutes_to_24_hours_and_out_of_range_is_rejected_not_clamped(int seconds, AlarmRejection expected)
    {
        var res = _r.Alarms.Set(TimeSpan.FromSeconds(seconds), "because");
        Assert.Equal(expected, res.Rejection);
        Assert.Equal(expected == AlarmRejection.None, res.Ok);
        // 被拒绝的闹钟没有悄悄变成别的时长：库里要么是原样的一条，要么什么都没有
        var all = _r.Alarms.All();
        if (expected == AlarmRejection.None)
        {
            Assert.Equal(TimeSpan.FromSeconds(seconds), Assert.Single(all).Duration);
        }
        else
        {
            Assert.Empty(all);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void A_reason_is_required(string? reason)
    {
        Assert.Equal(AlarmRejection.ReasonMissing, _r.Alarms.Set(TimeSpan.FromHours(1), reason).Rejection);
        Assert.Empty(_r.Alarms.All());
    }

    [Fact]
    public void Reason_length_is_capped_by_rejection_not_truncation()
    {
        Assert.Equal(AlarmRejection.None, _r.Alarms.Set(TimeSpan.FromHours(1), new string('x', 500)).Rejection);
        Assert.Equal(AlarmRejection.ReasonTooLong, _r.Alarms.Set(TimeSpan.FromHours(1), new string('x', 501)).Rejection);
        Assert.Single(_r.Alarms.All());
    }

    [Fact]
    public void Reason_is_stored_trimmed_and_visible()
    {
        var a = _r.Alarms.Set(TimeSpan.FromMinutes(30), "  check downloads  ").Alarm!;
        Assert.Equal("check downloads", a.Reason);
        Assert.Equal(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(30), a.Due);
    }

    [Fact]
    public void Test_short_alarm_policy_lowers_only_the_minimum()
    {
        using var r = new Rig(policy: AlarmPolicy.TestShort(TimeSpan.FromSeconds(2)));
        Assert.True(r.Alarms.Set(TimeSpan.FromSeconds(2), "fast").Ok);
        Assert.Equal(AlarmRejection.TooShort, r.Alarms.Set(TimeSpan.FromSeconds(1), "too fast").Rejection);
        Assert.Equal(AlarmRejection.TooLong, r.Alarms.Set(TimeSpan.FromHours(25), "too slow").Rejection);
        // 默认策略不受影响
        Assert.Equal(TimeSpan.FromMinutes(10), AlarmPolicy.Default.MinDelay);
        Assert.Equal(TimeSpan.FromHours(24), AlarmPolicy.Default.MaxDelay);
    }

    [Fact]
    public void Alarms_survive_a_restart()
    {
        var a = _r.Alarms.Set(TimeSpan.FromHours(2), "later").Alarm!;
        _r.Crash();
        var pending = Assert.Single(_r.Alarms.Pending());
        Assert.Equal(a.Id, pending.Id);
        Assert.Equal(a.Due, pending.Due);
        Assert.Equal("later", pending.Reason);
    }

    [Fact]
    public void Take_due_returns_due_alarms_once_in_order_and_marks_them_fired()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(30), "b");
        _r.Alarms.Set(TimeSpan.FromMinutes(15), "a");
        _r.Alarms.Set(TimeSpan.FromHours(5), "c");
        Assert.Empty(_r.Alarms.TakeDue(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(14)));
        var due = _r.Alarms.TakeDue(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(31));
        Assert.Equal(["a", "b"], due.Select(x => x.Reason));
        Assert.Empty(_r.Alarms.TakeDue(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(31)));
        Assert.Equal("c", Assert.Single(_r.Alarms.Pending()).Reason);
    }

    [Fact]
    public void Cancel_only_affects_pending_alarms()
    {
        var a = _r.Alarms.Set(TimeSpan.FromHours(1), "x").Alarm!;
        Assert.True(_r.Alarms.Cancel(a.Id));
        Assert.False(_r.Alarms.Cancel(a.Id));
        Assert.False(_r.Alarms.Cancel(9999));
        Assert.Empty(_r.Alarms.Pending());
        Assert.Null(_r.Alarms.NextDue());
    }

    [Fact]
    public void Alarm_that_came_due_while_the_process_was_down_is_still_there_and_due()
    {
        _r.Alarms.Set(TimeSpan.FromMinutes(30), "missed");
        _r.Crash();
        _r.Clock.Advance(TimeSpan.FromHours(3));
        Assert.Equal("missed", Assert.Single(_r.Alarms.TakeDue(_r.Clock.GetUtcNow())).Reason);
    }

    // ---- 时钟回拨 ----

    [Fact]
    public void Clock_rolled_back_clamps_due_time_to_now_plus_original_duration()
    {
        var a = _r.Alarms.Set(TimeSpan.FromMinutes(30), "x").Alarm!;
        _r.Alarms.Touch(_r.Clock.GetUtcNow());
        _r.Crash();
        // 重启时发现时间回到了 2 小时前
        _r.Clock.SetNow(_r.Clock.GetUtcNow() - TimeSpan.FromHours(2));
        var back = _r.Alarms.DetectRollback(_r.Clock.GetUtcNow());
        Assert.Equal(TimeSpan.FromHours(2), back);
        var p = Assert.Single(_r.Alarms.Pending());
        Assert.Equal(a.Id, p.Id);
        // 不会因为回拨而睡过头：最多再等原来的 30 分钟
        Assert.Equal(_r.Clock.GetUtcNow() + TimeSpan.FromMinutes(30), p.Due);
    }

    [Fact]
    public void Clock_rolled_back_a_little_never_moves_the_alarm_later()
    {
        var a = _r.Alarms.Set(TimeSpan.FromHours(1), "x").Alarm!;
        _r.Clock.SetNow(_r.Clock.GetUtcNow() - TimeSpan.FromMinutes(5));
        Assert.Equal(1, _r.Alarms.ClampToDurations(_r.Clock.GetUtcNow()));
        Assert.True(_r.Alarms.Pending()[0].Due <= a.Due);
    }

    [Fact]
    public void Clock_moving_forward_does_not_touch_alarms_and_they_simply_come_due_early()
    {
        var a = _r.Alarms.Set(TimeSpan.FromHours(10), "x").Alarm!;
        _r.Clock.SetNow(_r.Clock.GetUtcNow() + TimeSpan.FromHours(9));
        Assert.Equal(0, _r.Alarms.ClampToDurations(_r.Clock.GetUtcNow()));
        Assert.Equal(a.Due, _r.Alarms.Pending()[0].Due);
        Assert.Null(_r.Alarms.DetectRollback(_r.Clock.GetUtcNow()));
    }

    [Fact]
    public void Detect_rollback_without_history_reports_nothing_and_records_last_seen()
    {
        Assert.Null(_r.Alarms.DetectRollback(_r.Clock.GetUtcNow()));
        Assert.NotNull(_r.Db.GetMeta("last_seen_utc"));
    }

    [Fact]
    public void Set_with_CycleAndRecovery_cancels_old_cycle_and_recovery_alarms_keeping_standalone()
    {
        var manual = _r.Alarms.Set(TimeSpan.FromMinutes(20), "manual_unscoped", cycleId: null).Alarm!;
        var oldCycle = _r.Alarms.Set(TimeSpan.FromMinutes(15), "old_cycle_1212", cycleId: "C-OLD").Alarm!;
        _r.Clock.Advance(TimeSpan.FromMinutes(2));
        var rec = _r.Alarms.Set(TimeSpan.FromMinutes(10), "recovery: restart", cycleId: null).Alarm!;
        _r.Clock.Advance(TimeSpan.FromMinutes(2));

        // 新周期即使定得更晚，也应替换掉旧周期闹钟和 recovery: 闹钟，同时保留未绑定周期的常规闹钟
        var latest = _r.Alarms.Set(TimeSpan.FromMinutes(60), "new_cycle_later", cycleId: "C-NEW", AlarmReplaceScope.CycleAndRecovery).Alarm!;
        Assert.Equal("C-NEW", latest.CycleId);

        var pending = _r.Alarms.Pending();
        Assert.Equal(2, pending.Count);
        Assert.Contains(pending, a => a.Id == manual.Id);
        Assert.Contains(pending, a => a.Id == latest.Id);
        Assert.DoesNotContain(pending, a => a.Id == oldCycle.Id || a.Id == rec.Id);
    }

    [Fact]
    public void CancelSupersededCyclePending_keeps_only_newest_cycle_alarm_even_when_due_later()
    {
        var standalone = _r.Alarms.Set(TimeSpan.FromMinutes(10), "standalone", cycleId: null).Alarm!;
        var older = _r.Alarms.Set(TimeSpan.FromMinutes(15), "older_1212", cycleId: "C-1").Alarm!;
        _r.Clock.Advance(TimeSpan.FromMinutes(5));
        var newer = _r.Alarms.Set(TimeSpan.FromMinutes(90), "newer_1335", cycleId: "C-2").Alarm!;

        // 清理前 NextDue 因为按 due_at 排序会误命中更早到期的 older
        Assert.Equal(older.Id, _r.Alarms.Pending().First(a => a.CycleId != null).Id);

        var cancelled = _r.Alarms.CancelSupersededCyclePending();
        Assert.Equal(1, cancelled);

        var pending = _r.Alarms.Pending();
        Assert.Equal(2, pending.Count);
        Assert.Contains(pending, a => a.Id == standalone.Id);
        Assert.Contains(pending, a => a.Id == newer.Id);
        Assert.DoesNotContain(pending, a => a.Id == older.Id);
    }

    [Fact]
    public void HasNonRecoveryPending_and_CancelRecoveryPending_manage_recovery_alarms()
    {
        var rec = _r.Alarms.Set(TimeSpan.FromMinutes(10), "recovery: fallback", cycleId: null).Alarm!;
        Assert.False(_r.Alarms.HasNonRecoveryPending());

        var cycleAlarm = _r.Alarms.Set(TimeSpan.FromMinutes(30), "rest", cycleId: "C-9").Alarm!;
        Assert.True(_r.Alarms.HasNonRecoveryPending());

        Assert.Equal(1, _r.Alarms.CancelRecoveryPending());
        var only = Assert.Single(_r.Alarms.Pending());
        Assert.Equal(cycleAlarm.Id, only.Id);
        Assert.Equal("C-9", only.CycleId);
        Assert.Contains(_r.Alarms.All(), a => a.Id == rec.Id && a.State == "cancelled");
    }
}

public sealed class ActivityModeTests : IDisposable
{
    private readonly Rig _r = new();

    public void Dispose() => _r.Dispose();

    [Theory]
    [InlineData(ActivityMode.FullAutonomous, WakeSource.Alarm, null)]
    [InlineData(ActivityMode.FullAutonomous, WakeSource.Boot, null)]
    [InlineData(ActivityMode.FullAutonomous, WakeSource.Resume, null)]
    [InlineData(ActivityMode.FullAutonomous, WakeSource.UserCommand, null)]
    [InlineData(ActivityMode.StewardOnly, WakeSource.Alarm, null)]
    [InlineData(ActivityMode.StewardOnly, WakeSource.UserCommand, null)]
    [InlineData(ActivityMode.RespondOnly, WakeSource.Alarm, "mode_respond_only")]
    [InlineData(ActivityMode.RespondOnly, WakeSource.Boot, "mode_respond_only")]
    [InlineData(ActivityMode.RespondOnly, WakeSource.Resume, "mode_respond_only")]
    [InlineData(ActivityMode.RespondOnly, WakeSource.UserCommand, null)]
    [InlineData(ActivityMode.Paused, WakeSource.Alarm, "mode_paused")]
    [InlineData(ActivityMode.Paused, WakeSource.Boot, "mode_paused")]
    [InlineData(ActivityMode.Paused, WakeSource.Resume, "mode_paused")]
    [InlineData(ActivityMode.Paused, WakeSource.UserCommand, null)]
    public void Policy_table(ActivityMode mode, WakeSource src, string? blockedBy)
    {
        Assert.Equal(blockedBy, ActivityPolicy.Blocks(mode, src));
    }

    [Fact]
    public void Scope_follows_mode_and_source()
    {
        Assert.Equal("respond", ActivityPolicy.Scope(ActivityMode.FullAutonomous, WakeSource.UserCommand));
        Assert.Equal("steward", ActivityPolicy.Scope(ActivityMode.StewardOnly, WakeSource.Alarm));
        Assert.Equal("full", ActivityPolicy.Scope(ActivityMode.FullAutonomous, WakeSource.Alarm));
    }

    [Fact]
    public void Autonomous_sources_are_exactly_alarm_boot_resume()
    {
        Assert.True(WakeSource.Alarm.IsAutonomous());
        Assert.True(WakeSource.Boot.IsAutonomous());
        Assert.True(WakeSource.Resume.IsAutonomous());
        Assert.False(WakeSource.UserCommand.IsAutonomous());
        Assert.False(WakeSource.ChannelMessage.IsAutonomous());
        // 唤醒来源只有这五个枚举值（M9 ADR-048 新增 ChannelMessage）
        Assert.Equal(5, Enum.GetValues<WakeSource>().Length);
    }

    [Fact]
    public void Default_is_full_autonomous_and_mode_persists_across_restart()
    {
        Assert.Equal(ActivityMode.FullAutonomous, _r.Modes.Get());
        _r.Modes.Set(ActivityMode.Paused, "test");
        _r.Crash();
        Assert.Equal(ActivityMode.Paused, _r.Modes.Get());
        _r.Modes.Set(ActivityMode.RespondOnly, "again");
        Assert.Equal(ActivityMode.RespondOnly, _r.Modes.Get());
    }

    [Fact]
    public void Unknown_stored_value_falls_back_to_full_autonomous_default()
    {
        _r.Db.Exec("INSERT INTO activity_mode(id,mode,changed_at,reason) VALUES(1,'Bogus','x','x')");
        Assert.Equal(ActivityMode.FullAutonomous, _r.Modes.Get());
    }
}

public sealed class CoreDbTests
{
    [Fact]
    public void Schema_is_created_once_and_reopening_keeps_data()
    {
        using var t = new M2Temp("db");
        var path = Path.Combine(t.Root, "core.db");
        using (var db = new CoreDb(path))
        {
            db.SetMeta("k", "v");
            Assert.Equal(CoreDb.SchemaVersion.ToString(), db.GetMeta("schema_version"));
        }

        using var again = new CoreDb(path);
        Assert.Equal("v", again.GetMeta("k"));
    }

    [Fact]
    public void Transaction_rolls_back_on_exception()
    {
        using var t = new M2Temp("db");
        using var db = new CoreDb(Path.Combine(t.Root, "core.db"));
        Assert.Throws<InvalidOperationException>(() => db.InTransaction<int>(() =>
        {
            db.SetMeta("a", "1");
            throw new InvalidOperationException();
        }));
        Assert.Null(db.GetMeta("a"));
    }

    [Fact]
    public void Timestamps_round_trip_and_sort_as_strings()
    {
        var a = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.FromHours(8));
        Assert.Equal(a.ToUniversalTime(), CoreDb.ParseTs(CoreDb.Ts(a)));
        Assert.True(string.CompareOrdinal(CoreDb.Ts(a), CoreDb.Ts(a.AddSeconds(1))) < 0);
    }
}
