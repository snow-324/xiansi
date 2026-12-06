using Xiansi.Core.Storage;

namespace Xiansi.Core.Alarms;

public enum AlarmRejection
{
    None,
    TooShort,
    TooLong,
    ReasonMissing,
    ReasonTooLong,
}

public enum AlarmReplaceScope
{
    None,
    CycleAndRecovery,
    AllPending,
}

public sealed record Alarm(long Id, string Reason, DateTimeOffset SetAt, DateTimeOffset Due, TimeSpan Duration, string State, string? CycleId = null);

public sealed record AlarmResult(AlarmRejection Rejection, Alarm? Alarm)
{
    public bool Ok => Rejection == AlarmRejection.None;
}

/// <summary>
/// 闹钟的范围规则（总方案 6.1）：10 分钟到 24 小时，必须附理由。<b>超出范围的拒绝，不悄悄截断。</b>
/// <see cref="MinDelay"/> 只有测试开关（<c>--test-short-alarm</c>）能改小，用于加快长跑节奏。
/// </summary>
public sealed record AlarmPolicy(TimeSpan MinDelay, TimeSpan MaxDelay)
{
    public const int ReasonMaxLength = 500;

    public static AlarmPolicy Default { get; } = new(TimeSpan.FromMinutes(10), TimeSpan.FromHours(24));

    public static AlarmPolicy TestShort(TimeSpan min) => new(min, TimeSpan.FromHours(24));

    public AlarmRejection Check(TimeSpan delay, string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            return AlarmRejection.ReasonMissing;
        }

        if (reason.Length > ReasonMaxLength)
        {
            return AlarmRejection.ReasonTooLong;
        }

        if (delay < MinDelay)
        {
            return AlarmRejection.TooShort;
        }

        return delay > MaxDelay ? AlarmRejection.TooLong : AlarmRejection.None;
    }
}

/// <summary>
/// 闹钟持久化（core.db）：重启后不丢。时钟回拨时，到期时间钳制到「现在 + 原本要等的时长」，不会因为回拨而睡过头。
/// </summary>
public sealed class AlarmStore
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;
    private readonly AlarmPolicy _policy;

    public AlarmStore(CoreDb db, TimeProvider clock, AlarmPolicy policy)
    {
        _db = db;
        _clock = clock;
        _policy = policy;
    }

    public AlarmPolicy Policy => _policy;

    public AlarmResult Set(TimeSpan delay, string? reason, string? cycleId = null, bool replacePending = false) =>
        Set(delay, reason, cycleId, replacePending ? AlarmReplaceScope.AllPending : AlarmReplaceScope.None);

    public AlarmResult Set(TimeSpan delay, string? reason, string? cycleId, AlarmReplaceScope replaceScope)
    {
        var rej = _policy.Check(delay, reason);
        if (rej != AlarmRejection.None)
        {
            return new AlarmResult(rej, null);
        }

        var trimmedReason = reason!.Trim();
        var now = _clock.GetUtcNow();
        var due = now + delay;
        var id = _db.InTransaction(() =>
        {
            if (replaceScope == AlarmReplaceScope.AllPending)
            {
                _db.Exec("UPDATE alarms SET state='cancelled' WHERE state='pending'");
            }
            else if (replaceScope == AlarmReplaceScope.CycleAndRecovery)
            {
                _db.Exec("UPDATE alarms SET state='cancelled' WHERE state='pending' AND (cycle_id IS NOT NULL OR reason LIKE 'recovery:%')");
            }

            _db.Exec("INSERT INTO alarms(reason,set_at,due_at,duration_s,state,cycle_id) VALUES($r,$s,$d,$n,'pending',$c)",
                ("$r", trimmedReason), ("$s", CoreDb.Ts(now)), ("$d", CoreDb.Ts(due)), ("$n", delay.TotalSeconds), ("$c", cycleId));
            return (long)_db.Scalar("SELECT last_insert_rowid()")!;
        });
        return new AlarmResult(AlarmRejection.None, new Alarm(id, trimmedReason, now, due, delay, "pending", cycleId));
    }

    public bool HasNonRecoveryPending() =>
        _db.Scalar("SELECT 1 FROM alarms WHERE state='pending' AND reason NOT LIKE 'recovery:%' LIMIT 1") != null;

    public int CancelRecoveryPending() =>
        _db.Exec("UPDATE alarms SET state='cancelled' WHERE state='pending' AND reason LIKE 'recovery:%'");

    /// <summary>清理历史遗留的旧待触发周期闹钟，只保留最新一条已绑定周期的待触发闹钟。</summary>
    public int CancelSupersededCyclePending()
    {
        return _db.InTransaction(() =>
        {
            var latestId = _db.Scalar("SELECT id FROM alarms WHERE state='pending' AND cycle_id IS NOT NULL ORDER BY set_at DESC, id DESC LIMIT 1");
            if (latestId is null)
            {
                return 0;
            }

            return _db.Exec("UPDATE alarms SET state='cancelled' WHERE state='pending' AND cycle_id IS NOT NULL AND id<>$keep", ("$keep", latestId));
        });
    }

    public IReadOnlyList<Alarm> Pending() =>
        _db.Query("SELECT id,reason,set_at,due_at,duration_s,state,cycle_id FROM alarms WHERE state='pending' ORDER BY due_at, id", Map);

    public Alarm? NextDue() => Pending().FirstOrDefault();

    public IReadOnlyList<Alarm> All() => _db.Query("SELECT id,reason,set_at,due_at,duration_s,state,cycle_id FROM alarms ORDER BY id", Map);

    /// <summary>取出所有已到期的闹钟并标记为已触发（原子）。</summary>
    public IReadOnlyList<Alarm> TakeDue(DateTimeOffset now)
    {
        return _db.InTransaction(() =>
        {
            var due = _db.Query("SELECT id,reason,set_at,due_at,duration_s,state,cycle_id FROM alarms WHERE state='pending' AND due_at<=$n ORDER BY due_at, id", Map, ("$n", CoreDb.Ts(now)));
            foreach (var a in due)
            {
                _db.Exec("UPDATE alarms SET state='fired', fired_at=$f WHERE id=$i", ("$f", CoreDb.Ts(now)), ("$i", a.Id));
            }

            return (IReadOnlyList<Alarm>)due;
        });
    }

    public bool Cancel(long id) => _db.Exec("UPDATE alarms SET state='cancelled' WHERE id=$i AND state='pending'", ("$i", id)) > 0;

    /// <summary>
    /// 时钟回拨处理：任何待触发的闹钟，若到期时间晚于「现在 + 原时长」，就钳制到「现在 + 原时长」。返回被钳制的个数。
    /// （时钟向前跳不处理：闹钟只会提前到期，不会丢。）
    /// </summary>
    public int ClampToDurations(DateTimeOffset now)
    {
        var changed = 0;
        foreach (var a in Pending())
        {
            var latest = now + a.Duration;
            if (a.Due > latest)
            {
                _db.Exec("UPDATE alarms SET due_at=$d WHERE id=$i", ("$d", CoreDb.Ts(latest)), ("$i", a.Id));
                changed++;
            }
        }

        return changed;
    }

    /// <summary>记录「最后一次看到的时间」，下次启动时用来发现时钟回拨。</summary>
    public void Touch(DateTimeOffset now) => _db.SetMeta("last_seen_utc", CoreDb.Ts(now));

    /// <summary>启动时调用：发现时间比上次看到的还早（回拨）就钳制；总是追平 last_seen。返回回拨幅度（没有回拨返回 null）。</summary>
    public TimeSpan? DetectRollback(DateTimeOffset now)
    {
        TimeSpan? back = null;
        if (_db.GetMeta("last_seen_utc") is { } s && CoreDb.ParseTs(s) is var last && now < last)
        {
            back = last - now;
        }

        ClampToDurations(now);
        Touch(now);
        return back;
    }

    private static Alarm Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(
            r.GetInt64(0),
            r.GetString(1),
            CoreDb.ParseTs(r.GetString(2)),
            CoreDb.ParseTs(r.GetString(3)),
            TimeSpan.FromSeconds(r.GetDouble(4)),
            r.GetString(5),
            r.IsDBNull(6) ? null : r.GetString(6));
}
