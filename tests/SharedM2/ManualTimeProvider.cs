namespace Xiansi.M2.Testing;

/// <summary>
/// 手动时钟，计时器也受控：<see cref="Advance"/> 把时间向前推，途中到期的计时器按到期顺序依次触发（回调在调用 Advance 的线程上同步执行）。
/// 用于闹钟、让路复查、退避重启的确定性测试。
/// </summary>
public sealed class ManualTimeProvider : TimeProvider
{
    private readonly object _lock = new();
    private readonly List<ManualTimer> _timers = [];
    private DateTimeOffset _now;

    public ManualTimeProvider(DateTimeOffset? start = null) => _now = start ?? new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow()
    {
        lock (_lock)
        {
            return _now;
        }
    }

    public override long GetTimestamp() => GetUtcNow().UtcTicks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var t = new ManualTimer(this, callback, state);
        lock (_lock)
        {
            _timers.Add(t);
        }

        t.Change(dueTime, period);
        return t;
    }

    public int ActiveTimers
    {
        get
        {
            lock (_lock)
            {
                return _timers.Count(t => t.Next != null);
            }
        }
    }

    /// <summary>直接设置时间（模拟时钟回拨或前跳），不触发任何计时器。</summary>
    public void SetNow(DateTimeOffset t)
    {
        lock (_lock)
        {
            _now = t;
        }
    }

    public void Advance(TimeSpan by)
    {
        DateTimeOffset target;
        lock (_lock)
        {
            target = _now + by;
        }

        while (true)
        {
            ManualTimer? due;
            lock (_lock)
            {
                due = _timers.Where(t => t.Next != null && t.Next <= target).OrderBy(t => t.Next).FirstOrDefault();
                if (due == null)
                {
                    _now = target;
                    return;
                }

                if (due.Next > _now)
                {
                    _now = due.Next!.Value;
                }

                due.Fire();
            }

            due.Invoke();
        }
    }

    private void Remove(ManualTimer t)
    {
        lock (_lock)
        {
            _timers.Remove(t);
        }
    }

    private DateTimeOffset NowLocked()
    {
        lock (_lock)
        {
            return _now;
        }
    }

    private sealed class ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state) : ITimer
    {
        private TimeSpan _period = Timeout.InfiniteTimeSpan;

        public DateTimeOffset? Next { get; private set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (owner._lock)
            {
                _period = period;
                Next = dueTime == Timeout.InfiniteTimeSpan ? null : owner._now + dueTime;
            }

            return true;
        }

        /// <summary>在持锁状态下标记已触发（并安排下一次）。</summary>
        public void Fire() => Next = _period == Timeout.InfiniteTimeSpan || _period == TimeSpan.Zero ? null : Next + _period;

        public void Invoke() => callback(state);

        public void Dispose()
        {
            Next = null;
            owner.Remove(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
