using System.Globalization;

namespace Xiansi.Core.Qq;

/// <summary>
/// QQ 私聊合批器（ADR-048 第 6.2 节）：
/// - 三种结束条件（任一满足即合批交付）：
///   1. 对方安静 QuietWindow（默认 5 秒）；
///   2. 距首条消息达到 MaxWait（默认 30 秒）；
///   3. 攒满 MaxMessages（默认 25 条）。
/// - 离线补读消息（offline=true）按会话合并成一个「睡醒补读」批次立即交付。
/// - 计时统一经 TimeProvider，测试零真实等待。
/// </summary>
public sealed class PrivateDebouncer : IDisposable
{
    private sealed class SessionBuffer
    {
        public required string SessionKey { get; init; }
        public required DateTimeOffset FirstAt { get; init; }
        public List<QqInboxItem> Items { get; } = [];
        public ITimer? QuietTimer { get; set; }
        public ITimer? MaxWaitTimer { get; set; }
    }

    private readonly TimeProvider _clock;
    private readonly PrivateDebouncerOptions _options;
    private readonly Action<QqPrivateBatch> _onBatchReady;
    private readonly object _lock = new();
    private readonly Dictionary<string, SessionBuffer> _buffers = new(StringComparer.Ordinal);
    private bool _disposed;

    public PrivateDebouncer(
        TimeProvider clock,
        Action<QqPrivateBatch> onBatchReady,
        PrivateDebouncerOptions? options = null)
    {
        _clock = clock;
        _onBatchReady = onBatchReady;
        _options = options ?? new PrivateDebouncerOptions();
    }

    /// <summary>投入一批收件箱消息（在线消息走安静/最长/条数合批；离线消息按会话合成睡醒补读批次）。</summary>
    public void EnqueueRange(IEnumerable<QqInboxItem> items)
    {
        var offlineBySession = new Dictionary<string, List<QqInboxItem>>(StringComparer.Ordinal);
        var online = new List<QqInboxItem>();

        foreach (var item in items)
        {
            if (item.Offline)
            {
                if (!offlineBySession.TryGetValue(item.SessionKey, out var list))
                {
                    list = [];
                    offlineBySession[item.SessionKey] = list;
                }

                list.Add(item);
            }
            else
            {
                online.Add(item);
            }
        }

        foreach (var (sessionKey, offItems) in offlineBySession)
        {
            var batch = BuildBatch(sessionKey, offItems, isOffline: true, flushReason: "offline_catchup");
            _onBatchReady(batch);
        }

        foreach (var item in online)
        {
            Enqueue(item);
        }
    }

    public void Enqueue(QqInboxItem item)
    {
        if (item.Offline)
        {
            var batch = BuildBatch(item.SessionKey, [item], isOffline: true, flushReason: "offline_catchup");
            _onBatchReady(batch);
            return;
        }

        QqPrivateBatch? immediate = null;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            if (!_buffers.TryGetValue(item.SessionKey, out var buf))
            {
                buf = new SessionBuffer
                {
                    SessionKey = item.SessionKey,
                    FirstAt = _clock.GetUtcNow(),
                };
                _buffers[item.SessionKey] = buf;
                buf.MaxWaitTimer = _clock.CreateTimer(_ => FlushSession(item.SessionKey, "max_wait"), null, _options.MaxWait, Timeout.InfiniteTimeSpan);
            }

            buf.Items.Add(item);

            if (buf.Items.Count >= _options.MaxMessages)
            {
                immediate = TakeBatchLocked(item.SessionKey, "max_messages");
            }
            else
            {
                if (buf.QuietTimer == null)
                {
                    buf.QuietTimer = _clock.CreateTimer(_ => FlushSession(item.SessionKey, "quiet_window"), null, _options.QuietWindow, Timeout.InfiniteTimeSpan);
                }
                else
                {
                    buf.QuietTimer.Change(_options.QuietWindow, Timeout.InfiniteTimeSpan);
                }
            }
        }

        if (immediate != null)
        {
            _onBatchReady(immediate);
        }
    }

    public void FlushSession(string sessionKey, string reason = "manual")
    {
        QqPrivateBatch? batch;
        lock (_lock)
        {
            batch = TakeBatchLocked(sessionKey, reason);
        }

        if (batch != null)
        {
            _onBatchReady(batch);
        }
    }

    private QqPrivateBatch? TakeBatchLocked(string sessionKey, string reason)
    {
        if (!_buffers.Remove(sessionKey, out var buf))
        {
            return null;
        }

        buf.QuietTimer?.Dispose();
        buf.MaxWaitTimer?.Dispose();
        if (buf.Items.Count == 0)
        {
            return null;
        }

        return BuildBatch(sessionKey, [.. buf.Items], isOffline: false, flushReason: reason);
    }

    private static QqPrivateBatch BuildBatch(string sessionKey, IReadOnlyList<QqInboxItem> items, bool isOffline, string flushReason)
    {
        var firstSeq = items[0].Seq;
        var lastSeq = items[^1].Seq;
        var batchId = firstSeq == lastSeq
            ? "seq:" + firstSeq.ToString(CultureInfo.InvariantCulture)
            : $"seq:{firstSeq.ToString(CultureInfo.InvariantCulture)}-{lastSeq.ToString(CultureInfo.InvariantCulture)}";
        return new QqPrivateBatch(batchId, sessionKey, isOffline, items, flushReason);
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var buf in _buffers.Values)
            {
                buf.QuietTimer?.Dispose();
                buf.MaxWaitTimer?.Dispose();
            }

            _buffers.Clear();
        }
    }
}
