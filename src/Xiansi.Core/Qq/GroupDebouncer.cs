using System.Globalization;
using System.Text;

namespace Xiansi.Core.Qq;

public sealed record GroupDebouncerOptions
{
    /// <summary>群内安静多久后合批（默认 3 秒，ADR-048 第 6.2 节）。</summary>
    public TimeSpan QuietWindow { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>最长等待时间（默认 10 秒）。</summary>
    public TimeSpan MaxWait { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>单批条数上限（默认 20 条）。</summary>
    public int MaxMessages { get; init; } = 20;

    /// <summary>被 @ 或叫名字时等待对方连发完的短窗口（默认 1.5 秒）。</summary>
    public TimeSpan DirectCallWait { get; init; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>小号 QQ 号（用于判断是否被 @）。</summary>
    public long BotQq { get; init; }

    /// <summary>可配置昵称表（命中任意称呼即视为叫名字，跳过读空气）。</summary>
    public IReadOnlyList<string> BotNicknames { get; init; } = ["哈基米", "闲思"];
}

public sealed record QqGroupBatch(
    string BatchId,
    string SessionKey,
    long GroupId,
    bool IsOfflineCatchup,
    bool SkipAirRead,
    IReadOnlyList<QqInboxItem> Items,
    string FlushReason)
{
    public long FirstSeq => Items.Count > 0 ? Items[0].Seq : 0;
    public long LastSeq => Items.Count > 0 ? Items[^1].Seq : 0;

    public string BuildPromptText()
    {
        var sb = new StringBuilder();
        if (IsOfflineCatchup)
        {
            sb.Append("【QQ 群睡醒补读 ").Append(SessionKey).AppendLine("】这些是你睡着时群里的消息：");
        }
        else if (SkipAirRead)
        {
            sb.Append("【QQ 群聊（被 @ 或叫名字） ").Append(SessionKey).AppendLine("】");
        }
        else
        {
            sb.Append("【QQ 群聊 ").Append(SessionKey).AppendLine("】");
        }

        foreach (var item in Items)
        {
            var sender = string.IsNullOrWhiteSpace(item.SenderName)
                ? item.SenderId.ToString(CultureInfo.InvariantCulture)
                : $"{item.SenderName}({item.SenderId.ToString(CultureInfo.InvariantCulture)})";
            sb.Append('[')
              .Append(item.Ts)
              .Append("] ")
              .Append(sender)
              .Append(": ")
              .AppendLine(item.PlainText);
        }

        sb.Append("wake_batch_id=").Append(BatchId);
        return sb.ToString();
    }
}

/// <summary>
/// QQ 小群合批器（ADR-048 第 6.2 节）：
/// - 普通白名单群消息：安静 3 秒 / 最长等待 10 秒 / 攒满 20 条（参数全可配置，计时走 TimeProvider）；
/// - 被 @ 或叫名字（可配置昵称表）：只等 1.5 秒让对方连发完，标 SkipAirRead=true 直接跳过读空气进入主周期；
/// - 纯图片且无 @（wake=false）：不触发唤醒；
/// - 不设最小唤醒间隔、不设发言条数上限。
/// </summary>
public sealed class GroupDebouncer : IDisposable
{
    private sealed class GroupBuffer
    {
        public required string SessionKey { get; init; }
        public required long GroupId { get; init; }
        public List<QqInboxItem> Items { get; } = [];
        public bool IsDirectCall { get; set; }
        public ITimer? QuietTimer { get; set; }
        public ITimer? MaxWaitTimer { get; set; }
    }

    private readonly TimeProvider _clock;
    private readonly GroupDebouncerOptions _options;
    private readonly Action<QqGroupBatch> _onBatchReady;
    private readonly object _lock = new();
    private readonly Dictionary<string, GroupBuffer> _buffers = new(StringComparer.Ordinal);
    private bool _disposed;

    public GroupDebouncer(
        TimeProvider clock,
        Action<QqGroupBatch> onBatchReady,
        GroupDebouncerOptions? options = null)
    {
        _clock = clock;
        _onBatchReady = onBatchReady;
        _options = options ?? new GroupDebouncerOptions();
    }

    public bool IsDirectMentionOrNameCall(QqInboxItem item)
    {
        if (_options.BotQq > 0 && item.AtTargetIds != null)
        {
            var botStr = _options.BotQq.ToString(CultureInfo.InvariantCulture);
            foreach (var at in item.AtTargetIds)
            {
                if (string.Equals(at, botStr, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(item.PlainText) && _options.BotNicknames.Count > 0)
        {
            foreach (var nick in _options.BotNicknames)
            {
                if (!string.IsNullOrWhiteSpace(nick)
                    && item.PlainText.Contains(nick, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public void EnqueueRange(IEnumerable<QqInboxItem> items)
    {
        var offlineBySession = new Dictionary<string, List<QqInboxItem>>(StringComparer.Ordinal);
        var online = new List<QqInboxItem>();

        foreach (var item in items)
        {
            if (!item.Wake)
            {
                continue;
            }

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
            var anyDirect = offItems.Any(IsDirectMentionOrNameCall);
            var batch = BuildBatch(sessionKey, ParseGroupId(sessionKey), offItems, isOffline: true, skipAirRead: anyDirect, flushReason: "offline_catchup");
            _onBatchReady(batch);
        }

        foreach (var item in online)
        {
            Enqueue(item);
        }
    }

    public void Enqueue(QqInboxItem item)
    {
        if (!item.Wake)
        {
            return;
        }

        if (item.Offline)
        {
            var direct = IsDirectMentionOrNameCall(item);
            var batch = BuildBatch(item.SessionKey, ParseGroupId(item.SessionKey), [item], isOffline: true, skipAirRead: direct, flushReason: "offline_catchup");
            _onBatchReady(batch);
            return;
        }

        var itemIsDirect = IsDirectMentionOrNameCall(item);
        QqGroupBatch? immediate = null;

        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            if (!_buffers.TryGetValue(item.SessionKey, out var buf))
            {
                buf = new GroupBuffer
                {
                    SessionKey = item.SessionKey,
                    GroupId = ParseGroupId(item.SessionKey),
                };
                _buffers[item.SessionKey] = buf;
                buf.MaxWaitTimer = _clock.CreateTimer(
                    _ => FlushSession(item.SessionKey, "max_wait"),
                    null,
                    _options.MaxWait,
                    Timeout.InfiniteTimeSpan);
            }

            buf.Items.Add(item);
            if (itemIsDirect)
            {
                buf.IsDirectCall = true;
            }

            if (buf.Items.Count >= _options.MaxMessages)
            {
                immediate = TakeBatchLocked(item.SessionKey, "max_messages");
            }
            else
            {
                var wait = buf.IsDirectCall ? _options.DirectCallWait : _options.QuietWindow;
                var reason = buf.IsDirectCall ? "direct_call" : "quiet_window";
                if (buf.QuietTimer == null)
                {
                    buf.QuietTimer = _clock.CreateTimer(
                        _ => FlushSession(item.SessionKey, reason),
                        null,
                        wait,
                        Timeout.InfiniteTimeSpan);
                }
                else
                {
                    buf.QuietTimer.Dispose();
                    buf.QuietTimer = _clock.CreateTimer(
                        _ => FlushSession(item.SessionKey, reason),
                        null,
                        wait,
                        Timeout.InfiniteTimeSpan);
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
        QqGroupBatch? batch;
        lock (_lock)
        {
            batch = TakeBatchLocked(sessionKey, reason);
        }

        if (batch != null)
        {
            _onBatchReady(batch);
        }
    }

    private QqGroupBatch? TakeBatchLocked(string sessionKey, string reason)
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

        return BuildBatch(sessionKey, buf.GroupId, [.. buf.Items], isOffline: false, skipAirRead: buf.IsDirectCall, flushReason: reason);
    }

    private static QqGroupBatch BuildBatch(
        string sessionKey,
        long groupId,
        IReadOnlyList<QqInboxItem> items,
        bool isOffline,
        bool skipAirRead,
        string flushReason)
    {
        var firstSeq = items[0].Seq;
        var lastSeq = items[^1].Seq;
        var batchId = firstSeq == lastSeq
            ? "seq:" + firstSeq.ToString(CultureInfo.InvariantCulture)
            : $"seq:{firstSeq.ToString(CultureInfo.InvariantCulture)}-{lastSeq.ToString(CultureInfo.InvariantCulture)}";
        return new QqGroupBatch(batchId, sessionKey, groupId, isOffline, skipAirRead, items, flushReason);
    }

    private static long ParseGroupId(string sessionKey)
    {
        if (sessionKey.StartsWith("group:", StringComparison.Ordinal)
            && long.TryParse(sessionKey.AsSpan("group:".Length), NumberStyles.Integer, CultureInfo.InvariantCulture, out var gid))
        {
            return gid;
        }

        return 0;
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
