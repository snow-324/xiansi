using System.Globalization;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy.Qq;

namespace Xiansi.Guard.Qq;

public sealed record QqSendRequest(
    bool IsGroup,
    long TargetId,
    IReadOnlyList<QqOutboundChunk> Chunks);

public sealed record QqSendOutcome(
    bool Ok,
    string Code,
    string? Detail = null,
    int SegmentsSent = 0,
    int TotalChars = 0,
    string? LastMessageId = null);

/// <summary>
/// QQ 串行出站发送器与防失控熔断器（ADR-048 第 5.5、5.6 节）：
/// - 单账号唯一串行队列，相邻发送间隔 ≥ 1 秒；
/// - 拆分段之间按字数插入 0.8~4 秒拟人打字延迟（经 TimeProvider，方便测试）；
/// - 60 秒滑窗统计：单群 > 50 条或全账号 > 100 条触发熔断；
/// - 风控错误码或账号被迫下线立即熔断；
/// - 急停时立即清空队列并取消在途等待，一条不发。
/// </summary>
public sealed class QqSender : IDisposable
{
    private readonly QqConnection _conn;
    private readonly TimeProvider _clock;
    private readonly Func<double> _jitterSource;
    private readonly object _lock = new();
    private readonly Queue<(QqSendRequest Req, TaskCompletionSource<QqSendOutcome> Tcs)> _queue = new();
    private readonly Queue<DateTimeOffset> _globalWindow = new();
    private readonly Dictionary<long, Queue<DateTimeOffset>> _groupWindows = [];

    private CancellationTokenSource _stopCts = new();
    private bool _draining;
    private DateTimeOffset? _lastSentAt;
    private volatile bool _circuitOpen;
    private volatile string? _circuitReason;
    private long _messagesSentToday;
    private DateOnly _todayDate;
    private bool _disposed;

    public QqSender(QqConnection conn, TimeProvider clock, Func<double>? jitterSource = null)
    {
        _conn = conn;
        _clock = clock;
        _jitterSource = jitterSource ?? (() => (Random.Shared.NextDouble() * 0.4) - 0.2);
        _todayDate = DateOnly.FromDateTime(_clock.GetUtcNow().UtcDateTime);
    }

    public bool CircuitOpen => _circuitOpen;
    public string? CircuitReason => _circuitReason;

    public long MessagesSentToday
    {
        get
        {
            lock (_lock)
            {
                RollDayLocked();
                return _messagesSentToday;
            }
        }
    }

    public int QueuedCount
    {
        get
        {
            lock (_lock)
            {
                return _queue.Count;
            }
        }
    }

    public event Action<string>? CircuitTripped;

    public void TripCircuit(string reason)
    {
        var newlyTripped = false;
        lock (_lock)
        {
            if (!_circuitOpen)
            {
                _circuitOpen = true;
                _circuitReason = reason;
                newlyTripped = true;
            }

            DrainQueueWithFailureLocked("circuit_open", reason);
        }

        if (newlyTripped)
        {
            CircuitTripped?.Invoke(reason);
        }
    }

    public void ResetCircuit()
    {
        lock (_lock)
        {
            _circuitOpen = false;
            _circuitReason = null;
            _globalWindow.Clear();
            _groupWindows.Clear();
        }
    }

    /// <summary>紧急停止：立即清空待发队列并取消正在等待打字延迟的发送任务，确保一条都不发。</summary>
    public void EmergencyStop()
    {
        CancellationTokenSource oldCts;
        lock (_lock)
        {
            oldCts = _stopCts;
            _stopCts = new CancellationTokenSource();
            DrainQueueWithFailureLocked("emergency_stopped", "emergency_stop");
        }

        try { oldCts.Cancel(); } catch { }
        try { oldCts.Dispose(); } catch { }
    }

    public Task<QqSendOutcome> EnqueueAsync(QqSendRequest req, CancellationToken callerCt = default)
    {
        TaskCompletionSource<QqSendOutcome> tcs;
        lock (_lock)
        {
            if (_disposed)
            {
                return Task.FromResult(new QqSendOutcome(false, "disposed"));
            }

            if (_circuitOpen)
            {
                return Task.FromResult(new QqSendOutcome(false, "circuit_open", _circuitReason));
            }

            if (callerCt.IsCancellationRequested)
            {
                return Task.FromResult(new QqSendOutcome(false, "cancelled"));
            }

            tcs = new TaskCompletionSource<QqSendOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
            _queue.Enqueue((req, tcs));
            if (!_draining)
            {
                _draining = true;
                _ = Task.Run(DrainLoopAsync);
            }
        }

        return tcs.Task;
    }

    private async Task DrainLoopAsync()
    {
        while (true)
        {
            QqSendRequest req;
            TaskCompletionSource<QqSendOutcome> tcs;
            CancellationToken stopToken;

            lock (_lock)
            {
                if (_queue.Count == 0 || _disposed)
                {
                    _draining = false;
                    return;
                }

                (req, tcs) = _queue.Dequeue();
                stopToken = _stopCts.Token;
            }

            QqSendOutcome outcome;
            try
            {
                outcome = await ProcessOneAsync(req, stopToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                outcome = new QqSendOutcome(false, "emergency_stopped", "cancelled");
            }
            catch (Exception ex)
            {
                outcome = new QqSendOutcome(false, "send_internal_error", ex.GetType().Name);
            }

            tcs.TrySetResult(outcome);
        }
    }

    private async Task<QqSendOutcome> ProcessOneAsync(QqSendRequest req, CancellationToken ct)
    {
        var sentCount = 0;
        var totalChars = 0;
        string? lastMsgId = null;

        for (var i = 0; i < req.Chunks.Count; i++)
        {
            ct.ThrowIfCancellationRequested();

            // 1. 熔断与滑窗速率检查
            var circuitErr = CheckAndRecordRateOrTrip(req.IsGroup, req.TargetId);
            if (circuitErr != null)
            {
                return new QqSendOutcome(false, "circuit_open", circuitErr, sentCount, totalChars, lastMsgId);
            }

            // 2. 相邻发送至少间隔 1 秒 + 拆分段间打字延迟（0.8~4s + 抖动）
            var wait = ComputeRequiredDelay(i, req.Chunks[i].Text.Length);
            if (wait > TimeSpan.Zero)
            {
                await DelayAsync(wait, ct).ConfigureAwait(false);
            }

            ct.ThrowIfCancellationRequested();
            if (_circuitOpen)
            {
                return new QqSendOutcome(false, "circuit_open", _circuitReason, sentCount, totalChars, lastMsgId);
            }

            // 3. 构造纯 OneBot 11 array 消息段（CQ 码留在 text 段里原样不解析）
            var msgArray = BuildOneBotMessageArray(req.Chunks[i]);
            var action = req.IsGroup ? "send_group_msg" : "send_private_msg";
            var paramObj = new JsonObject
            {
                [req.IsGroup ? "group_id" : "user_id"] = req.TargetId,
                ["message"] = msgArray,
            };

            var resp = await _conn.CallActionAsync(action, paramObj, ct).ConfigureAwait(false);
            if (!resp.Ok)
            {
                if (QqOutboundPolicy.IsRiskControlError(resp.Retcode, resp.Wording))
                {
                    var reason = $"risk_control:retcode={resp.Retcode}";
                    TripCircuit(reason);
                    return new QqSendOutcome(false, "circuit_open", reason, sentCount, totalChars, lastMsgId);
                }

                return new QqSendOutcome(false, "send_failed", resp.Wording ?? $"retcode={resp.Retcode}", sentCount, totalChars, lastMsgId);
            }

            lock (_lock)
            {
                _lastSentAt = _clock.GetUtcNow();
                RollDayLocked();
                _messagesSentToday++;
            }

            sentCount++;
            totalChars += req.Chunks[i].Text.Length;
            if (resp.Data != null && resp.Data.Value.ValueKind == System.Text.Json.JsonValueKind.Object
                && resp.Data.Value.TryGetProperty("message_id", out var midEl))
            {
                lastMsgId = midEl.ToString();
            }
        }

        return new QqSendOutcome(true, "sent", null, sentCount, totalChars, lastMsgId);
    }

    private string? CheckAndRecordRateOrTrip(bool isGroup, long targetId)
    {
        var now = _clock.GetUtcNow();
        var cutoff = now - TimeSpan.FromSeconds(60);
        string? newlyTrippedReason = null;

        lock (_lock)
        {
            if (_circuitOpen)
            {
                return _circuitReason ?? "circuit_open";
            }

            while (_globalWindow.Count > 0 && _globalWindow.Peek() < cutoff)
            {
                _globalWindow.Dequeue();
            }

            var groupCount = 0;
            Queue<DateTimeOffset>? gw = null;
            if (isGroup)
            {
                if (!_groupWindows.TryGetValue(targetId, out gw))
                {
                    gw = new Queue<DateTimeOffset>();
                    _groupWindows[targetId] = gw;
                }

                while (gw.Count > 0 && gw.Peek() < cutoff)
                {
                    gw.Dequeue();
                }

                groupCount = gw.Count;
            }

            var decision = QqOutboundPolicy.EvaluateRateCircuit(groupCount, _globalWindow.Count);
            if (decision.Tripped)
            {
                _circuitOpen = true;
                _circuitReason = decision.Code;
                newlyTrippedReason = decision.Code;
                DrainQueueWithFailureLocked("circuit_open", decision.Code);
            }
            else
            {
                _globalWindow.Enqueue(now);
                gw?.Enqueue(now);
            }
        }

        if (newlyTrippedReason != null)
        {
            CircuitTripped?.Invoke(newlyTrippedReason);
        }

        return newlyTrippedReason;
    }

    private TimeSpan ComputeRequiredDelay(int chunkIndex, int charCount)
    {
        var now = _clock.GetUtcNow();
        TimeSpan minGap = TimeSpan.Zero;
        lock (_lock)
        {
            if (_lastSentAt is { } last)
            {
                var elapsed = now - last;
                if (elapsed < QqOutboundPolicy.MinSendInterval)
                {
                    minGap = QqOutboundPolicy.MinSendInterval - elapsed;
                }
            }
        }

        if (chunkIndex == 0)
        {
            return minGap;
        }

        var typing = QqOutboundPolicy.ComputeTypingDelay(charCount, _jitterSource());
        return typing > minGap ? typing : minGap;
    }

    private static JsonArray BuildOneBotMessageArray(QqOutboundChunk chunk)
    {
        var arr = new JsonArray();
        if (!string.IsNullOrWhiteSpace(chunk.ReplyTo))
        {
            arr.Add(new JsonObject
            {
                ["type"] = "reply",
                ["data"] = new JsonObject { ["id"] = chunk.ReplyTo },
            });
        }

        foreach (var uid in chunk.AtUserIds)
        {
            arr.Add(new JsonObject
            {
                ["type"] = "at",
                ["data"] = new JsonObject { ["qq"] = uid.ToString(CultureInfo.InvariantCulture) },
            });
        }

        arr.Add(new JsonObject
        {
            ["type"] = "text",
            ["data"] = new JsonObject { ["text"] = chunk.Text },
        });
        return arr;
    }

    private async Task DelayAsync(TimeSpan delay, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
        using var timer = _clock.CreateTimer(_ => tcs.TrySetResult(true), null, delay, Timeout.InfiniteTimeSpan);
        await tcs.Task.ConfigureAwait(false);
    }

    private void DrainQueueWithFailureLocked(string code, string reason)
    {
        while (_queue.Count > 0)
        {
            var (_, tcs) = _queue.Dequeue();
            tcs.TrySetResult(new QqSendOutcome(false, code, reason));
        }
    }

    private void RollDayLocked()
    {
        var today = DateOnly.FromDateTime(_clock.GetUtcNow().UtcDateTime);
        if (today != _todayDate)
        {
            _todayDate = today;
            _messagesSentToday = 0;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        EmergencyStop();
    }
}
