using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Core.Cycles;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;

namespace Xiansi.Core.Qq;

/// <summary>基于 IToolInvoker（GuardMcpClient）调用 qq.channel.inbox_wait 的默认实现。</summary>
public sealed class McpQqInboxClient : IQqInboxClient
{
    private readonly IToolInvoker _invoker;

    public McpQqInboxClient(IToolInvoker invoker) => _invoker = invoker;

    public async Task<QqInboxWaitResponse?> WaitAsync(long afterSeq, int timeoutMs, CancellationToken ct)
    {
        var args = new JsonObject
        {
            ["after_seq"] = afterSeq,
            ["timeout_ms"] = Math.Clamp(timeoutMs, 0, 30_000),
        };
        var res = await _invoker.CallAsync("qq.channel.inbox_wait", args, ct).ConfigureAwait(false);
        if (!res.Ok)
        {
            return null;
        }

        return ParseResponse(res.Summary, afterSeq);
    }

    internal static QqInboxWaitResponse? ParseResponse(string json, long fallbackSeq)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var nextSeq = root.TryGetProperty("next_seq", out var nsEl) && nsEl.ValueKind == JsonValueKind.Number && nsEl.TryGetInt64(out var ns)
                ? ns
                : fallbackSeq;

            var items = new List<QqInboxItem>();
            if (root.TryGetProperty("items", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in arr.EnumerateArray())
                {
                    if (el.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var seq = el.TryGetProperty("seq", out var sEl) ? sEl.GetInt64() : 0;
                    var sessionKey = el.TryGetProperty("session_key", out var skEl) ? skEl.GetString() ?? "" : "";
                    var messageId = el.TryGetProperty("message_id", out var midEl) ? midEl.GetString() ?? "" : "";
                    var senderId = el.TryGetProperty("sender_id", out var sidEl) ? sidEl.GetInt64() : 0;
                    var senderName = el.TryGetProperty("sender_name", out var snEl) ? snEl.GetString() ?? "" : "";
                    var trust = el.TryGetProperty("trust", out var trEl) ? trEl.GetString() ?? "social" : "social";
                    var tainted = !el.TryGetProperty("tainted", out var taEl) || taEl.GetBoolean();
                    var plainText = el.TryGetProperty("plain_text", out var ptEl) ? ptEl.GetString() ?? "" : "";
                    var offline = el.TryGetProperty("offline", out var offEl) && offEl.GetBoolean();
                    var wake = !el.TryGetProperty("wake", out var wkEl) || wkEl.GetBoolean();
                    var ts = el.TryGetProperty("ts", out var tsEl) ? tsEl.GetString() ?? "" : "";
                    List<string>? atTargets = null;
                    if (el.TryGetProperty("segments", out var segsEl) && segsEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var seg in segsEl.EnumerateArray())
                        {
                            if (seg.ValueKind == JsonValueKind.Object
                                && seg.TryGetProperty("type", out var tEl)
                                && string.Equals(tEl.GetString(), "at", StringComparison.Ordinal)
                                && seg.TryGetProperty("target_id", out var tidEl)
                                && tidEl.ValueKind == JsonValueKind.String
                                && !string.IsNullOrWhiteSpace(tidEl.GetString()))
                            {
                                atTargets ??= [];
                                atTargets.Add(tidEl.GetString()!);
                            }
                        }
                    }

                    items.Add(new QqInboxItem(seq, sessionKey, messageId, senderId, senderName, trust, tainted, plainText, offline, wake, ts, atTargets));
                }
            }

            return new QqInboxWaitResponse(items, nextSeq);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

/// <summary>
/// QQ 收件箱长轮询拉取器与游标持久化（ADR-048 第 4.5、6.1、6.2 节）：
/// - 循环调用 qq.channel.inbox_wait({ after_seq, timeout_ms })；
/// - seq 游标持久化在 core.db 的 meta 表（key="qq.inbox.last_seq"），重启后不重复、不漏处理；
/// - P1 阶段仅将主人私聊投入 PrivateDebouncer 唤醒 CoreRuntime，其他来源（群/非主人私聊）推进游标后留在收件箱不唤醒。
/// </summary>
public sealed class QqInboxPoller : IDisposable
{
    public const string CursorMetaKey = "qq.inbox.last_seq";

    private readonly CoreDb _db;
    private readonly IQqInboxClient _client;
    private readonly PrivateDebouncer _debouncer;
    private readonly GroupDebouncer? _groupDebouncer;
    private readonly GroupAirReader? _airReader;
    private readonly bool _enableNonOwnerSessions;
    private readonly CoreRuntime _runtime;
    private readonly int _waitTimeoutMs;
    private long _lastSeq;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private bool _disposed;

    public QqInboxPoller(
        CoreDb db,
        IQqInboxClient client,
        CoreRuntime runtime,
        TimeProvider clock,
        PrivateDebouncerOptions? debouncerOptions = null,
        int waitTimeoutMs = 25_000,
        GroupDebouncerOptions? groupOptions = null,
        GroupAirReader? airReader = null,
        bool enableNonOwnerSessions = false)
    {
        _db = db;
        _client = client;
        _runtime = runtime;
        _waitTimeoutMs = Math.Clamp(waitTimeoutMs, 0, 30_000);
        _lastSeq = LoadCursor();
        _airReader = airReader;
        _enableNonOwnerSessions = enableNonOwnerSessions || groupOptions != null || airReader != null;
        _debouncer = new PrivateDebouncer(clock, OnPrivateBatchReady, debouncerOptions);
        if (_enableNonOwnerSessions)
        {
            _groupDebouncer = new GroupDebouncer(clock, OnGroupBatchReady, groupOptions);
        }
    }

    public long LastSeq => Interlocked.Read(ref _lastSeq);

    public PrivateDebouncer Debouncer => _debouncer;

    public GroupDebouncer? GroupDebouncer => _groupDebouncer;

    public void Start()
    {
        if (_cts != null)
        {
            return;
        }

        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => PollLoopAsync(_cts.Token), CancellationToken.None);
    }

    public async Task StopAsync()
    {
        var cts = _cts;
        var loop = _loop;
        _cts = null;
        _loop = null;

        if (cts != null)
        {
            try { await cts.CancelAsync().ConfigureAwait(false); } catch { }
            cts.Dispose();
        }

        if (loop != null)
        {
            try { await loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
    }

    /// <summary>执行单次拉取与游标推进（便于测试确定性驱动）。</summary>
    public async Task<int> PollOnceAsync(CancellationToken ct = default)
    {
        var (count, _) = await PollOnceInternalAsync(ct).ConfigureAwait(false);
        return count;
    }

    private async Task<(int Count, bool Succeeded)> PollOnceInternalAsync(CancellationToken ct)
    {
        var current = Interlocked.Read(ref _lastSeq);
        var resp = await _client.WaitAsync(current, _waitTimeoutMs, ct).ConfigureAwait(false);
        if (resp == null)
        {
            return (0, false);
        }

        if (resp.Items.Count == 0)
        {
            return (0, true);
        }

        var privateItems = new List<QqInboxItem>();
        var groupItems = new List<QqInboxItem>();
        var maxSeq = current;
        foreach (var item in resp.Items)
        {
            if (item.Seq <= current)
            {
                continue;
            }

            if (item.Seq > maxSeq)
            {
                maxSeq = item.Seq;
            }

            if (!item.Wake)
            {
                continue;
            }

            if (item.IsOwnerPrivate)
            {
                privateItems.Add(item);
            }
            else if (_enableNonOwnerSessions)
            {
                if (item.IsGroup)
                {
                    groupItems.Add(item);
                }
                else if (item.IsNonOwnerPrivate)
                {
                    privateItems.Add(item);
                }
            }
        }

        if (resp.NextSeq > maxSeq)
        {
            maxSeq = resp.NextSeq;
        }

        if (privateItems.Count > 0)
        {
            _debouncer.EnqueueRange(privateItems);
        }

        if (groupItems.Count > 0 && _groupDebouncer != null)
        {
            _groupDebouncer.EnqueueRange(groupItems);
        }

        if (maxSeq > current)
        {
            SaveCursor(maxSeq);
        }

        return (resp.Items.Count, true);
    }

    private void OnPrivateBatchReady(QqPrivateBatch batch)
    {
        var isOwner = batch.Items.All(i => i.IsOwnerPrivate);
        _runtime.SubmitChannelMessage(
            id: batch.BatchId,
            text: batch.BuildPromptText(),
            channel: "qq",
            isOwnerPrivate: isOwner,
            isOfflineCatchup: batch.IsOfflineCatchup,
            sessionKey: batch.SessionKey);
    }

    private void OnGroupBatchReady(QqGroupBatch batch)
    {
        if (batch.SkipAirRead)
        {
            _runtime.SubmitChannelMessage(
                id: batch.BatchId,
                text: batch.BuildPromptText(),
                channel: "qq",
                isOwnerPrivate: false,
                isOfflineCatchup: batch.IsOfflineCatchup,
                sessionKey: batch.SessionKey);
            return;
        }

        if (_airReader == null)
        {
            return;
        }

        var decision = _airReader.ShouldReplyAsync(batch).GetAwaiter().GetResult();
        if (decision.ShouldReply)
        {
            _runtime.SubmitChannelMessage(
                id: batch.BatchId,
                text: batch.BuildPromptText(),
                channel: "qq",
                isOwnerPrivate: false,
                isOfflineCatchup: batch.IsOfflineCatchup,
                sessionKey: batch.SessionKey);
        }
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var (_, ok) = await PollOnceInternalAsync(ct).ConfigureAwait(false);
                if (!ok)
                {
                    // Guard 未就绪、急停或调用失败时退避，绝不零间隔空转刷 Guard 审计
                    await Task.Delay(1500, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch
            {
                try { await Task.Delay(1500, ct).ConfigureAwait(false); } catch (OperationCanceledException) { return; }
            }
        }
    }

    private long LoadCursor()
    {
        var raw = _db.GetMeta(CursorMetaKey);
        return long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) && v >= 0 ? v : 0;
    }

    private void SaveCursor(long seq)
    {
        Interlocked.Exchange(ref _lastSeq, seq);
        _db.SetMeta(CursorMetaKey, seq.ToString(CultureInfo.InvariantCulture));
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try { _cts?.Cancel(); } catch { }
        try { _cts?.Dispose(); } catch { }
        _debouncer.Dispose();
        _groupDebouncer?.Dispose();
    }
}
