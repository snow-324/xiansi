using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy.Qq;

namespace Xiansi.Guard.Qq;

public enum QqConnectionState
{
    Disconnected = 0,
    Connecting = 1,
    Connected = 2,
    Reconnecting = 3,
}

public sealed record QqActionResponse(bool Ok, int Retcode, string Status, string? Wording, JsonElement? Data);

/// <summary>
/// OneBot 11 正向 WebSocket 客户端（ADR-048 第 3 节）：
/// - 仅允许 ws://127.0.0.1:&lt;port&gt; 或 ws://[::1]:&lt;port&gt;；
/// - Authorization: Bearer &lt;token&gt;（绝不写入日志/异常/状态）；
/// - 建连后立即调用 get_login_info 核对 user_id == bot_qq，不符则断开并停止自动重连；
/// - echo 请求响应配对，15 秒超时；
/// - 断线指数退避 1s..60s + ±20% 抖动，连续 10 次失败进入 Disconnected；
/// - 单帧严格限 256 KB，超长帧丢弃并计数不崩溃。
/// </summary>
public sealed class QqConnection : IDisposable
{
    public static readonly TimeSpan ActionTimeout = TimeSpan.FromSeconds(15);

    private readonly QqConfigStore _config;
    private readonly TimeProvider _clock;
    private readonly Func<double> _jitterSource;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<JsonElement>> _pending = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<TimeSpan> _recordedReconnectDelays = new();
    private readonly object _stateLock = new();

    private ClientWebSocket? _ws;
    private CancellationTokenSource? _sessionCts;
    private Task? _runTask;
    private long _echoSeq;
    private long _droppedOversizedFrames;
    private volatile QqConnectionState _state = QqConnectionState.Disconnected;
    private volatile bool _selfIdVerified;
    private volatile bool _autoReconnectEnabled;
    private volatile string? _lastError;
    private int _consecutiveFailures;
    private bool _disposed;

    public QqConnection(QqConfigStore config, TimeProvider clock, Func<double>? jitterSource = null)
    {
        _config = config;
        _clock = clock;
        _jitterSource = jitterSource ?? (() => (Random.Shared.NextDouble() * 0.4) - 0.2);
    }

    public QqConnectionState State => _state;
    public bool SelfIdVerified => _selfIdVerified;
    public string? LastError => _lastError;
    public int ConsecutiveFailures => Volatile.Read(ref _consecutiveFailures);
    public long DroppedOversizedFrames => Interlocked.Read(ref _droppedOversizedFrames);
    public IReadOnlyList<TimeSpan> RecordedReconnectDelays => [.. _recordedReconnectDelays];

    public event Action<byte[]>? FrameReceived;
    public event Action? VerifiedConnected;
    public event Action<string>? Disconnected;
    public event Action<long, long>? IdentityMismatch;

    /// <summary>同步发起一次连接并等待首次握手与 get_login_info 核对完成；成功后后台保持接收与断线重连。</summary>
    public async Task<(bool Ok, string Code, string? Detail)> ConnectAsync(CancellationToken ct = default)
    {
        var cfg = _config.GetSnapshot();
        var urlCheck = QqInboundPolicy.ValidateWsUrl(cfg.WsUrl);
        if (!urlCheck.Allowed)
        {
            _lastError = urlCheck.Code;
            return (false, urlCheck.Code, "invalid ws_url");
        }

        if (cfg.BotQq <= 0)
        {
            _lastError = "bot_qq_not_configured";
            return (false, "bot_qq_not_configured", "bot_qq must be positive");
        }

        await DisconnectAsync("reconnect_requested").ConfigureAwait(false);

        CancellationTokenSource sessionCts;
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _recordedReconnectDelays.Clear();
            _consecutiveFailures = 0;
            _autoReconnectEnabled = true;
            _selfIdVerified = false;
            _lastError = null;
            _state = QqConnectionState.Connecting;
            sessionCts = new CancellationTokenSource();
            _sessionCts = sessionCts;
        }

        var (ok, code, detail) = await TryConnectOnceAsync(cfg, sessionCts.Token, ct).ConfigureAwait(false);
        if (!ok)
        {
            if (code == "self_id_mismatch")
            {
                _autoReconnectEnabled = false;
                _state = QqConnectionState.Disconnected;
                return (false, code, detail);
            }

            // 首次连接失败，进入后台指数退避重连循环（计入第 1 次失败）
            Interlocked.Increment(ref _consecutiveFailures);
            _runTask = Task.Run(() => ReconnectLoopAsync(sessionCts.Token), CancellationToken.None);
            return (false, code, detail);
        }

        _runTask = Task.Run(() => MaintainLoopAsync(sessionCts.Token), CancellationToken.None);
        return (true, "connected", null);
    }

    /// <summary>启动后台连接/重连循环（用于测试重连风暴等场景，不阻塞等待首次连接）。</summary>
    public void StartReconnectLoopForTest()
    {
        CancellationTokenSource sessionCts;
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _sessionCts?.Cancel();
            _sessionCts?.Dispose();
            _recordedReconnectDelays.Clear();
            _consecutiveFailures = 0;
            _autoReconnectEnabled = true;
            _selfIdVerified = false;
            _state = QqConnectionState.Reconnecting;
            sessionCts = new CancellationTokenSource();
            _sessionCts = sessionCts;
        }

        _runTask = Task.Run(() => ReconnectLoopAsync(sessionCts.Token), CancellationToken.None);
    }

    public Task? BackgroundLoopTask => _runTask;

    /// <summary>紧急停止：立即取消会话、中止 WebSocket 并拒绝所有挂起请求，不阻塞。</summary>
    public void EmergencyDisconnect()
    {
        _autoReconnectEnabled = false;
        _selfIdVerified = false;
        _state = QqConnectionState.Disconnected;
        ClientWebSocket? ws;
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            ws = _ws;
            _ws = null;
            cts = _sessionCts;
            _sessionCts = null;
        }

        try { cts?.Cancel(); } catch { }
        try { ws?.Abort(); } catch { }
        try { ws?.Dispose(); } catch { }
        try { cts?.Dispose(); } catch { }
        FailAllPending("emergency_stopped");
    }

    public async Task DisconnectAsync(string reason = "manual")
    {
        _autoReconnectEnabled = false;
        _selfIdVerified = false;
        _state = QqConnectionState.Disconnected;

        ClientWebSocket? ws;
        CancellationTokenSource? cts;
        Task? loop;
        lock (_stateLock)
        {
            ws = _ws;
            _ws = null;
            cts = _sessionCts;
            _sessionCts = null;
            loop = _runTask;
            _runTask = null;
        }

        try { cts?.Cancel(); } catch { }
        if (ws != null)
        {
            try
            {
                if (ws.State == WebSocketState.Open)
                {
                    using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                    await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, reason, closeCts.Token).ConfigureAwait(false);
                }
            }
            catch
            {
                try { ws.Abort(); } catch { }
            }
            finally
            {
                ws.Dispose();
            }
        }

        if (loop != null)
        {
            try { await loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }

        try { cts?.Dispose(); } catch { }
        FailAllPending("disconnected:" + reason);
        Disconnected?.Invoke(reason);
    }

    /// <summary>发送 OneBot 11 API 请求并按 echo 等待响应（15 秒超时）。</summary>
    public async Task<QqActionResponse> CallActionAsync(string action, JsonObject? parameters, CancellationToken ct = default)
    {
        ClientWebSocket? ws;
        lock (_stateLock)
        {
            ws = _ws;
        }

        if (ws == null || ws.State != WebSocketState.Open)
        {
            return new QqActionResponse(false, -1, "failed", "not_connected", null);
        }

        var echo = "xs-" + Interlocked.Increment(ref _echoSeq);
        var tcs = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[echo] = tcs;

        var payload = new JsonObject
        {
            ["action"] = action,
            ["params"] = parameters ?? new JsonObject(),
            ["echo"] = echo,
        };
        var bytes = Encoding.UTF8.GetBytes(payload.ToJsonString());

        try
        {
            await _sendLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }

            using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
            using var timer = _clock.CreateTimer(_ => tcs.TrySetException(new TimeoutException("action_timeout")), null, ActionTimeout, Timeout.InfiniteTimeSpan);
            var root = await tcs.Task.ConfigureAwait(false);
            return ParseActionResponse(root);
        }
        catch (TimeoutException)
        {
            return new QqActionResponse(false, -2, "timeout", "action_timeout", null);
        }
        catch (OperationCanceledException)
        {
            return new QqActionResponse(false, -3, "cancelled", "cancelled", null);
        }
        catch (Exception ex)
        {
            var safeMsg = _config.RedactToken(ex.Message);
            return new QqActionResponse(false, -4, "failed", $"{ex.GetType().Name}: {safeMsg}", null);
        }
        finally
        {
            _pending.TryRemove(echo, out _);
        }
    }

    private async Task<(bool Ok, string Code, string? Detail)> TryConnectOnceAsync(
        QqConfigSnapshot cfg,
        CancellationToken sessionCt,
        CancellationToken callerCt)
    {
        var ws = new ClientWebSocket();
        var token = _config.TryResolveToken();
        if (!string.IsNullOrEmpty(token))
        {
            ws.Options.SetRequestHeader("Authorization", "Bearer " + token);
        }

        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(sessionCt, callerCt);
            using var connectTimer = _clock.CreateTimer(_ =>
            {
                try { linked.Cancel(); } catch { }
            }, null, TimeSpan.FromSeconds(10), Timeout.InfiniteTimeSpan);

            await ws.ConnectAsync(new Uri(cfg.WsUrl), linked.Token).ConfigureAwait(false);

            lock (_stateLock)
            {
                _ws = ws;
            }

            // 先启动一次临时接收循环，让 get_login_info 的 echo 响应能够被收到
            var loginRespTask = CallActionAsync("get_login_info", null, linked.Token);
            var recvCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCt);
            var pump = Task.Run(() => ReceiveLoopAsync(ws, recvCts.Token), CancellationToken.None);

            var loginResp = await loginRespTask.ConfigureAwait(false);
            if (!loginResp.Ok || loginResp.Data == null
                || !loginResp.Data.Value.TryGetProperty("user_id", out var uidEl)
                || uidEl.ValueKind != JsonValueKind.Number
                || !uidEl.TryGetInt64(out var actualUserId))
            {
                recvCts.Cancel();
                CloseAndDisposeSocket(ws);
                try { await pump.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
                recvCts.Dispose();
                _lastError = "get_login_info_failed";
                return (false, "get_login_info_failed", loginResp.Wording);
            }

            if (actualUserId != cfg.BotQq)
            {
                _autoReconnectEnabled = false;
                _selfIdVerified = false;
                _state = QqConnectionState.Disconnected;
                _lastError = "self_id_mismatch";
                recvCts.Cancel();
                CloseAndDisposeSocket(ws);
                try { await pump.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
                recvCts.Dispose();
                IdentityMismatch?.Invoke(cfg.BotQq, actualUserId);
                return (false, "self_id_mismatch", $"expected={cfg.BotQq}, actual={actualUserId}");
            }

            _selfIdVerified = true;
            _consecutiveFailures = 0;
            _lastError = null;
            _state = QqConnectionState.Connected;

            // 保存活跃接收任务供 MaintainLoopAsync 等待
            lock (_stateLock)
            {
                _activeReceiveTask = pump;
                _activeReceiveCts = recvCts;
            }

            VerifiedConnected?.Invoke();
            return (true, "connected", null);
        }
        catch (Exception ex)
        {
            CloseAndDisposeSocket(ws);
            var safeMsg = _config.RedactToken(ex.Message);
            _lastError = $"{ex.GetType().Name}: {safeMsg}";
            return (false, "connect_failed", _lastError);
        }
    }

    private Task? _activeReceiveTask;
    private CancellationTokenSource? _activeReceiveCts;

    private async Task MaintainLoopAsync(CancellationToken ct)
    {
        Task? recv;
        CancellationTokenSource? recvCts;
        lock (_stateLock)
        {
            recv = _activeReceiveTask;
            recvCts = _activeReceiveCts;
            _activeReceiveTask = null;
            _activeReceiveCts = null;
        }

        if (recv != null)
        {
            try { await recv.ConfigureAwait(false); } catch { }
        }

        recvCts?.Dispose();
        FailAllPending("connection_lost");

        if (!ct.IsCancellationRequested && _autoReconnectEnabled)
        {
            _selfIdVerified = false;
            Disconnected?.Invoke("connection_lost");
            await ReconnectLoopAsync(ct).ConfigureAwait(false);
        }
    }

    private async Task ReconnectLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _autoReconnectEnabled)
        {
            var attempt = Volatile.Read(ref _consecutiveFailures);
            if (attempt >= QqInboundPolicy.MaxReconnectAttempts)
            {
                _autoReconnectEnabled = false;
                _state = QqConnectionState.Disconnected;
                _lastError = "max_reconnect_attempts_reached";
                Disconnected?.Invoke("max_reconnect_attempts_reached");
                return;
            }

            var delay = QqInboundPolicy.ComputeReconnectDelay(attempt + 1, _jitterSource());
            if (delay == null)
            {
                _autoReconnectEnabled = false;
                _state = QqConnectionState.Disconnected;
                return;
            }

            _state = QqConnectionState.Reconnecting;
            _recordedReconnectDelays.Enqueue(delay.Value);

            try
            {
                await DelayAsync(delay.Value, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (ct.IsCancellationRequested || !_autoReconnectEnabled)
            {
                return;
            }

            var cfg = _config.GetSnapshot();
            var (ok, code, _) = await TryConnectOnceAsync(cfg, ct, ct).ConfigureAwait(false);
            if (ok)
            {
                await MaintainLoopAsync(ct).ConfigureAwait(false);
                return;
            }

            if (code == "self_id_mismatch")
            {
                return;
            }

            Interlocked.Increment(ref _consecutiveFailures);
        }
    }

    private async Task DelayAsync(TimeSpan delay, CancellationToken ct)
    {
        if (delay <= TimeSpan.Zero)
        {
            return;
        }

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
        using var timer = _clock.CreateTimer(_ => tcs.TrySetResult(true), null, delay, Timeout.InfiniteTimeSpan);
        await tcs.Task.ConfigureAwait(false);
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        var chunk = new byte[16 * 1024];
        using var ms = new MemoryStream();
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {
            ms.SetLength(0);
            var oversized = false;
            WebSocketReceiveResult res;
            try
            {
                do
                {
                    res = await ws.ReceiveAsync(chunk, ct).ConfigureAwait(false);
                    if (res.MessageType == WebSocketMessageType.Close)
                    {
                        return;
                    }

                    if (!oversized)
                    {
                        if (ms.Length + res.Count > QqInboundPolicy.MaxFrameBytes)
                        {
                            oversized = true;
                            ms.SetLength(0);
                            Interlocked.Increment(ref _droppedOversizedFrames);
                        }
                        else if (res.Count > 0)
                        {
                            ms.Write(chunk, 0, res.Count);
                        }
                    }
                }
                while (!res.EndOfMessage);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (WebSocketException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            if (oversized || res.MessageType != WebSocketMessageType.Text || ms.Length == 0)
            {
                continue;
            }

            var frameBytes = ms.ToArray();
            if (TryDispatchEchoResponse(frameBytes))
            {
                continue;
            }

            try
            {
                FrameReceived?.Invoke(frameBytes);
            }
            catch
            {
                // 单帧处理异常绝不崩溃接收循环
            }
        }
    }

    private bool TryDispatchEchoResponse(byte[] frameBytes)
    {
        try
        {
            using var doc = JsonDocument.Parse(frameBytes);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("echo", out var echoEl)
                && echoEl.ValueKind == JsonValueKind.String)
            {
                var echo = echoEl.GetString()!;
                if (_pending.TryRemove(echo, out var tcs))
                {
                    tcs.TrySetResult(root.Clone());
                }

                return true;
            }
        }
        catch (JsonException)
        {
            // 非法 JSON 交给入站策略丢弃计数
        }

        return false;
    }

    private static QqActionResponse ParseActionResponse(JsonElement root)
    {
        var status = root.TryGetProperty("status", out var sEl) && sEl.ValueKind == JsonValueKind.String
            ? sEl.GetString()!
            : "failed";
        var retcode = root.TryGetProperty("retcode", out var rEl) && rEl.ValueKind == JsonValueKind.Number && rEl.TryGetInt32(out var rc)
            ? rc
            : -1;
        var wording = root.TryGetProperty("wording", out var wEl) && wEl.ValueKind == JsonValueKind.String
            ? wEl.GetString()
            : root.TryGetProperty("message", out var mEl) && mEl.ValueKind == JsonValueKind.String
                ? mEl.GetString()
                : null;
        JsonElement? data = root.TryGetProperty("data", out var dEl) && dEl.ValueKind != JsonValueKind.Null
            ? dEl.Clone()
            : null;
        var ok = string.Equals(status, "ok", StringComparison.OrdinalIgnoreCase) && retcode == 0;
        return new QqActionResponse(ok, retcode, status, wording, data);
    }

    private void CloseAndDisposeSocket(ClientWebSocket ws)
    {
        lock (_stateLock)
        {
            if (ReferenceEquals(_ws, ws))
            {
                _ws = null;
            }
        }

        try { ws.Abort(); } catch { }
        try { ws.Dispose(); } catch { }
    }

    private void FailAllPending(string reason)
    {
        foreach (var kv in _pending)
        {
            if (_pending.TryRemove(kv.Key, out var tcs))
            {
                tcs.TrySetException(new IOException(reason));
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        EmergencyDisconnect();
        _sendLock.Dispose();
    }
}
