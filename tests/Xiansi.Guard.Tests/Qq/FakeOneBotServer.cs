#pragma warning disable XS0002, XS0003
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Xiansi.Guard.Tests.Qq;

public sealed record RecordedOneBotAction(string Action, string? Echo, string ParamsJson);

/// <summary>
/// 模拟 OneBot 11 正向 WebSocket 服务端（仅监听 127.0.0.1 随机端口）：
/// - 校验 Authorization: Bearer &lt;token&gt;；
/// - 可推送任意帧（含畸形帧、超大帧、离线信号、好友申请）；
/// - 可响应 get_login_info / send_private_msg / send_group_msg / get_friend_msg_history / get_group_msg_history / set_friend_add_request；
/// - 可配置任意接口返回不支持（1404）、风控错误、延迟或拒绝连接；
/// - 记录所有收到的请求供测试断言。
/// </summary>
public sealed class FakeOneBotServer : IAsyncDisposable, IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly object _wsLock = new();

    private WebSocket? _clientWs;
    private long _msgIdSeq = 1000;
    private bool _disposed;

    public FakeOneBotServer(string? expectedToken = null, long loginUserId = 10000)
    {
        ExpectedToken = expectedToken;
        LoginUserId = loginUserId;
        Port = PickFreeLoopbackPort();
        WsUrl = $"ws://127.0.0.1:{Port}/";
        _listener.Prefixes.Add($"http://127.0.0.1:{Port}/");
        _listener.Start();
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }
    public string WsUrl { get; }
    public string? ExpectedToken { get; set; }
    public long LoginUserId { get; set; }
    public string LoginNickname { get; set; } = "XiansiBot";
    public bool RejectAllConnections { get; set; }
    public TimeSpan ActionDelay { get; set; } = TimeSpan.Zero;
    public int ConnectionAttempts => Volatile.Read(ref _connectionAttempts);
    private int _connectionAttempts;

    public ConcurrentDictionary<string, Func<JsonElement, JsonObject>> ActionHandlers { get; } = new(StringComparer.Ordinal);
    public ConcurrentQueue<RecordedOneBotAction> RecordedActions { get; } = new();

    public void ConfigureUnsupported(string action)
    {
        ActionHandlers[action] = _ => new JsonObject
        {
            ["status"] = "failed",
            ["retcode"] = 1404,
            ["wording"] = "action not supported",
        };
    }

    public void ConfigureError(string action, int retcode, string wording)
    {
        ActionHandlers[action] = _ => new JsonObject
        {
            ["status"] = "failed",
            ["retcode"] = retcode,
            ["wording"] = wording,
        };
    }

    public void ConfigureHistory(string action, JsonArray messages)
    {
        ActionHandlers[action] = _ => new JsonObject
        {
            ["status"] = "ok",
            ["retcode"] = 0,
            ["data"] = new JsonObject
            {
                ["messages"] = messages.DeepClone(),
            },
        };
    }

    public async Task PushTextAsync(string text, CancellationToken ct = default)
    {
        await PushBytesAsync(Encoding.UTF8.GetBytes(text), ct).ConfigureAwait(false);
    }

    public async Task PushBytesAsync(byte[] bytes, CancellationToken ct = default)
    {
        WebSocket? ws;
        lock (_wsLock)
        {
            ws = _clientWs;
        }

        if (ws == null || ws.State != WebSocketState.Open)
        {
            throw new InvalidOperationException("No connected OneBot client");
        }

        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public async Task ForceCloseClientAsync()
    {
        WebSocket? ws;
        lock (_wsLock)
        {
            ws = _clientWs;
            _clientWs = null;
        }

        if (ws != null)
        {
            try { await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "server_close", CancellationToken.None).ConfigureAwait(false); } catch { }
            try { ws.Abort(); } catch { }
            ws.Dispose();
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await _listener.GetContextAsync().ConfigureAwait(false);
            }
            catch
            {
                return;
            }

            Interlocked.Increment(ref _connectionAttempts);

            if (RejectAllConnections)
            {
                ctx.Response.StatusCode = 503;
                ctx.Response.Close();
                continue;
            }

            if (!string.IsNullOrEmpty(ExpectedToken))
            {
                var auth = ctx.Request.Headers["Authorization"];
                if (!string.Equals(auth, "Bearer " + ExpectedToken, StringComparison.Ordinal))
                {
                    ctx.Response.StatusCode = 401;
                    ctx.Response.Close();
                    continue;
                }
            }

            if (!ctx.Request.IsWebSocketRequest)
            {
                ctx.Response.StatusCode = 400;
                ctx.Response.Close();
                continue;
            }

            var wsCtx = await ctx.AcceptWebSocketAsync(null).ConfigureAwait(false);
            var ws = wsCtx.WebSocket;
            lock (_wsLock)
            {
                _clientWs = ws;
            }

            _ = Task.Run(() => HandleClientAsync(ws), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(WebSocket ws)
    {
        var buf = new byte[32 * 1024];
        using var ms = new MemoryStream();
        try
        {
            while (!_cts.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                ms.SetLength(0);
                WebSocketReceiveResult res;
                do
                {
                    res = await ws.ReceiveAsync(buf, _cts.Token).ConfigureAwait(false);
                    if (res.MessageType == WebSocketMessageType.Close)
                    {
                        return;
                    }

                    ms.Write(buf, 0, res.Count);
                }
                while (!res.EndOfMessage);

                if (ms.Length == 0)
                {
                    continue;
                }

                await HandleActionFrameAsync(ws, ms.ToArray()).ConfigureAwait(false);
            }
        }
        catch
        {
        }
        finally
        {
            lock (_wsLock)
            {
                if (ReferenceEquals(_clientWs, ws))
                {
                    _clientWs = null;
                }
            }

            try { ws.Dispose(); } catch { }
        }
    }

    private async Task HandleActionFrameAsync(WebSocket ws, byte[] bytes)
    {
        using var doc = JsonDocument.Parse(bytes);
        var root = doc.RootElement;
        var action = root.TryGetProperty("action", out var aEl) ? aEl.GetString() ?? "" : "";
        var echo = root.TryGetProperty("echo", out var eEl) ? eEl.GetString() : null;
        var paramsEl = root.TryGetProperty("params", out var pEl) ? pEl : default;
        RecordedActions.Enqueue(new RecordedOneBotAction(action, echo, paramsEl.ValueKind == JsonValueKind.Undefined ? "{}" : paramsEl.GetRawText()));

        if (ActionDelay > TimeSpan.Zero)
        {
            await Task.Delay(ActionDelay, _cts.Token).ConfigureAwait(false);
        }

        JsonObject resp;
        if (ActionHandlers.TryGetValue(action, out var custom))
        {
            resp = custom(paramsEl);
        }
        else
        {
            resp = DefaultResponse(action);
        }

        if (echo != null)
        {
            resp["echo"] = echo;
        }

        var outBytes = Encoding.UTF8.GetBytes(resp.ToJsonString());
        await _sendLock.WaitAsync(_cts.Token).ConfigureAwait(false);
        try
        {
            if (ws.State == WebSocketState.Open)
            {
                await ws.SendAsync(outBytes, WebSocketMessageType.Text, endOfMessage: true, _cts.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private JsonObject DefaultResponse(string action) => action switch
    {
        "get_login_info" => new JsonObject
        {
            ["status"] = "ok",
            ["retcode"] = 0,
            ["data"] = new JsonObject
            {
                ["user_id"] = LoginUserId,
                ["nickname"] = LoginNickname,
            },
        },
        "send_private_msg" or "send_group_msg" => new JsonObject
        {
            ["status"] = "ok",
            ["retcode"] = 0,
            ["data"] = new JsonObject
            {
                ["message_id"] = Interlocked.Increment(ref _msgIdSeq),
            },
        },
        "get_friend_msg_history" or "get_group_msg_history" => new JsonObject
        {
            ["status"] = "ok",
            ["retcode"] = 0,
            ["data"] = new JsonObject
            {
                ["messages"] = new JsonArray(),
            },
        },
        "set_friend_add_request" => new JsonObject
        {
            ["status"] = "ok",
            ["retcode"] = 0,
            ["data"] = new JsonObject(),
        },
        _ => new JsonObject
        {
            ["status"] = "failed",
            ["retcode"] = 1404,
            ["wording"] = "unknown action",
        },
    };

    private static int PickFreeLoopbackPort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await _cts.CancelAsync().ConfigureAwait(false);
        try { _listener.Stop(); } catch { }
        try { _listener.Close(); } catch { }
        await ForceCloseClientAsync().ConfigureAwait(false);
        try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
        _sendLock.Dispose();
        _cts.Dispose();
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
}
