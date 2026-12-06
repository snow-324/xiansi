using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json.Nodes;

namespace Xiansi.Common.Pipes;

/// <summary>
/// 审批管道客户端（ADR-010 第 5 节）：连接 → <b>核对服务端 PID 就是 Supervisor 拉起的 Guard</b> → 写握手行 → 帧：
/// 4 字节小端长度 + UTF-8 JSON；请求 <c>{"id":数字,"method":字符串,"params":对象}</c>，响应 <c>{"id":…,"result":…}</c>。
/// Shell 用它；令牌只在内存里。
/// </summary>
public sealed class ApprovalPipeClient : IAsyncDisposable
{
    public const int MaxFrame = 1024 * 1024;

    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private long _nextId;
    private volatile bool _streamDesynced;

    private ApprovalPipeClient(NamedPipeClientStream pipe) => _pipe = pipe;

    public bool IsDesynced => _streamDesynced;

    public bool IsConnected => !_streamDesynced && _pipe.IsConnected;

    public static async Task<ApprovalPipeClient> ConnectAsync(string pipeName, int guardPid, string token, TimeSpan timeout, CancellationToken ct)
    {
        var pipe = await PipeServerVerifier.ConnectVerifiedAsync(pipeName, guardPid, timeout, ct).ConfigureAwait(false);
        try
        {
            await pipe.WriteAsync(Encoding.UTF8.GetBytes("XIANSI/1 " + token + "\n"), ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);
            return new ApprovalPipeClient(pipe);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>调用一个审批方法，返回 <c>result</c> 对象（例如 <c>{"ok":true,…}</c>）。连接被 Guard 断开时抛 <see cref="IOException"/>。</summary>
    public async Task<JsonObject> CallAsync(string method, JsonObject? args, CancellationToken ct)
    {
        // 在拿锁排队阶段被取消不会触碰底层管道流，绝不把正在正常执行的慢请求标记为失步。
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        var touchedPipe = false;
        try
        {
            if (_streamDesynced)
            {
                throw new IOException("approval pipe stream desynced");
            }

            var id = ++_nextId;
            var req = new JsonObject { ["id"] = id, ["method"] = method };
            if (args != null)
            {
                req["params"] = args.DeepClone();
            }

            var body = Encoding.UTF8.GetBytes(req.ToJsonString());
            var len = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(len, body.Length);
            touchedPipe = true;
            await _pipe.WriteAsync(len, ct).ConfigureAwait(false);
            await _pipe.WriteAsync(body, ct).ConfigureAwait(false);
            await _pipe.FlushAsync(ct).ConfigureAwait(false);

            await ReadExactly(len, ct).ConfigureAwait(false);
            var n = BinaryPrimitives.ReadInt32LittleEndian(len);
            if (n <= 0 || n > MaxFrame)
            {
                _streamDesynced = true;
                throw new IOException("bad approval frame length from server");
            }

            var buf = new byte[n];
            await ReadExactly(buf, ct).ConfigureAwait(false);
            var reply = JsonNode.Parse(buf) as JsonObject ?? throw new IOException("approval reply is not an object");
            if (reply["id"]?.GetValue<long>() != id)
            {
                _streamDesynced = true;
                throw new IOException("approval reply id mismatch");
            }

            return reply["result"] as JsonObject ?? throw new IOException("approval reply has no result");
        }
        catch (OperationCanceledException) when (touchedPipe)
        {
            _streamDesynced = true;
            throw;
        }
        catch (IOException)
        {
            _streamDesynced = true;
            throw;
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task ReadExactly(byte[] buf, CancellationToken ct)
    {
        var read = 0;
        while (read < buf.Length)
        {
            var r = await _pipe.ReadAsync(buf.AsMemory(read), ct).ConfigureAwait(false);
            if (r == 0)
            {
                throw new IOException("approval pipe closed by server");
            }

            read += r;
        }
    }

    public ValueTask DisposeAsync() => _pipe.DisposeAsync();
}
