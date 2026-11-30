using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Xiansi.Guard.Channels;

/// <summary>
/// 管道上的握手：对端在发任何协议数据之前，先发一行 <c>XIANSI/1 &lt;令牌&gt;\n</c>（审批管道用同样格式）。
/// 令牌由 Supervisor 生成，经继承的标准输入只交给 Guard 和对应的进程；只在内存里，不落盘。
/// 令牌只是第二道：第一道是对端 PID 必须等于登记的进程。
/// </summary>
public static class Handshake
{
    public const string Prefix = "XIANSI/1 ";
    public const int MaxLine = 256;

    public static async Task<string?> ReadLineAsync(Stream s, TimeSpan timeout, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var buf = new byte[MaxLine];
        var n = 0;
        var one = new byte[1];
        try
        {
            while (n < MaxLine)
            {
                // 逐字节读，保证不会多读走后面的协议数据
                var r = await s.ReadAsync(one, cts.Token).ConfigureAwait(false);
                if (r == 0)
                {
                    return null;
                }

                if (one[0] == (byte)'\n')
                {
                    return Encoding.UTF8.GetString(buf, 0, n).TrimEnd('\r');
                }

                buf[n++] = one[0];
            }
        }
        catch (OperationCanceledException)
        {
            return null;
        }

        return null;
    }

    public static bool TokenOk(string? line, byte[] expected)
    {
        if (line == null || !line.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var got = Encoding.UTF8.GetBytes(line[Prefix.Length..]);
        return CryptographicOperations.FixedTimeEquals(got, expected);
    }

    public static byte[] Line(string token) => Encoding.UTF8.GetBytes(Prefix + token + "\n");
}

/// <summary>
/// 入站限长：一行（一条 JSON-RPC 消息）超过上限就断开，防止超长参数把 Guard 拖垮。
/// </summary>
public sealed class InboundLimitStream(Stream inner, int maxLine) : Stream
{
    private int _sinceNewline;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => Account(buffer.AsSpan(offset, inner.Read(buffer, offset, count)));

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var n = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        return Account(buffer.Span[..n]);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    private int Account(ReadOnlySpan<byte> data)
    {
        foreach (var b in data)
        {
            _sinceNewline = b == (byte)'\n' ? 0 : _sinceNewline + 1;
            if (_sinceNewline > maxLine)
            {
                throw new IOException("inbound message too long");
            }
        }

        return data.Length;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>
/// 出站过滤：Guard 永远不向大脑发起 sampling、elicitation、roots 请求（关闭这两项能力的第二道保险）。
/// 每条出站消息按行解析，发现这些方法就断开连接，绝不发出。
/// </summary>
public sealed class OutboundGuardStream(Stream inner, Action<string> onBlocked) : Stream
{
    public static readonly HashSet<string> ForbiddenMethods = new(StringComparer.Ordinal)
    {
        "sampling/createMessage",
        "elicitation/create",
        "roots/list",
    };

    private readonly MemoryStream _line = new();

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count) => WriteCore(buffer.AsMemory(offset, count), async: false).GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        new(WriteCore(buffer, async: true, cancellationToken));

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteCore(buffer.AsMemory(offset, count), async: true, cancellationToken);

    private async Task WriteCore(ReadOnlyMemory<byte> data, bool async, CancellationToken ct = default)
    {
        var start = 0;
        var span = data;
        for (var i = 0; i < span.Length; i++)
        {
            if (span.Span[i] != (byte)'\n')
            {
                continue;
            }

            _line.Write(span.Span[start..(i + 1)]);
            start = i + 1;
            var msg = _line.ToArray();
            _line.SetLength(0);
            Inspect(msg);
            if (async)
            {
                await inner.WriteAsync(msg, ct).ConfigureAwait(false);
            }
            else
            {
                inner.Write(msg);
            }
        }

        if (start < span.Length)
        {
            _line.Write(span.Span[start..]);
        }
    }

    private void Inspect(byte[] msg)
    {
        try
        {
            using var doc = JsonDocument.Parse(msg);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("method", out var m)
                && m.ValueKind == JsonValueKind.String
                && ForbiddenMethods.Contains(m.GetString()!))
            {
                onBlocked(m.GetString()!);
                throw new IOException("guard refuses to send " + m.GetString());
            }
        }
        catch (JsonException)
        {
            // 不是 JSON 的出站数据不应出现：同样拒绝
            onBlocked("non-json");
            throw new IOException("non-json outbound message");
        }
    }

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
