using System.Text;

namespace Xiansi.Common.Protocol;

public enum LineKind
{
    Line,
    /// <summary>这一行超过了上限：已丢弃到下一个换行符。</summary>
    TooLong,
    Eof,
}

public readonly record struct LineResult(LineKind Kind, string Text, int DiscardedBytes);

/// <summary>
/// 限长的按行读取：一行最多 <c>maxBytes</c> 字节，超长的整行丢弃并报告（不会因为恶意的超长行耗尽内存）。
/// 不使用 StreamReader，因此不会多读后面的数据（标准输入第一行之后的协议数据由同一个读取器继续读）。
/// </summary>
public sealed class BoundedLineReader
{
    private readonly Stream _s;
    private readonly int _max;
    private readonly byte[] _buf = new byte[4096];
    private int _pos;
    private int _len;

    public BoundedLineReader(Stream s, int maxBytes)
    {
        _s = s;
        _max = maxBytes;
    }

    public async Task<LineResult> ReadAsync(CancellationToken ct = default)
    {
        var line = new MemoryStream();
        var discarded = 0;
        var tooLong = false;
        while (true)
        {
            if (_pos >= _len)
            {
                _len = await _s.ReadAsync(_buf, ct).ConfigureAwait(false);
                _pos = 0;
                if (_len == 0)
                {
                    // EOF：没有换行符结尾的残余数据不算完整的一行
                    return line.Length > 0 || tooLong ? new LineResult(LineKind.Eof, string.Empty, discarded) : new LineResult(LineKind.Eof, string.Empty, 0);
                }
            }

            var span = _buf.AsSpan(_pos, _len - _pos);
            var nl = span.IndexOf((byte)'\n');
            var take = nl < 0 ? span.Length : nl;
            if (!tooLong)
            {
                // 多留 1 字节给行尾的 \r（Windows 的 WriteLine 写 \r\n）；去掉 \r 之后再做精确的上限判断
                if (line.Length + take > _max + 1)
                {
                    tooLong = true;
                    discarded = (int)line.Length + take;
                    line.SetLength(0);
                }
                else
                {
                    line.Write(span[..take]);
                }
            }
            else
            {
                discarded = (int)Math.Min(int.MaxValue, (long)discarded + take);
            }

            _pos += take + (nl < 0 ? 0 : 1);
            if (nl >= 0)
            {
                if (tooLong)
                {
                    return new LineResult(LineKind.TooLong, string.Empty, discarded);
                }

                var bytes = line.GetBuffer().AsSpan(0, (int)line.Length);
                if (bytes.Length > 0 && bytes[^1] == (byte)'\r')
                {
                    bytes = bytes[..^1];
                }

                if (bytes.Length > _max)
                {
                    return new LineResult(LineKind.TooLong, string.Empty, bytes.Length);
                }

                return new LineResult(LineKind.Line, Encoding.UTF8.GetString(bytes), 0);
            }
        }
    }
}
