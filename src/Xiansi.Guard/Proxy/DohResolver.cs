using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;

namespace Xiansi.Guard.Proxy;

public sealed record DohResolutionResult(
    IReadOnlyList<IPAddress> Addresses,
    int MinTtlSeconds,
    string EndpointUsed,
    long ElapsedMs);

public sealed class UpstreamUnavailableException(string message, Exception? inner = null)
    : Exception(message, inner);

public interface IDohResolver
{
    Task<DohResolutionResult> ResolveAsync(string normalizedHost, CancellationToken ct);
}

/// <summary>
/// 纯 .NET 10 BCL 实现的独立 RFC 8484 DoH 解析器（绕过系统 DNS 与 Mihomo TUN fake-IP 198.18.0.0/15）。
/// 启用显式上游代理时经上游发 DoH 查 1.1.1.1；直连模式显式禁用系统代理查 223.5.5.5。
/// </summary>
public sealed class HttpDohResolver : IDohResolver, IDisposable
{
    private readonly Func<Uri?> _upstreamProxyProvider;
    private readonly Func<Uri?, Uri> _endpointResolver;
    private readonly Lock _clientGate = new();
    private Uri? _cachedUpstream;
    private HttpClient? _http;
    private bool _disposed;

    public HttpDohResolver(Func<Uri?> upstreamProxyProvider, Func<Uri?, Uri> endpointResolver)
    {
        _upstreamProxyProvider = upstreamProxyProvider;
        _endpointResolver = endpointResolver;
    }

    public async Task<DohResolutionResult> ResolveAsync(string normalizedHost, CancellationToken ct)
    {
        var upstream = _upstreamProxyProvider();
        var endpoint = _endpointResolver(upstream);
        var http = GetOrCreateClient(upstream);

        var sw = Stopwatch.StartNew();
        var aTask = QueryRecordAsync(http, endpoint, upstream, normalizedHost, qtype: 1, ct);
        var aaaaTask = QueryRecordAsync(http, endpoint, upstream, normalizedHost, qtype: 28, ct);

        List<IPAddress> addresses = [];
        int minTtl = int.MaxValue;
        Exception? primaryError = null;

        try
        {
            var (ips, ttl) = await aTask.ConfigureAwait(false);
            addresses.AddRange(ips);
            if (ttl > 0)
            {
                minTtl = Math.Min(minTtl, ttl);
            }
        }
        catch (UpstreamUnavailableException)
        {
            throw;
        }
        catch (Exception ex)
        {
            primaryError = ex;
        }

        try
        {
            var (ips, ttl) = await aaaaTask.ConfigureAwait(false);
            addresses.AddRange(ips);
            if (ttl > 0)
            {
                minTtl = Math.Min(minTtl, ttl);
            }
        }
        catch (UpstreamUnavailableException)
        {
            if (addresses.Count == 0)
            {
                throw;
            }
        }
        catch
        {
            // AAAA 失败时若已有 A 记录则继续
        }

        if (addresses.Count == 0 && primaryError is not null)
        {
            throw primaryError;
        }

        return new DohResolutionResult(
            addresses,
            minTtl == int.MaxValue ? 0 : minTtl,
            endpoint.ToString(),
            sw.ElapsedMilliseconds);
    }

    private HttpClient GetOrCreateClient(Uri? upstream)
    {
        lock (_clientGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_http is not null && Equals(_cachedUpstream, upstream))
            {
                return _http;
            }

            _http?.Dispose();
            var handler = new SocketsHttpHandler
            {
                UseProxy = upstream is not null,
                Proxy = upstream is not null ? new WebProxy(upstream) : null,
                ConnectTimeout = TimeSpan.FromSeconds(8),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                AutomaticDecompression = DecompressionMethods.None,
            };
            _http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(10),
            };
            _cachedUpstream = upstream;
            return _http;
        }
    }

    private static async Task<(List<IPAddress> Addresses, int MinTtl)> QueryRecordAsync(
        HttpClient http,
        Uri endpoint,
        Uri? upstreamProxy,
        string host,
        ushort qtype,
        CancellationToken ct)
    {
        var wireQuery = BuildDnsQueryPacket(host, qtype);
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new ByteArrayContent(wireQuery),
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

        HttpResponseMessage resp;
        try
        {
            resp = await http.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (upstreamProxy is not null && IsConnectivityFailure(ex))
        {
            throw new UpstreamUnavailableException($"Upstream proxy {upstreamProxy} unreachable during DoH query: {ex.Message}", ex);
        }

        using (resp)
        {
            if (!resp.IsSuccessStatusCode)
            {
                if (upstreamProxy is not null && (int)resp.StatusCode is 502 or 503 or 504)
                {
                    throw new UpstreamUnavailableException($"Upstream proxy returned HTTP {(int)resp.StatusCode} during DoH query.");
                }

                throw new InvalidOperationException($"DoH endpoint {endpoint} returned HTTP {(int)resp.StatusCode}.");
            }

            var bytes = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            return ParseDnsResponsePacket(bytes);
        }
    }

    private static bool IsConnectivityFailure(Exception ex) =>
        ex is HttpRequestException or SocketException or IOException or TaskCanceledException;

    public static byte[] BuildDnsQueryPacket(string host, ushort qtype)
    {
        using var ms = new MemoryStream(64);
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], 0x0100);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], 1);
        ms.Write(hdr);

        foreach (var label in host.Split('.'))
        {
            var lb = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }

        ms.WriteByte(0x00);

        Span<byte> tail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tail[0..2], qtype);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..4], 1);
        ms.Write(tail);
        return ms.ToArray();
    }

    public static (List<IPAddress> Addresses, int MinTtl) ParseDnsResponsePacket(ReadOnlySpan<byte> msg)
    {
        var result = new List<IPAddress>();
        int minTtl = int.MaxValue;
        if (msg.Length < 12)
        {
            return (result, 0);
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(msg[2..4]);
        var rcode = flags & 0x000F;
        if (rcode != 0)
        {
            return (result, 0);
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(msg[4..6]);
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(msg[6..8]);

        int offset = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TrySkipName(msg, ref offset) || offset + 4 > msg.Length)
            {
                return (result, 0);
            }

            offset += 4;
        }

        for (int i = 0; i < anCount; i++)
        {
            if (!TrySkipName(msg, ref offset) || offset + 10 > msg.Length)
            {
                break;
            }

            var rrType = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(offset, 2));
            var rrClass = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(offset + 2, 2));
            var ttl = (int)Math.Min(int.MaxValue, BinaryPrimitives.ReadUInt32BigEndian(msg.Slice(offset + 4, 4)));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(offset + 8, 2));
            offset += 10;
            if (offset + rdLen > msg.Length)
            {
                break;
            }

            if (rrClass == 1)
            {
                if (rrType == 1 && rdLen == 4)
                {
                    result.Add(new IPAddress(msg.Slice(offset, 4)));
                    minTtl = Math.Min(minTtl, ttl);
                }
                else if (rrType == 28 && rdLen == 16)
                {
                    result.Add(new IPAddress(msg.Slice(offset, 16)));
                    minTtl = Math.Min(minTtl, ttl);
                }
            }

            offset += rdLen;
        }

        return (result, minTtl == int.MaxValue ? 0 : minTtl);
    }

    private static bool TrySkipName(ReadOnlySpan<byte> msg, ref int offset)
    {
        int safety = 0;
        while (offset < msg.Length && safety++ < 128)
        {
            byte len = msg[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 2 > msg.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            offset += 1 + len;
        }

        return false;
    }

    public void Dispose()
    {
        lock (_clientGate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _http?.Dispose();
            _http = null;
        }
    }
}

/// <summary>可编程模拟解析器（供单测与 DNS 重绑定对抗测试注入）。</summary>
public sealed class ProgrammableMockDohResolver : IDohResolver
{
    private readonly ConcurrentDictionary<string, Queue<IReadOnlyList<IPAddress>>> _scripted = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, int> _callCounts = new(StringComparer.OrdinalIgnoreCase);

    public bool FailWithUpstreamUnavailable { get; set; }

    public void Enqueue(string host, params IPAddress[] ips)
    {
        var key = host.Trim().TrimEnd('.').ToLowerInvariant();
        var q = _scripted.GetOrAdd(key, _ => new Queue<IReadOnlyList<IPAddress>>());
        lock (q)
        {
            q.Enqueue(ips);
        }
    }

    public int GetCallCount(string host)
    {
        var key = host.Trim().TrimEnd('.').ToLowerInvariant();
        return _callCounts.GetValueOrDefault(key, 0);
    }

    public Task<DohResolutionResult> ResolveAsync(string normalizedHost, CancellationToken ct)
    {
        _callCounts.AddOrUpdate(normalizedHost, 1, (_, c) => c + 1);
        if (FailWithUpstreamUnavailable)
        {
            throw new UpstreamUnavailableException("mock upstream unavailable");
        }

        if (_scripted.TryGetValue(normalizedHost, out var q))
        {
            lock (q)
            {
                if (q.Count > 0)
                {
                    var ips = q.Count > 1 ? q.Dequeue() : q.Peek();
                    return Task.FromResult(new DohResolutionResult(ips, 1, "mock://doh", 0));
                }
            }
        }

        return Task.FromResult(new DohResolutionResult([], 0, "mock://doh", 0));
    }
}
