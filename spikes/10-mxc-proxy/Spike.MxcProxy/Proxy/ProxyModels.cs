using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Spike.MxcProxy.Proxy;

public enum ProxyPolicyMode
{
    /// <summary>白名单档（用于 P4 与平台浏览器）。</summary>
    Allowlist,

    /// <summary>黑名单档（自由区与探索浏览器默认，强 SSRF/端口/SNI 校验）。</summary>
    Blocklist,
}

public sealed class ProxyAuditEntry
{
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string RunId { get; init; }
    public required string Method { get; init; }
    public required string RawTarget { get; init; }
    public string NormalizedHost { get; init; } = "";
    public int Port { get; init; }
    public required string Decision { get; init; }
    public int StatusCode { get; init; }
    public required string Reason { get; init; }
    public string? ResolvedIp { get; init; }
    public string? SniHost { get; init; }
    public long ElapsedMs { get; init; }
    public bool UpstreamUsed { get; init; }
}

public sealed class ActiveProxyConnection : IDisposable
{
    private readonly List<IDisposable> _handles = [];
    private readonly Lock _gate = new();
    private bool _disposed;

    public long Id { get; }
    public CancellationTokenSource Cts { get; }

    public ActiveProxyConnection(long id, CancellationToken sessionToken)
    {
        Id = id;
        Cts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
    }

    public void RegisterHandle(IDisposable handle)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                try { handle.Dispose(); } catch { }
                return;
            }
            _handles.Add(handle);
        }
    }

    public void ForceAbort()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            try { Cts.Cancel(); } catch { }
            foreach (var h in _handles)
            {
                try
                {
                    if (h is TcpClient tc)
                    {
                        try { tc.Client.LingerState = new LingerOption(true, 0); } catch { }
                        tc.Close();
                    }
                    else if (h is Socket s)
                    {
                        try { s.LingerState = new LingerOption(true, 0); } catch { }
                        s.Close(0);
                    }
                    h.Dispose();
                }
                catch { }
            }
            _handles.Clear();
        }
    }

    public void Dispose()
    {
        ForceAbort();
        Cts.Dispose();
    }
}

public sealed class ProxySession : IDisposable
{
    private int _revoked;
    private readonly ConcurrentDictionary<long, ActiveProxyConnection> _active = new();

    public string RunId { get; }
    public string Username { get; }
    public string Password { get; }
    public ProxyPolicyMode Mode { get; }
    public HashSet<string> AllowedDomains { get; }
    public HashSet<string> BlockedDomains { get; }
    public HashSet<int> AllowedPorts { get; }
    public CancellationTokenSource SessionCts { get; } = new();

    public bool IsRevoked => Volatile.Read(ref _revoked) != 0;
    public int ActiveConnectionCount => _active.Count;

    public ProxySession(
        string runId,
        ProxyPolicyMode mode,
        IEnumerable<string>? allowedDomains = null,
        IEnumerable<string>? blockedDomains = null,
        IEnumerable<int>? allowedPorts = null)
    {
        RunId = runId;
        Username = $"xiansi-{runId}";
        Password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        Mode = mode;
        AllowedDomains = new HashSet<string>(
            (allowedDomains ?? []).Select(d => d.Trim().TrimEnd('.').ToLowerInvariant()),
            StringComparer.Ordinal);
        BlockedDomains = new HashSet<string>(
            (blockedDomains ?? []).Select(d => d.Trim().TrimEnd('.').ToLowerInvariant()),
            StringComparer.Ordinal);
        AllowedPorts = new HashSet<int>(allowedPorts ?? [80, 443]);
    }

    public string BuildProxyUrl(int listenPort) =>
        $"http://{Username}:{Password}@127.0.0.1:{listenPort}";

    internal bool TryAddConnection(ActiveProxyConnection conn, int maxConcurrent)
    {
        if (IsRevoked) return false;
        if (_active.Count >= maxConcurrent) return false;
        return _active.TryAdd(conn.Id, conn);
    }

    internal void RemoveConnection(long id) => _active.TryRemove(id, out _);

    /// <summary>吊销令牌并立即强制关闭所有该令牌的活跃套接字。</summary>
    public int Revoke()
    {
        Interlocked.Exchange(ref _revoked, 1);
        try { SessionCts.Cancel(); } catch { }
        var aborted = 0;
        foreach (var kv in _active.ToArray())
        {
            if (_active.TryRemove(kv.Key, out var conn))
            {
                conn.ForceAbort();
                aborted++;
            }
        }
        return aborted;
    }

    public void Dispose()
    {
        Revoke();
        SessionCts.Dispose();
    }
}

public sealed class GuardProxyOptions
{
    /// <summary>可选上游代理（如 http://127.0.0.1:7897）；null 表示直连模式。</summary>
    public Uri? UpstreamProxy { get; init; }

    /// <summary>DoH 端点；未指定时上游模式默认 https://1.1.1.1/dns-query，直连模式默认 https://223.5.5.5/dns-query。</summary>
    public Uri? DohEndpoint { get; init; }

    /// <summary>可选可编程模拟解析器（供 P7 DNS 重绑定测试注入）。</summary>
    public IDohResolver? CustomResolver { get; init; }

    public int MaxConcurrentConnectionsPerSession { get; init; } = 32;
    public TimeSpan HeaderReadTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ClientHelloTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public int MaxTlsRecordBytes { get; init; } = 16 * 1024;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>每次即将对外（或向上游）发起实际建连时的观测回调，供 P4/P6/P7 断言 Pin-on-Connect 与零非法外联。</summary>
    public Action<string, int>? OnUpstreamConnectAttempt { get; init; }

    public Uri EffectiveDohEndpoint =>
        DohEndpoint ?? (UpstreamProxy is not null
            ? new Uri("https://1.1.1.1/dns-query")
            : new Uri("https://223.5.5.5/dns-query"));
}
