using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Xiansi.Guard.Policy.Proxy;

namespace Xiansi.Guard.Proxy;

/// <summary>出站代理审计条目。</summary>
public sealed class ProxyAuditEntry
{
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string RunId { get; init; }
    public required ProxyClientProfile Profile { get; init; }
    public required string Method { get; init; }
    public required string RawTarget { get; init; }
    public string NormalizedHost { get; init; } = string.Empty;
    public int Port { get; init; }
    public required string Decision { get; init; }
    public int StatusCode { get; init; }
    public required string Reason { get; init; }
    public string? ResolvedIp { get; init; }
    public string? SniHost { get; init; }
    public long ElapsedMs { get; init; }
    public bool UpstreamUsed { get; init; }
}

/// <summary>供第二轮双浏览器（M6-3）与自由区沙箱（M6-1）共同复用的 Guard 出站代理会话宿主契约。</summary>
public interface IProxySessionHost
{
    int ListenPort { get; }
    int ActiveSessionCount { get; }
    ProxySession CreateSession(string runId, ProxyClientProfile profile, ProxyRulesConfig? rulesOverride = null);
    int RevokeSession(string runId);
    int RevokeAllSessions(string reason);
}

/// <summary>出站上游连接抽象：生产使用真实 TCP Pin-on-Connect，测试可注入进程内确定性模拟上游（遵守 XS0003）。</summary>
public interface IProxyUpstreamConnector
{
    Task<ConnectedUpstream?> ConnectAsync(
        IPAddress verifiedIp,
        int port,
        Uri? upstreamProxy,
        ActiveProxyConnection activeConn,
        CancellationToken ct);
}

public sealed class ConnectedUpstream(Stream stream, IDisposable owner) : IDisposable
{
    public Stream Stream { get; } = stream;

    public void Dispose()
    {
        try { Stream.Dispose(); } catch { }
        try { owner.Dispose(); } catch { }
    }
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
            if (_disposed)
            {
                return;
            }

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
                catch
                {
                }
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

/// <summary>单次运行签发的 128-bit 高熵出站代理会话，支持按会话或全局急停在 ≤200ms 内吊销并强断全部活跃连接。</summary>
public sealed class ProxySession : IDisposable
{
    private int _revoked;
    private readonly ConcurrentDictionary<long, ActiveProxyConnection> _active = new();

    public string RunId { get; }
    public ProxyClientProfile Profile { get; }
    public string Username { get; }
    public string Password { get; }
    public ProxyRulesConfig Rules { get; }
    public CancellationTokenSource SessionCts { get; } = new();

    public bool IsRevoked => Volatile.Read(ref _revoked) != 0;
    public int ActiveConnectionCount => _active.Count;

    public ProxySession(string runId, ProxyClientProfile profile, ProxyRulesConfig rules)
    {
        RunId = runId;
        Profile = profile;
        Username = $"xiansi-{runId}";
        Password = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        Rules = rules;
    }

    public string BuildProxyUrl(int listenPort) =>
        $"http://{Username}:{Password}@127.0.0.1:{listenPort}";

    internal bool TryAddConnection(ActiveProxyConnection conn, int maxConcurrent)
    {
        if (IsRevoked || _active.Count >= maxConcurrent)
        {
            return false;
        }

        return _active.TryAdd(conn.Id, conn);
    }

    internal void RemoveConnection(long id) => _active.TryRemove(id, out _);

    /// <summary>吊销令牌并立即强制关闭该会话下所有活跃连接。</summary>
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
    /// <summary>动态解析显式上游代理（如 http://127.0.0.1:7897）；返回 null 表示直连模式。</summary>
    public Func<Uri?>? UpstreamProxyProvider { get; init; }

    /// <summary>可选 DoH 端点；未指定时上游模式默认 https://1.1.1.1/dns-query，直连模式默认 https://223.5.5.5/dns-query。</summary>
    public Uri? DohEndpoint { get; init; }

    /// <summary>可选可编程模拟解析器（供 DNS 重绑定等测试注入）。</summary>
    public IDohResolver? CustomResolver { get; init; }

    /// <summary>可选上游连接器（默认走真实 TCP Pin-on-Connect；测试可注入进程内假上游）。</summary>
    public IProxyUpstreamConnector? UpstreamConnector { get; init; }

    /// <summary>每次即将对外（或向上游）发起实际建连时的观测回调，供测试断言 Pin-on-Connect 与零非法外联。</summary>
    public Action<string, int>? OnUpstreamConnectAttempt { get; init; }

    /// <summary>代理审计写入回调（对接 GuardEngine.AuditLog）。</summary>
    public Action<ProxyAuditEntry>? OnAudit { get; init; }

    public int MaxConcurrentConnectionsPerSession { get; init; } = 32;
    public TimeSpan HeaderReadTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ClientHelloTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public int MaxTlsRecordBytes { get; init; } = 16 * 1024;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    public Uri ResolveDohEndpoint(Uri? upstreamProxy) =>
        DohEndpoint ?? (upstreamProxy is not null
            ? new Uri("https://1.1.1.1/dns-query")
            : new Uri("https://223.5.5.5/dns-query"));
}
