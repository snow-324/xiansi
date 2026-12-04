using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Xiansi.Guard.Policy.Proxy;

namespace Xiansi.Guard.Proxy;

/// <summary>
/// Guard 内置受控出站代理引擎（总方案第 12.7 节 / 第 58 条，路径 A）。
/// 全仓唯一允许监听 TCP 的类型（xiansi.globalconfig 白名单），严格只绑 IPAddress.Loopback (127.0.0.1) 随机端口。
/// </summary>
public sealed class GuardOutboundProxy : IProxySessionHost, IAsyncDisposable, IDisposable
{
    private readonly GuardProxyOptions _options;
    private readonly Func<ProxyRulesConfig> _rulesProvider;
    private readonly IDohResolver _resolver;
    private readonly bool _ownsResolver;
    private readonly IProxyUpstreamConnector _connector;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<string, ProxySession> _sessionsByUser = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ProxySession> _sessionsByRunId = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<ProxyAuditEntry> _auditLog = new();
    private readonly Task _acceptLoopTask;
    private long _nextConnId;
    private int _disposed;

    public int ListenPort { get; }
    public int ActiveSessionCount => _sessionsByRunId.Count(kv => !kv.Value.IsRevoked);
    public Uri? CurrentUpstreamProxy => _options.UpstreamProxyProvider?.Invoke();

    public GuardOutboundProxy(GuardProxyOptions? options = null, Func<ProxyRulesConfig>? rulesProvider = null)
    {
        _options = options ?? new GuardProxyOptions();
        _rulesProvider = rulesProvider ?? (() => ProxyRulesConfig.Default);

        if (_options.CustomResolver is not null)
        {
            _resolver = _options.CustomResolver;
            _ownsResolver = false;
        }
        else
        {
            _resolver = new HttpDohResolver(
                () => _options.UpstreamProxyProvider?.Invoke(),
                _options.ResolveDohEndpoint);
            _ownsResolver = true;
        }

        _connector = _options.UpstreamConnector ?? new TcpPinnedUpstreamConnector(_options.ConnectTimeout);

        // 严格只绑 127.0.0.1 随机端口，绝不绑 0.0.0.0（防 Windows 防火墙 UAC，符合 XS0002 / XS0003）
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        ListenPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoopTask = Task.Run(AcceptLoopAsync);
    }

    public ProxySession CreateSession(string runId, ProxyClientProfile profile, ProxyRulesConfig? rulesOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runId);
        var rules = rulesOverride ?? _rulesProvider();
        var session = new ProxySession(runId, profile, rules);
        _sessionsByUser[session.Username] = session;
        _sessionsByRunId[session.RunId] = session;
        return session;
    }

    public int RevokeSession(string runId)
    {
        if (_sessionsByRunId.TryGetValue(runId, out var session))
        {
            return session.Revoke();
        }

        return 0;
    }

    /// <summary>吊销全部活跃代理会话并立即强断活跃连接（急停 / 游戏让路联动，目标 ≤ 200 ms）。</summary>
    public int RevokeAllSessions(string reason)
    {
        var totalAborted = 0;
        foreach (var kv in _sessionsByRunId.ToArray())
        {
            totalAborted += kv.Value.Revoke();
        }

        RecordAudit(new ProxyAuditEntry
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            RunId = "all",
            Profile = ProxyClientProfile.Sandbox,
            Method = "REVOKE_ALL",
            RawTarget = "*",
            Decision = "REVOKED",
            StatusCode = 0,
            Reason = $"{reason}:aborted={totalAborted}",
            ElapsedMs = 0,
            UpstreamUsed = CurrentUpstreamProxy is not null,
        });
        return totalAborted;
    }

    public IReadOnlyList<ProxyAuditEntry> GetAuditSnapshot() => _auditLog.ToArray();

    private void RecordAudit(ProxyAuditEntry entry)
    {
        _auditLog.Enqueue(entry);
        while (_auditLog.Count > 2048 && _auditLog.TryDequeue(out _))
        {
        }

        try
        {
            _options.OnAudit?.Invoke(entry);
        }
        catch
        {
        }
    }

    private async Task AcceptLoopAsync()
    {
        var ct = _shutdownCts.Token;
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                continue;
            }

            _ = Task.Run(() => HandleClientAsync(client), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        var sw = Stopwatch.StartNew();
        client.NoDelay = true;
        var method = "?";
        var rawTarget = "?";
        var normalizedHost = string.Empty;
        int port = 0;
        var runId = "unauthenticated";
        var profile = ProxyClientProfile.Sandbox;
        string? resolvedIpStr = null;
        string? sniHost = null;
        var upstreamProxy = CurrentUpstreamProxy;
        ProxySession? session = null;
        ActiveProxyConnection? activeConn = null;

        try
        {
            using (client)
            {
                await using var clientStream = client.GetStream();

                using var headerCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token);
                headerCts.CancelAfter(_options.HeaderReadTimeout);

                var head = await ReadHttpRequestHeadAsync(clientStream, 16 * 1024, headerCts.Token).ConfigureAwait(false);
                if (head is null)
                {
                    return;
                }

                method = head.Method;
                rawTarget = head.Target;

                if (!TryAuthenticate(head.Headers, out session, out var authReason))
                {
                    await WriteHttpErrorAsync(clientStream, 407, "Proxy Authentication Required",
                        "Proxy-Authenticate: Basic realm=\"XiansiGuard\"\r\n", _shutdownCts.Token).ConfigureAwait(false);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = session?.RunId ?? runId,
                        Profile = session?.Profile ?? profile,
                        Method = method,
                        RawTarget = rawTarget,
                        Decision = "DENY",
                        StatusCode = 407,
                        Reason = authReason,
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });
                    return;
                }

                runId = session!.RunId;
                profile = session.Profile;

                var connId = Interlocked.Increment(ref _nextConnId);
                activeConn = new ActiveProxyConnection(connId, session.SessionCts.Token);
                activeConn.RegisterHandle(client);
                if (!session.TryAddConnection(activeConn, _options.MaxConcurrentConnectionsPerSession))
                {
                    var revoked = session.IsRevoked;
                    await WriteHttpErrorAsync(
                        clientStream,
                        revoked ? 407 : 429,
                        revoked ? "Proxy Authentication Required" : "Too Many Requests",
                        revoked ? "Proxy-Authenticate: Basic realm=\"XiansiGuard\"\r\n" : string.Empty,
                        _shutdownCts.Token).ConfigureAwait(false);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Profile = profile,
                        Method = method,
                        RawTarget = rawTarget,
                        Decision = "DENY",
                        StatusCode = revoked ? 407 : 429,
                        Reason = revoked ? "token_revoked" : "max_concurrent_connections_exceeded",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });
                    return;
                }

                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token, activeConn.Cts.Token);
                var ct = linkedCts.Token;

                if (head.HasProtocolViolation)
                {
                    await DenyAsync(clientStream, 403, "invalid_http_control_chars", ct).ConfigureAwait(false);
                    return;
                }

                bool isConnect = string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase);
                string rawHost;
                string? originPath = null;

                if (isConnect)
                {
                    if (!TryParseAuthority(rawTarget, defaultPort: -1, out rawHost, out port))
                    {
                        await DenyAsync(clientStream, 403, "malformed_connect_target", ct).ConfigureAwait(false);
                        return;
                    }
                }
                else
                {
                    if (!TryParseAbsoluteHttpUri(rawTarget, out rawHost, out port, out originPath))
                    {
                        await DenyAsync(clientStream, 403, "malformed_http_proxy_uri", ct).ConfigureAwait(false);
                        return;
                    }

                    if (head.Headers.TryGetValue("host", out var hostHeaderValues) && hostHeaderValues.Count > 0)
                    {
                        if (hostHeaderValues.Count > 1)
                        {
                            await DenyAsync(clientStream, 403, "duplicate_host_header", ct).ConfigureAwait(false);
                            return;
                        }

                        if (!TryParseAuthority(hostHeaderValues[0], defaultPort: port, out var hdrHost, out var hdrPort) ||
                            !string.Equals(hdrHost.TrimEnd('.'), rawHost.TrimEnd('.'), StringComparison.OrdinalIgnoreCase) ||
                            hdrPort != port)
                        {
                            await DenyAsync(clientStream, 403, "host_header_mismatch", ct).ConfigureAwait(false);
                            return;
                        }
                    }
                }

                var decision = ProxyPolicy.EvaluateTarget(profile, rawHost, port, session.Rules);
                normalizedHost = decision.NormalizedHost;
                if (!decision.Allowed)
                {
                    await DenyAsync(clientStream, 403, decision.Code, ct).ConfigureAwait(false);
                    return;
                }

                DohResolutionResult dnsResult;
                try
                {
                    dnsResult = await _resolver.ResolveAsync(normalizedHost, ct).ConfigureAwait(false);
                }
                catch (UpstreamUnavailableException ex)
                {
                    await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", string.Empty, ct).ConfigureAwait(false);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Profile = profile,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ERROR",
                        StatusCode = 502,
                        Reason = $"upstream_unavailable:{ex.Message}",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });
                    return;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", string.Empty, ct).ConfigureAwait(false);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Profile = profile,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ERROR",
                        StatusCode = 502,
                        Reason = $"doh_failed:{ex.GetType().Name}",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });
                    return;
                }

                if (dnsResult.Addresses.Count == 0)
                {
                    await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", string.Empty, ct).ConfigureAwait(false);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Profile = profile,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ERROR",
                        StatusCode = 502,
                        Reason = "dns_no_records",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });
                    return;
                }

                foreach (var addr in dnsResult.Addresses)
                {
                    if (ProxyPolicy.IsForbiddenIp(addr, out var ipDenyReason))
                    {
                        await DenyAsync(clientStream, 403, $"ssrf_forbidden_ip:{addr}:{ipDenyReason}", ct).ConfigureAwait(false);
                        return;
                    }
                }

                var verifiedIp = dnsResult.Addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                    ?? dnsResult.Addresses[0];
                resolvedIpStr = verifiedIp.ToString();

                if (isConnect)
                {
                    var established = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
                    await clientStream.WriteAsync(established, ct).ConfigureAwait(false);
                    await clientStream.FlushAsync(ct).ConfigureAwait(false);

                    var hello = await TlsClientHelloInspector.ReadAndInspectAsync(
                        clientStream,
                        normalizedHost,
                        _options.MaxTlsRecordBytes,
                        _options.ClientHelloTimeout,
                        ct).ConfigureAwait(false);

                    sniHost = hello.ExtractedSni;
                    if (!hello.IsValid)
                    {
                        RecordAudit(new ProxyAuditEntry
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            RunId = runId,
                            Profile = profile,
                            Method = method,
                            RawTarget = rawTarget,
                            NormalizedHost = normalizedHost,
                            Port = port,
                            Decision = "DENY",
                            StatusCode = 0,
                            Reason = hello.Reason,
                            ResolvedIp = resolvedIpStr,
                            SniHost = sniHost,
                            ElapsedMs = sw.ElapsedMilliseconds,
                            UpstreamUsed = upstreamProxy is not null,
                        });
                        return;
                    }

                    _options.OnUpstreamConnectAttempt?.Invoke(resolvedIpStr, port);
                    using var upstream = await _connector.ConnectAsync(verifiedIp, port, upstreamProxy, activeConn, ct).ConfigureAwait(false);
                    if (upstream is null)
                    {
                        RecordAudit(new ProxyAuditEntry
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            RunId = runId,
                            Profile = profile,
                            Method = method,
                            RawTarget = rawTarget,
                            NormalizedHost = normalizedHost,
                            Port = port,
                            Decision = "ERROR",
                            StatusCode = 502,
                            Reason = "upstream_connect_failed_after_sni",
                            ResolvedIp = resolvedIpStr,
                            SniHost = sniHost,
                            ElapsedMs = sw.ElapsedMilliseconds,
                            UpstreamUsed = upstreamProxy is not null,
                        });
                        return;
                    }

                    await upstream.Stream.WriteAsync(hello.RawBytes, ct).ConfigureAwait(false);
                    await upstream.Stream.FlushAsync(ct).ConfigureAwait(false);

                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Profile = profile,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ALLOW",
                        StatusCode = 200,
                        Reason = "connect_sni_verified",
                        ResolvedIp = resolvedIpStr,
                        SniHost = sniHost,
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });

                    await RelayBidirectionalAsync(clientStream, upstream.Stream, ct).ConfigureAwait(false);
                }
                else
                {
                    _options.OnUpstreamConnectAttempt?.Invoke(resolvedIpStr, port);
                    using var upstream = await _connector.ConnectAsync(verifiedIp, port, upstreamProxy, activeConn, ct).ConfigureAwait(false);
                    if (upstream is null)
                    {
                        await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", string.Empty, ct).ConfigureAwait(false);
                        RecordAudit(new ProxyAuditEntry
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            RunId = runId,
                            Profile = profile,
                            Method = method,
                            RawTarget = rawTarget,
                            NormalizedHost = normalizedHost,
                            Port = port,
                            Decision = "ERROR",
                            StatusCode = 502,
                            Reason = "upstream_connect_failed",
                            ResolvedIp = resolvedIpStr,
                            ElapsedMs = sw.ElapsedMilliseconds,
                            UpstreamUsed = upstreamProxy is not null,
                        });
                        return;
                    }

                    var forwardedReq = BuildOriginHttpRequest(head, normalizedHost, port, originPath!);
                    await upstream.Stream.WriteAsync(forwardedReq, ct).ConfigureAwait(false);
                    if (head.TrailingBytes.Length > 0)
                    {
                        await upstream.Stream.WriteAsync(head.TrailingBytes, ct).ConfigureAwait(false);
                    }

                    await upstream.Stream.FlushAsync(ct).ConfigureAwait(false);

                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Profile = profile,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ALLOW",
                        StatusCode = 200,
                        Reason = "http_pinned_forwarded",
                        ResolvedIp = resolvedIpStr,
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = upstreamProxy is not null,
                    });

                    await RelayBidirectionalAsync(clientStream, upstream.Stream, ct).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException)
        {
        }
        catch (SocketException)
        {
        }
        finally
        {
            if (session is not null && activeConn is not null)
            {
                session.RemoveConnection(activeConn.Id);
            }

            activeConn?.Dispose();
        }

        async Task DenyAsync(Stream stream, int code, string reason, CancellationToken token)
        {
            try
            {
                await WriteHttpErrorAsync(stream, code, code == 403 ? "Forbidden" : "Bad Request", string.Empty, token).ConfigureAwait(false);
            }
            catch
            {
            }

            RecordAudit(new ProxyAuditEntry
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                RunId = runId,
                Profile = profile,
                Method = method,
                RawTarget = rawTarget,
                NormalizedHost = normalizedHost,
                Port = port,
                Decision = "DENY",
                StatusCode = code,
                Reason = reason,
                ResolvedIp = resolvedIpStr,
                SniHost = sniHost,
                ElapsedMs = sw.ElapsedMilliseconds,
                UpstreamUsed = upstreamProxy is not null,
            });
        }
    }

    private static async Task RelayBidirectionalAsync(Stream clientStream, Stream remoteStream, CancellationToken ct)
    {
        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var c2r = CopyLoopAsync(clientStream, remoteStream, relayCts.Token);
        var r2c = CopyLoopAsync(remoteStream, clientStream, relayCts.Token);
        await Task.WhenAny(c2r, r2c).ConfigureAwait(false);
        try { relayCts.Cancel(); } catch { }
        try { await Task.WhenAll(c2r, r2c).ConfigureAwait(false); } catch { }
    }

    private static async Task CopyLoopAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = new byte[16 * 1024];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int n = await src.ReadAsync(buf, ct).ConfigureAwait(false);
                if (n <= 0)
                {
                    break;
                }

                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            }
        }
        catch
        {
        }
    }

    private bool TryAuthenticate(
        Dictionary<string, List<string>> headers,
        out ProxySession? session,
        out string reason)
    {
        session = null;
        if (!headers.TryGetValue("proxy-authorization", out var values) || values.Count == 0)
        {
            reason = "missing_proxy_authorization";
            return false;
        }

        var raw = values[0].Trim();
        if (!raw.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            reason = "unsupported_proxy_auth_scheme";
            return false;
        }

        string decoded;
        try
        {
            var bytes = Convert.FromBase64String(raw[6..].Trim());
            decoded = Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            reason = "malformed_proxy_auth_base64";
            return false;
        }

        var colon = decoded.IndexOf(':');
        if (colon <= 0)
        {
            reason = "malformed_proxy_auth_pair";
            return false;
        }

        var user = decoded[..colon];
        var pass = decoded[(colon + 1)..];
        if (!_sessionsByUser.TryGetValue(user, out var candidate))
        {
            reason = "unknown_proxy_user";
            return false;
        }

        session = candidate;
        if (candidate.IsRevoked)
        {
            reason = "token_revoked";
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(candidate.Password);
        var actualBytes = Encoding.UTF8.GetBytes(pass);
        if (expectedBytes.Length != actualBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
        {
            reason = "invalid_proxy_password";
            return false;
        }

        reason = "ok";
        return true;
    }

    private static bool TryParseAuthority(string authority, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(authority))
        {
            return false;
        }

        authority = authority.Trim();
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            if (close <= 0)
            {
                return false;
            }

            host = authority[..(close + 1)];
            if (close + 1 == authority.Length)
            {
                return port > 0;
            }

            if (authority[close + 1] != ':')
            {
                return false;
            }

            return int.TryParse(authority[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port);
        }

        var lastColon = authority.LastIndexOf(':');
        if (lastColon < 0)
        {
            host = authority;
            return port > 0;
        }

        if (authority.IndexOf(':') != lastColon)
        {
            host = authority;
            port = defaultPort > 0 ? defaultPort : 80;
            return true;
        }

        host = authority[..lastColon];
        return int.TryParse(authority[(lastColon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port);
    }

    private static bool TryParseAbsoluteHttpUri(string target, out string host, out int port, out string originPath)
    {
        host = string.Empty;
        port = 80;
        originPath = "/";
        if (!target.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var rest = target[7..];
        var slashIdx = rest.IndexOf('/');
        string authority;
        if (slashIdx < 0)
        {
            authority = rest;
            originPath = "/";
        }
        else
        {
            authority = rest[..slashIdx];
            originPath = rest[slashIdx..];
        }

        return TryParseAuthority(authority, defaultPort: 80, out host, out port);
    }

    private static byte[] BuildOriginHttpRequest(HttpRequestHead head, string normalizedHost, int port, string originPath)
    {
        var sb = new StringBuilder();
        sb.Append(head.Method).Append(' ').Append(originPath).Append(' ').Append(head.HttpVersion).Append("\r\n");

        bool hasHost = false;
        foreach (var (name, val) in head.RawHeaders)
        {
            if (name.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Connection", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                hasHost = true;
            }

            sb.Append(name).Append(": ").Append(val).Append("\r\n");
        }

        if (!hasHost)
        {
            sb.Append("Host: ").Append(port == 80 ? normalizedHost : $"{normalizedHost}:{port}").Append("\r\n");
        }

        sb.Append("Connection: close\r\n\r\n");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static async Task WriteHttpErrorAsync(Stream stream, int code, string reasonPhrase, string extraHeaders, CancellationToken ct)
    {
        var resp = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {code} {reasonPhrase}\r\n{extraHeaders}Connection: close\r\nContent-Length: 0\r\n\r\n");
        await stream.WriteAsync(resp, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private sealed record HttpRequestHead(
        string Method,
        string Target,
        string HttpVersion,
        Dictionary<string, List<string>> Headers,
        List<(string Name, string Value)> RawHeaders,
        byte[] TrailingBytes,
        bool HasProtocolViolation);

    private static bool ContainsBareCrOrLfOrIllegalControl(string headText)
    {
        for (int i = 0; i < headText.Length; i++)
        {
            var ch = headText[i];
            if (ch == '\r')
            {
                if (i + 1 >= headText.Length || headText[i + 1] != '\n')
                {
                    return true;
                }

                i++;
                continue;
            }

            if (ch == '\n')
            {
                return true;
            }

            if ((ch < 0x20 && ch != '\t') || ch >= 0x7F)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsValidAsciiPrintableToken(string s, bool allowSpace = false)
    {
        if (string.IsNullOrEmpty(s))
        {
            return false;
        }

        foreach (var ch in s)
        {
            if (allowSpace && ch is ' ' or '\t')
            {
                continue;
            }

            if (ch < 0x21 || ch >= 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    private static async Task<HttpRequestHead?> ReadHttpRequestHeadAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var buf = new byte[maxBytes];
        int total = 0;
        int headerEnd = -1;

        while (total < maxBytes)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, maxBytes - total), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                return null;
            }

            total += n;
            headerEnd = IndexOfHeaderEnd(buf.AsSpan(0, total));
            if (headerEnd >= 0)
            {
                break;
            }
        }

        if (headerEnd < 0)
        {
            return null;
        }

        var headText = Encoding.ASCII.GetString(buf, 0, headerEnd);
        var trailingLen = total - (headerEnd + 4);
        var trailing = trailingLen > 0 ? buf.AsSpan(headerEnd + 4, trailingLen).ToArray() : [];
        var hasViolation = ContainsBareCrOrLfOrIllegalControl(headText);

        var lines = headText.Split("\r\n");
        if (lines.Length == 0)
        {
            return null;
        }

        var reqParts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (reqParts.Length < 3)
        {
            return null;
        }

        if (!IsValidAsciiPrintableToken(reqParts[0])
            || !IsValidAsciiPrintableToken(reqParts[1])
            || !IsValidAsciiPrintableToken(reqParts[2]))
        {
            hasViolation = true;
        }

        var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var rawHeaders = new List<(string, string)>();
        for (int i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0)
            {
                continue;
            }

            var colon = line.IndexOf(':');
            if (colon <= 0)
            {
                hasViolation = true;
                continue;
            }

            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (!IsValidAsciiPrintableToken(name) || (value.Length > 0 && !IsValidAsciiPrintableToken(value, allowSpace: true)))
            {
                hasViolation = true;
            }

            rawHeaders.Add((name, value));
            if (!headers.TryGetValue(name, out var list))
            {
                list = [];
                headers[name] = list;
            }

            list.Add(value);
        }

        return new HttpRequestHead(reqParts[0], reqParts[1], reqParts[2], headers, rawHeaders, trailing, hasViolation);
    }

    internal static int IndexOfHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _shutdownCts.Cancel(); } catch { }
        foreach (var s in _sessionsByRunId.Values)
        {
            try { s.Dispose(); } catch { }
        }

        try { _listener.Stop(); } catch { }
        try { _acceptLoopTask.Wait(TimeSpan.FromSeconds(2)); } catch { }
        if (_ownsResolver && _resolver is IDisposable d)
        {
            d.Dispose();
        }

        _shutdownCts.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _shutdownCts.Cancel(); } catch { }
        foreach (var s in _sessionsByRunId.Values)
        {
            try { s.Dispose(); } catch { }
        }

        try { _listener.Stop(); } catch { }
        try { await _acceptLoopTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        if (_ownsResolver && _resolver is IDisposable d)
        {
            d.Dispose();
        }

        _shutdownCts.Dispose();
    }
}

/// <summary>默认 TCP Pin-on-Connect 上游连接器：直连已校验公网 IP，或向上游代理发 CONNECT &lt;verifiedRealIp&gt;:&lt;port&gt;。</summary>
internal sealed class TcpPinnedUpstreamConnector(TimeSpan connectTimeout) : IProxyUpstreamConnector
{
    public async Task<ConnectedUpstream?> ConnectAsync(
        IPAddress verifiedIp,
        int port,
        Uri? upstreamProxy,
        ActiveProxyConnection activeConn,
        CancellationToken ct)
    {
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(connectTimeout);

        if (upstreamProxy is null)
        {
            var remote = new TcpClient(verifiedIp.AddressFamily) { NoDelay = true };
            activeConn.RegisterHandle(remote);
            try
            {
                await remote.ConnectAsync(verifiedIp, port, connectCts.Token).ConfigureAwait(false);
                return new ConnectedUpstream(remote.GetStream(), remote);
            }
            catch
            {
                remote.Dispose();
                return null;
            }
        }

        var upstreamHost = upstreamProxy.Host;
        var upstreamPort = upstreamProxy.Port;
        var upstream = new TcpClient { NoDelay = true };
        activeConn.RegisterHandle(upstream);
        try
        {
            if (IPAddress.TryParse(upstreamHost, out var upIp))
            {
                await upstream.ConnectAsync(upIp, upstreamPort, connectCts.Token).ConfigureAwait(false);
            }
            else
            {
                await upstream.ConnectAsync(upstreamHost, upstreamPort, connectCts.Token).ConfigureAwait(false);
            }

            var stream = upstream.GetStream();
            var targetAuthority = verifiedIp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{verifiedIp}]:{port}"
                : $"{verifiedIp}:{port}";
            var connectReq = Encoding.ASCII.GetBytes(
                $"CONNECT {targetAuthority} HTTP/1.1\r\nHost: {targetAuthority}\r\nProxy-Connection: keep-alive\r\n\r\n");
            await stream.WriteAsync(connectReq, connectCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(connectCts.Token).ConfigureAwait(false);

            var statusCode = await ReadStatusCodeAsync(stream, 8192, connectCts.Token).ConfigureAwait(false);
            if (statusCode != 200)
            {
                upstream.Dispose();
                return null;
            }

            return new ConnectedUpstream(stream, upstream);
        }
        catch
        {
            upstream.Dispose();
            return null;
        }
    }

    private static async Task<int?> ReadStatusCodeAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var buf = new byte[maxBytes];
        int total = 0;
        int headerEnd = -1;
        while (total < maxBytes)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, maxBytes - total), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                return null;
            }

            total += n;
            headerEnd = GuardOutboundProxy.IndexOfHeaderEnd(buf.AsSpan(0, total));
            if (headerEnd >= 0)
            {
                break;
            }
        }

        if (headerEnd < 0)
        {
            return null;
        }

        var text = Encoding.ASCII.GetString(buf, 0, headerEnd);
        var firstLineEnd = text.IndexOf("\r\n", StringComparison.Ordinal);
        var statusLine = firstLineEnd >= 0 ? text[..firstLineEnd] : text;
        var parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var code)
            ? code
            : null;
    }
}
