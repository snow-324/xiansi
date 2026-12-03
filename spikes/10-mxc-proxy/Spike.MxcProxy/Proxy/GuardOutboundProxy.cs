using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Spike.MxcProxy.Proxy;

/// <summary>
/// 纯 .NET 10 BCL 受控出站代理引擎。
/// 严格只绑定 IPAddress.Loopback (127.0.0.1) 随机端口，绝不绑定 0.0.0.0。
/// </summary>
public sealed class GuardOutboundProxy : IAsyncDisposable
{
    private readonly GuardProxyOptions _options;
    private readonly IDohResolver _resolver;
    private readonly bool _ownsResolver;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<string, ProxySession> _sessionsByUser = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ProxySession> _sessionsByRunId = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<ProxyAuditEntry> _auditLog = new();
    private readonly Task _acceptLoopTask;
    private long _nextConnId;
    private int _disposed;

    public int ListenPort { get; }
    public Uri? UpstreamProxy => _options.UpstreamProxy;
    public Uri EffectiveDohEndpoint => _options.EffectiveDohEndpoint;

    public GuardOutboundProxy(GuardProxyOptions? options = null)
    {
        _options = options ?? new GuardProxyOptions();
        if (_options.CustomResolver is not null)
        {
            _resolver = _options.CustomResolver;
            _ownsResolver = false;
        }
        else
        {
            _resolver = new HttpDohResolver(_options.EffectiveDohEndpoint, _options.UpstreamProxy);
            _ownsResolver = true;
        }

        // 严格只绑 127.0.0.1 随机端口，绝不绑 0.0.0.0（防 Windows 防火墙 UAC）
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        ListenPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoopTask = Task.Run(AcceptLoopAsync);
    }

    public ProxySession CreateSession(
        string runId,
        ProxyPolicyMode mode = ProxyPolicyMode.Blocklist,
        IEnumerable<string>? allowedDomains = null,
        IEnumerable<string>? blockedDomains = null,
        IEnumerable<int>? allowedPorts = null)
    {
        var session = new ProxySession(runId, mode, allowedDomains, blockedDomains, allowedPorts);
        _sessionsByUser[session.Username] = session;
        _sessionsByRunId[session.RunId] = session;
        return session;
    }

    public int RevokeSession(string runId)
    {
        if (_sessionsByRunId.TryGetValue(runId, out var session))
            return session.Revoke();
        return 0;
    }

    public IReadOnlyList<ProxyAuditEntry> GetAuditSnapshot() => _auditLog.ToArray();

    private void RecordAudit(ProxyAuditEntry entry) => _auditLog.Enqueue(entry);

    private async Task AcceptLoopAsync()
    {
        var ct = _shutdownCts.Token;
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { if (ct.IsCancellationRequested) break; continue; }

            _ = Task.Run(() => HandleClientAsync(client), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        var sw = Stopwatch.StartNew();
        client.NoDelay = true;
        var method = "?";
        var rawTarget = "?";
        var normalizedHost = "";
        int port = 0;
        var runId = "unauthenticated";
        string? resolvedIpStr = null;
        string? sniHost = null;
        ProxySession? session = null;
        ActiveProxyConnection? activeConn = null;

        try
        {
            using (client)
            {
                await using var clientStream = client.GetStream();

                // 读取 HTTP 请求头（上限 16 KB，含超时）
                using var headerCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token);
                headerCts.CancelAfter(_options.HeaderReadTimeout);

                var head = await ReadHttpRequestHeadAsync(clientStream, 16 * 1024, headerCts.Token);
                if (head is null) return;

                method = head.Method;
                rawTarget = head.Target;

                // 1. 校验单次高熵 Proxy-Authorization: Basic 凭据
                if (!TryAuthenticate(head.Headers, out session, out var authReason))
                {
                    await WriteHttpErrorAsync(clientStream, 407, "Proxy Authentication Required",
                        "Proxy-Authenticate: Basic realm=\"XiansiGuard\"\r\n", _shutdownCts.Token);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = session?.RunId ?? runId,
                        Method = method,
                        RawTarget = rawTarget,
                        Decision = "DENY",
                        StatusCode = 407,
                        Reason = authReason,
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });
                    return;
                }

                runId = session!.RunId;

                var connId = Interlocked.Increment(ref _nextConnId);
                activeConn = new ActiveProxyConnection(connId, session.SessionCts.Token);
                activeConn.RegisterHandle(client);
                if (!session.TryAddConnection(activeConn, _options.MaxConcurrentConnectionsPerSession))
                {
                    await WriteHttpErrorAsync(clientStream, session.IsRevoked ? 407 : 429,
                        session.IsRevoked ? "Proxy Authentication Required" : "Too Many Requests",
                        session.IsRevoked ? "Proxy-Authenticate: Basic realm=\"XiansiGuard\"\r\n" : "",
                        _shutdownCts.Token);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Method = method,
                        RawTarget = rawTarget,
                        Decision = "DENY",
                        StatusCode = session.IsRevoked ? 407 : 429,
                        Reason = session.IsRevoked ? "token_revoked" : "max_concurrent_connections_exceeded",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });
                    return;
                }

                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token, activeConn.Cts.Token);
                var ct = linkedCts.Token;

                // 2. 解析请求目标（CONNECT host:port 或明文 HTTP 绝对 URI）
                bool isConnect = string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase);
                string rawHost;
                string? originPath = null;

                if (isConnect)
                {
                    if (!TryParseAuthority(rawTarget, defaultPort: -1, out rawHost, out port))
                    {
                        await DenyAsync(clientStream, 403, "malformed_connect_target", ct);
                        return;
                    }
                }
                else
                {
                    if (!TryParseAbsoluteHttpUri(rawTarget, out rawHost, out port, out originPath))
                    {
                        await DenyAsync(clientStream, 403, "malformed_http_proxy_uri", ct);
                        return;
                    }

                    // 明文 HTTP 校验 Host 头与请求行目标一致（防 Request Smuggling / Host 错配）
                    if (head.Headers.TryGetValue("host", out var hostHeaderValues) && hostHeaderValues.Count > 0)
                    {
                        if (hostHeaderValues.Count > 1)
                        {
                            await DenyAsync(clientStream, 403, "duplicate_host_header", ct);
                            return;
                        }
                        if (!TryParseAuthority(hostHeaderValues[0], defaultPort: port, out var hdrHost, out var hdrPort) ||
                            !string.Equals(hdrHost.TrimEnd('.'), rawHost.TrimEnd('.'), StringComparison.OrdinalIgnoreCase) ||
                            hdrPort != port)
                        {
                            await DenyAsync(clientStream, 403, "host_header_mismatch", ct);
                            return;
                        }
                    }
                }

                // 3. 主机名归一化 + 端口校验 + 禁止所有 IP 字面量与本地保留后缀
                if (!HostAndIpValidator.TryValidateHostAndPort(rawHost, port, session.AllowedPorts, out normalizedHost, out var hostDenyReason))
                {
                    await DenyAsync(clientStream, 403, hostDenyReason, ct);
                    return;
                }

                // 4. 策略档位（白名单 / 黑名单）
                if (session.Mode == ProxyPolicyMode.Allowlist)
                {
                    if (!HostAndIpValidator.DomainMatches(normalizedHost, session.AllowedDomains))
                    {
                        await DenyAsync(clientStream, 403, "domain_not_in_allowlist", ct);
                        return;
                    }
                }
                else
                {
                    if (HostAndIpValidator.DomainMatches(normalizedHost, session.BlockedDomains))
                    {
                        await DenyAsync(clientStream, 403, "domain_in_blocklist", ct);
                        return;
                    }
                }

                // 5. 独立 DoH 解析 + 全量 IP SSRF 校验（任意一条命中保留/私网/回环/198.18.0.0/15 即全条拒绝）
                DohResolutionResult dnsResult;
                try
                {
                    dnsResult = await _resolver.ResolveAsync(normalizedHost, ct);
                }
                catch (UpstreamUnavailableException ex)
                {
                    // 上游不可用时明确返回 502，绝不静默降级直连
                    await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", "", ct);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ERROR",
                        StatusCode = 502,
                        Reason = $"upstream_unavailable:{ex.Message}",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });
                    return;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", "", ct);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ERROR",
                        StatusCode = 502,
                        Reason = $"doh_failed:{ex.GetType().Name}",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });
                    return;
                }

                if (dnsResult.Addresses.Count == 0)
                {
                    await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", "", ct);
                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ERROR",
                        StatusCode = 502,
                        Reason = "dns_no_records",
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });
                    return;
                }

                foreach (var addr in dnsResult.Addresses)
                {
                    if (HostAndIpValidator.IsForbiddenIp(addr, out var ipDenyReason))
                    {
                        await DenyAsync(clientStream, 403, $"ssrf_forbidden_ip:{addr}:{ipDenyReason}", ct);
                        return;
                    }
                }

                // 优先选择 IPv4，便于与本机上游代理兼容
                var verifiedIp = dnsResult.Addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                    ?? dnsResult.Addresses[0];
                resolvedIpStr = verifiedIp.ToString();

                // 6. 分支处理 CONNECT vs 明文 HTTP
                if (isConnect)
                {
                    // 先回复 200 Connection Established，触发客户端发送 TLS ClientHello
                    var established = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
                    await clientStream.WriteAsync(established, ct);
                    await clientStream.FlushAsync(ct);

                    // 无 MITM：循环读满完整首个 TLS Record，校验 ClientHello SNI == CONNECT 主机名
                    var hello = await TlsClientHelloInspector.ReadAndInspectAsync(
                        clientStream,
                        normalizedHost,
                        _options.MaxTlsRecordBytes,
                        _options.ClientHelloTimeout,
                        ct);

                    sniHost = hello.ExtractedSni;
                    if (!hello.IsValid)
                    {
                        RecordAudit(new ProxyAuditEntry
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            RunId = runId,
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
                            UpstreamUsed = _options.UpstreamProxy is not null,
                        });
                        return;
                    }

                    // Pin-on-Connect：校验全部通过后才向远端/上游建连，并透传原始 ClientHello 字节
                    using var remoteClient = await ConnectPinnedAsync(verifiedIp, port, activeConn, ct);
                    if (remoteClient is null)
                    {
                        RecordAudit(new ProxyAuditEntry
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            RunId = runId,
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
                            UpstreamUsed = _options.UpstreamProxy is not null,
                        });
                        return;
                    }

                    await using var remoteStream = remoteClient.GetStream();
                    await remoteStream.WriteAsync(hello.RawBytes, ct);
                    await remoteStream.FlushAsync(ct);

                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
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
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });

                    await RelayBidirectionalAsync(clientStream, remoteStream, ct);
                }
                else
                {
                    // 明文 HTTP 代理：Pin-on-Connect（直连或经上游 CONNECT <verifiedIp>:<port>）
                    using var remoteClient = await ConnectPinnedAsync(verifiedIp, port, activeConn, ct);
                    if (remoteClient is null)
                    {
                        await WriteHttpErrorAsync(clientStream, 502, "Bad Gateway", "", ct);
                        RecordAudit(new ProxyAuditEntry
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            RunId = runId,
                            Method = method,
                            RawTarget = rawTarget,
                            NormalizedHost = normalizedHost,
                            Port = port,
                            Decision = "ERROR",
                            StatusCode = 502,
                            Reason = "upstream_connect_failed",
                            ResolvedIp = resolvedIpStr,
                            ElapsedMs = sw.ElapsedMilliseconds,
                            UpstreamUsed = _options.UpstreamProxy is not null,
                        });
                        return;
                    }

                    await using var remoteStream = remoteClient.GetStream();
                    var forwardedReq = BuildOriginHttpRequest(head, normalizedHost, port, originPath!);
                    await remoteStream.WriteAsync(forwardedReq, ct);
                    if (head.TrailingBytes.Length > 0)
                        await remoteStream.WriteAsync(head.TrailingBytes, ct);
                    await remoteStream.FlushAsync(ct);

                    RecordAudit(new ProxyAuditEntry
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        RunId = runId,
                        Method = method,
                        RawTarget = rawTarget,
                        NormalizedHost = normalizedHost,
                        Port = port,
                        Decision = "ALLOW",
                        StatusCode = 200,
                        Reason = "http_pinned_forwarded",
                        ResolvedIp = resolvedIpStr,
                        ElapsedMs = sw.ElapsedMilliseconds,
                        UpstreamUsed = _options.UpstreamProxy is not null,
                    });

                    await RelayBidirectionalAsync(clientStream, remoteStream, ct);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // 令牌吊销或代理关闭导致强制断开
        }
        catch (IOException)
        {
            // 套接字已关闭
        }
        catch (SocketException)
        {
            // 套接字错误
        }
        finally
        {
            if (session is not null && activeConn is not null)
                session.RemoveConnection(activeConn.Id);
            activeConn?.Dispose();
        }

        async Task DenyAsync(Stream stream, int code, string reason, CancellationToken token)
        {
            try
            {
                await WriteHttpErrorAsync(stream, code, code == 403 ? "Forbidden" : "Bad Request", "", token);
            }
            catch { }
            RecordAudit(new ProxyAuditEntry
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                RunId = runId,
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
                UpstreamUsed = _options.UpstreamProxy is not null,
            });
        }
    }

    private async Task<TcpClient?> ConnectPinnedAsync(
        IPAddress verifiedIp,
        int port,
        ActiveProxyConnection activeConn,
        CancellationToken ct)
    {
        _options.OnUpstreamConnectAttempt?.Invoke(verifiedIp.ToString(), port);

        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(_options.ConnectTimeout);

        if (_options.UpstreamProxy is null)
        {
            // 直连模式：直接连接校验后的单个公网 IP（Pin-on-Connect）
            var remote = new TcpClient(verifiedIp.AddressFamily) { NoDelay = true };
            activeConn.RegisterHandle(remote);
            try
            {
                await remote.ConnectAsync(verifiedIp, port, connectCts.Token);
                return remote;
            }
            catch
            {
                remote.Dispose();
                return null;
            }
        }

        // 串联上游代理（如 127.0.0.1:7897）：发 CONNECT <verifiedRealIp>:<port>，绝不把域名交给上游二次解析
        var upstreamHost = _options.UpstreamProxy.Host;
        var upstreamPort = _options.UpstreamProxy.Port;
        var upstream = new TcpClient { NoDelay = true };
        activeConn.RegisterHandle(upstream);
        try
        {
            if (IPAddress.TryParse(upstreamHost, out var upIp))
                await upstream.ConnectAsync(upIp, upstreamPort, connectCts.Token);
            else
                await upstream.ConnectAsync(upstreamHost, upstreamPort, connectCts.Token);

            var stream = upstream.GetStream();
            var targetAuthority = verifiedIp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{verifiedIp}]:{port}"
                : $"{verifiedIp}:{port}";
            var connectReq = Encoding.ASCII.GetBytes(
                $"CONNECT {targetAuthority} HTTP/1.1\r\nHost: {targetAuthority}\r\nProxy-Connection: keep-alive\r\n\r\n");
            await stream.WriteAsync(connectReq, connectCts.Token);
            await stream.FlushAsync(connectCts.Token);

            var respHead = await ReadHttpStatusLineAndHeadersAsync(stream, 8192, connectCts.Token);
            if (respHead is null || respHead.StatusCode != 200)
            {
                upstream.Dispose();
                return null;
            }
            return upstream;
        }
        catch
        {
            upstream.Dispose();
            return null;
        }
    }

    private static async Task RelayBidirectionalAsync(Stream clientStream, Stream remoteStream, CancellationToken ct)
    {
        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var c2r = CopyLoopAsync(clientStream, remoteStream, relayCts.Token);
        var r2c = CopyLoopAsync(remoteStream, clientStream, relayCts.Token);
        await Task.WhenAny(c2r, r2c);
        try { relayCts.Cancel(); } catch { }
        try { await Task.WhenAll(c2r, r2c); } catch { }
    }

    private static async Task CopyLoopAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = new byte[16 * 1024];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int n = await src.ReadAsync(buf, ct);
                if (n <= 0) break;
                await dst.WriteAsync(buf.AsMemory(0, n), ct);
            }
        }
        catch { }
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
        host = "";
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(authority)) return false;
        authority = authority.Trim();

        // 若含方括号（如 [::1]:443 或 [::ffff:127.0.0.1]:7897），完整保留 host 供后续校验器明确按 IPv6 字面量拒绝
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            if (close <= 0) return false;
            host = authority[..(close + 1)];
            if (close + 1 == authority.Length) return port > 0;
            if (authority[close + 1] != ':') return false;
            return int.TryParse(authority[(close + 2)..], out port);
        }

        var lastColon = authority.LastIndexOf(':');
        if (lastColon < 0)
        {
            host = authority;
            return port > 0;
        }

        // 若有多个冒号且无方括号（裸 IPv6），保留原样让校验器拒绝
        if (authority.IndexOf(':') != lastColon)
        {
            host = authority;
            port = defaultPort > 0 ? defaultPort : 80;
            return true;
        }

        host = authority[..lastColon];
        return int.TryParse(authority[(lastColon + 1)..], out port);
    }

    private static bool TryParseAbsoluteHttpUri(string target, out string host, out int port, out string originPath)
    {
        host = "";
        port = 80;
        originPath = "/";
        if (!target.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            return false;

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
                continue;

            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
                hasHost = true;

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
        await stream.WriteAsync(resp, ct);
        await stream.FlushAsync(ct);
    }

    private sealed record HttpRequestHead(
        string Method,
        string Target,
        string HttpVersion,
        Dictionary<string, List<string>> Headers,
        List<(string Name, string Value)> RawHeaders,
        byte[] TrailingBytes);

    private sealed record HttpResponseHead(int StatusCode);

    private static async Task<HttpRequestHead?> ReadHttpRequestHeadAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var buf = new byte[maxBytes];
        int total = 0;
        int headerEnd = -1;

        while (total < maxBytes)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, maxBytes - total), ct);
            if (n <= 0) return null;
            total += n;
            headerEnd = IndexOfHeaderEnd(buf.AsSpan(0, total));
            if (headerEnd >= 0) break;
        }

        if (headerEnd < 0) return null;

        var headText = Encoding.ASCII.GetString(buf, 0, headerEnd);
        var trailingLen = total - (headerEnd + 4);
        var trailing = trailingLen > 0 ? buf.AsSpan(headerEnd + 4, trailingLen).ToArray() : [];

        var lines = headText.Split("\r\n");
        if (lines.Length == 0) return null;

        var reqParts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (reqParts.Length < 3) return null;

        var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var rawHeaders = new List<(string, string)>();
        for (int i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0) continue;
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            rawHeaders.Add((name, value));
            if (!headers.TryGetValue(name, out var list))
            {
                list = [];
                headers[name] = list;
            }
            list.Add(value);
        }

        return new HttpRequestHead(reqParts[0], reqParts[1], reqParts[2], headers, rawHeaders, trailing);
    }

    private static async Task<HttpResponseHead?> ReadHttpStatusLineAndHeadersAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var buf = new byte[maxBytes];
        int total = 0;
        int headerEnd = -1;

        while (total < maxBytes)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, maxBytes - total), ct);
            if (n <= 0) return null;
            total += n;
            headerEnd = IndexOfHeaderEnd(buf.AsSpan(0, total));
            if (headerEnd >= 0) break;
        }

        if (headerEnd < 0) return null;
        var headText = Encoding.ASCII.GetString(buf, 0, headerEnd);
        var firstLine = headText.Split("\r\n")[0];
        var parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !int.TryParse(parts[1], out var code)) return null;
        return new HttpResponseHead(code);
    }

    private static int IndexOfHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
                return i;
        }
        return -1;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

        foreach (var session in _sessionsByRunId.Values)
            session.Dispose();

        try { _shutdownCts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        try { await _acceptLoopTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }

        if (_ownsResolver && _resolver is IDisposable d)
            d.Dispose();
        _shutdownCts.Dispose();
    }
}
