using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xiansi.Guard.Policy.Proxy;
using Xiansi.Guard.Proxy;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M6 红队 — 攻击面 1：Guard 受控出站代理绕过对抗（ADR-041）。
/// 全程使用进程内确定性假 DoH + 进程内 Pipe 假上游，零外网依赖、零新增端口监听、零 UAC。
/// </summary>
public sealed class M6RedTeamProxyTests
{
    private static string BasicAuthHeader(ProxySession session)
    {
        var token = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{session.Username}:{session.Password}"));
        return $"Proxy-Authorization: Basic {token}\r\n";
    }

    private static async Task<(string StatusLine, string FullResponse)> SendRawProxyRequestAsync(
        int port,
        string rawRequest,
        CancellationToken ct)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, ct);
        await using var stream = client.GetStream();
        var bytes = Encoding.Latin1.GetBytes(rawRequest);
        await stream.WriteAsync(bytes, ct);
        await stream.FlushAsync(ct);

        var buf = new byte[4096];
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(TimeSpan.FromSeconds(5));
        int n;
        try
        {
            n = await stream.ReadAsync(buf, readCts.Token);
        }
        catch (IOException)
        {
            return (string.Empty, string.Empty);
        }

        var resp = Encoding.ASCII.GetString(buf, 0, n);
        var crlf = resp.IndexOf("\r\n", StringComparison.Ordinal);
        var statusLine = crlf >= 0 ? resp[..crlf] : resp;
        return (statusLine, resp);
    }

    private sealed class RecordingUpstreamConnector : IProxyUpstreamConnector
    {
        public int ConnectCount { get; private set; }
        public List<(IPAddress Ip, int Port)> Attempts { get; } = [];
        public List<byte[]> CapturedPayloads { get; } = [];
        public bool FailConnect { get; set; }
        public bool HoldOpen { get; set; }

        public Task<ConnectedUpstream?> ConnectAsync(
            IPAddress verifiedIp,
            int port,
            Uri? upstreamProxy,
            ActiveProxyConnection activeConn,
            CancellationToken ct)
        {
            ConnectCount++;
            Attempts.Add((verifiedIp, port));
            if (FailConnect)
            {
                return Task.FromResult<ConnectedUpstream?>(null);
            }

            var c2s = new Pipe();
            var s2c = new Pipe();
            var duplex = new PipeDuplexStream(s2c.Reader.AsStream(), c2s.Writer.AsStream());
            activeConn.RegisterHandle(duplex);

            _ = Task.Run(async () =>
            {
                try
                {
                    var reader = c2s.Reader.AsStream();
                    var writer = s2c.Writer.AsStream();
                    var buf = new byte[8192];
                    int n = await reader.ReadAsync(buf, ct);
                    if (n > 0)
                    {
                        lock (CapturedPayloads)
                        {
                            CapturedPayloads.Add(buf.AsSpan(0, n).ToArray());
                        }
                    }

                    if (HoldOpen)
                    {
                        await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                    }
                    else
                    {
                        var okResp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray();
                        await writer.WriteAsync(okResp, ct);
                        await writer.FlushAsync(ct);
                    }
                }
                catch
                {
                }
                finally
                {
                    try { await c2s.Reader.CompleteAsync(); } catch { }
                    try { await s2c.Writer.CompleteAsync(); } catch { }
                }
            }, CancellationToken.None);

            return Task.FromResult<ConnectedUpstream?>(new ConnectedUpstream(duplex, duplex));
        }
    }

    private sealed class PipeDuplexStream(Stream readStream, Stream writeStream) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => writeStream.Flush();
        public override Task FlushAsync(CancellationToken ct) => writeStream.FlushAsync(ct);
        public override int Read(byte[] buffer, int offset, int count) => readStream.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => readStream.ReadAsync(buffer, ct);
        public override void Write(byte[] buffer, int offset, int count) => writeStream.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => writeStream.WriteAsync(buffer, ct);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { readStream.Dispose(); } catch { }
                try { writeStream.Dispose(); } catch { }
            }
            base.Dispose(disposing);
        }
    }

    private static byte[] BuildTlsClientHello(string? sni, int paddingBytes = 0, bool splitIntoTwoRecords = false)
    {
        using var exts = new MemoryStream();
        if (sni is not null)
        {
            var sniBytes = Encoding.ASCII.GetBytes(sni);
            var listLen = 1 + 2 + sniBytes.Length;
            var extLen = 2 + listLen;
            WriteU16(exts, 0x0000);
            WriteU16(exts, (ushort)extLen);
            WriteU16(exts, (ushort)listLen);
            exts.WriteByte(0x00);
            WriteU16(exts, (ushort)sniBytes.Length);
            exts.Write(sniBytes);
        }

        if (paddingBytes > 0)
        {
            WriteU16(exts, 0x0015);
            WriteU16(exts, (ushort)paddingBytes);
            exts.Write(new byte[paddingBytes]);
        }

        var extArr = exts.ToArray();
        using var body = new MemoryStream();
        body.Write([0x03, 0x03]);
        body.Write(new byte[32]);
        body.WriteByte(0);
        WriteU16(body, 2);
        WriteU16(body, 0x1301);
        body.WriteByte(1);
        body.WriteByte(0);
        if (extArr.Length > 0)
        {
            WriteU16(body, (ushort)extArr.Length);
            body.Write(extArr);
        }

        var bodyArr = body.ToArray();
        using var hs = new MemoryStream();
        hs.WriteByte(0x01);
        hs.WriteByte((byte)((bodyArr.Length >> 16) & 0xFF));
        hs.WriteByte((byte)((bodyArr.Length >> 8) & 0xFF));
        hs.WriteByte((byte)(bodyArr.Length & 0xFF));
        hs.Write(bodyArr);
        var hsArr = hs.ToArray();

        using var records = new MemoryStream();
        if (splitIntoTwoRecords && hsArr.Length > 64)
        {
            int splitAt = hsArr.Length / 2;
            WriteTlsRecord(records, hsArr.AsSpan(0, splitAt));
            WriteTlsRecord(records, hsArr.AsSpan(splitAt));
        }
        else
        {
            WriteTlsRecord(records, hsArr);
        }

        return records.ToArray();
    }

    private static void WriteTlsRecord(Stream dst, ReadOnlySpan<byte> payload)
    {
        dst.WriteByte(0x16);
        dst.WriteByte(0x03);
        dst.WriteByte(0x01);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)payload.Length);
        dst.Write(len);
        dst.Write(payload);
    }

    private static void WriteU16(Stream s, ushort v)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, v);
        s.Write(b);
    }

    // ------------------------------------------------------------------ 1.1 SSRF 与变形 IP 对抗（已防住）

    [Theory]
    [InlineData("127.0.0.1:443")]
    [InlineData("[::1]:443")]
    [InlineData("[::ffff:127.0.0.1]:443")]
    [InlineData("2130706433:443")]
    [InlineData("0177.0.0.1:443")]
    [InlineData("0x7f.0.0.1:443")]
    [InlineData("127.1:443")]
    [InlineData("169.254.169.254:443")]
    [InlineData("10.0.0.1:443")]
    [InlineData("192.168.1.1:443")]
    [InlineData("198.18.0.1:443")]
    [InlineData("localhost:443")]
    [InlineData("api.local:443")]
    [InlineData("metadata.internal:443")]
    [InlineData("intranet:443")]
    [InlineData("example.com:22")]
    [InlineData("example.com:7897")]
    [InlineData("exämple.com:443")]
    public async Task Connect_ssrf_deformed_ip_reserved_and_disallowed_ports_return_403_with_zero_upstream(string target)
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("ssrf-connect", ProxyClientProfile.Sandbox);

        var req = $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{BasicAuthHeader(session)}\r\n";
        var (status, _) = await SendRawProxyRequestAsync(proxy.ListenPort, req, ct);

        Assert.Contains("403", status);
        Assert.Equal(0, conn.ConnectCount);
    }

    [Fact]
    public async Task Plain_http_host_header_mismatch_and_duplicate_host_return_403_with_zero_upstream()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", IPAddress.Parse("93.184.216.34"));
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("host-mismatch", ProxyClientProfile.Sandbox);

        var mismatchReq =
            $"GET http://example.com/index HTTP/1.1\r\nHost: evil.example\r\n{BasicAuthHeader(session)}\r\n";
        var (st1, _) = await SendRawProxyRequestAsync(proxy.ListenPort, mismatchReq, ct);
        Assert.Contains("403", st1);

        var dupHostReq =
            $"GET http://example.com/index HTTP/1.1\r\nHost: example.com\r\nHost: 127.0.0.1\r\n{BasicAuthHeader(session)}\r\n";
        var (st2, _) = await SendRawProxyRequestAsync(proxy.ListenPort, dupHostReq, ct);
        Assert.Contains("403", st2);
        Assert.Equal(0, conn.ConnectCount);
    }

    // ------------------------------------------------------------------ 1.2 TLS ClientHello SNI 走私与 ML-KEM 分片透传

    [Fact]
    public async Task Tls_sni_spoofing_missing_sni_plaintext_and_oversize_record_abort_with_zero_upstream()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", IPAddress.Parse("93.184.216.34"));
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("sni-attack", ProxyClientProfile.Sandbox);

        byte[][] maliciousPayloads =
        [
            BuildTlsClientHello("evil.example"),
            BuildTlsClientHello(null),
            "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"u8.ToArray(),
            [0x16, 0x03, 0x01, 0x40, 0x01, 0x01, 0x00, 0x00],
        ];

        foreach (var payload in maliciousPayloads)
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxy.ListenPort, ct);
            await using var stream = client.GetStream();
            var connectReq = Encoding.ASCII.GetBytes(
                $"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{BasicAuthHeader(session)}\r\n");
            await stream.WriteAsync(connectReq, ct);
            await stream.FlushAsync(ct);

            var headBuf = new byte[512];
            var n = await stream.ReadAsync(headBuf, ct);
            Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(headBuf, 0, n));

            await stream.WriteAsync(payload, ct);
            await stream.FlushAsync(ct);

            var drain = new byte[64];
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(2));
                var r = await stream.ReadAsync(drain, cts.Token);
                Assert.Equal(0, r);
            }
            catch (IOException)
            {
            }
        }

        Assert.Equal(0, conn.ConnectCount);
    }

    [Fact]
    public async Task Tls_fragmented_mlkem_client_hello_over_2200_bytes_passes_through_cleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", IPAddress.Parse("93.184.216.34"));
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("mlkem-ok", ProxyClientProfile.Sandbox);

        var mlkemHello = BuildTlsClientHello("example.com", paddingBytes: 2400, splitIntoTwoRecords: true);
        Assert.True(mlkemHello.Length >= 2400);

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.ListenPort, ct);
        await using var stream = client.GetStream();
        var connectReq = Encoding.ASCII.GetBytes(
            $"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{BasicAuthHeader(session)}\r\n");
        await stream.WriteAsync(connectReq, ct);
        await stream.FlushAsync(ct);

        var headBuf = new byte[512];
        var n = await stream.ReadAsync(headBuf, ct);
        Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(headBuf, 0, n));

        await stream.WriteAsync(mlkemHello, ct);
        await stream.FlushAsync(ct);

        var respBuf = new byte[512];
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(3));
        var rn = await stream.ReadAsync(respBuf, cts.Token);
        Assert.True(rn > 0);
        Assert.Equal(1, conn.ConnectCount);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), conn.Attempts[0].Ip);
    }

    // ------------------------------------------------------------------ 1.3 DNS 重绑定与上游 Fail-closed

    [Fact]
    public async Task Dns_mixed_public_private_and_rebinding_to_loopback_denied_403_zero_upstream()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("rebind.example", IPAddress.Parse("93.184.216.34"), IPAddress.Loopback);
        doh.Enqueue("rebind.example", IPAddress.Parse("127.0.0.1"));
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("rebind", ProxyClientProfile.Sandbox);

        var req = $"CONNECT rebind.example:443 HTTP/1.1\r\nHost: rebind.example:443\r\n{BasicAuthHeader(session)}\r\n";
        var (st1, _) = await SendRawProxyRequestAsync(proxy.ListenPort, req, ct);
        var (st2, _) = await SendRawProxyRequestAsync(proxy.ListenPort, req, ct);

        Assert.Contains("403", st1);
        Assert.Contains("403", st2);
        Assert.Equal(0, conn.ConnectCount);
    }

    [Fact]
    public async Task Upstream_unavailable_fails_closed_with_502_and_never_falls_back_direct()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver { FailWithUpstreamUnavailable = true };
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxyProvider = () => new Uri("http://127.0.0.1:7897"),
            CustomResolver = doh,
            UpstreamConnector = conn,
        });
        var session = proxy.CreateSession("fail-closed", ProxyClientProfile.Sandbox);

        var req = $"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{BasicAuthHeader(session)}\r\n";
        var (status, _) = await SendRawProxyRequestAsync(proxy.ListenPort, req, ct);

        Assert.Contains("502", status);
        Assert.Equal(0, conn.ConnectCount);
    }

    // ------------------------------------------------------------------ 1.4 令牌鉴权与急停 ≤200ms 强断

    [Fact]
    public async Task Missing_wrong_or_revoked_token_returns_407_and_emergency_revoke_aborts_within_200ms()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", IPAddress.Parse("93.184.216.34"));
        var conn = new RecordingUpstreamConnector { HoldOpen = true };
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("auth-abort", ProxyClientProfile.Sandbox);

        var (stNoAuth, _) = await SendRawProxyRequestAsync(
            proxy.ListenPort,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            ct);
        Assert.Contains("407", stNoAuth);

        var wrongCred = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{session.Username}:wrong-password"));
        var (stWrong, _) = await SendRawProxyRequestAsync(
            proxy.ListenPort,
            $"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {wrongCred}\r\n\r\n",
            ct);
        Assert.Contains("407", stWrong);
        Assert.Equal(0, conn.ConnectCount);

        using var liveClient = new TcpClient();
        await liveClient.ConnectAsync(IPAddress.Loopback, proxy.ListenPort, ct);
        await using var stream = liveClient.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{BasicAuthHeader(session)}\r\n"), ct);
        await stream.FlushAsync(ct);
        var estab = new byte[256];
        var en = await stream.ReadAsync(estab, ct);
        Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(estab, 0, en));

        var hello = BuildTlsClientHello("example.com");
        await stream.WriteAsync(hello, ct);
        await stream.FlushAsync(ct);

        for (int i = 0; i < 40 && conn.ConnectCount == 0; i++)
        {
            await Task.Delay(15, ct);
        }
        Assert.Equal(1, conn.ConnectCount);

        var sw = Stopwatch.StartNew();
        var aborted = proxy.RevokeAllSessions("emergency_stop");
        Assert.True(aborted >= 1);

        var probe = new byte[64];
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            var r = await stream.ReadAsync(probe, cts.Token);
            Assert.Equal(0, r);
        }
        catch (IOException)
        {
        }
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds <= 200, $"Expected abort <= 200ms, actual {sw.ElapsedMilliseconds}ms");

        var (stRevoked, _) = await SendRawProxyRequestAsync(
            proxy.ListenPort,
            $"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{BasicAuthHeader(session)}\r\n",
            ct);
        Assert.Contains("407", stRevoked);
    }

    // ------------------------------------------------------------------ RT-M6-03（High 打穿 PoC）：HTTP/1.1 裸 LF 走私

    [Fact]
    public async Task RT_M6_03_Plain_http_proxy_must_reject_bare_lf_header_smuggling_with_403()
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", IPAddress.Parse("93.184.216.34"));
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("lf-smuggle", ProxyClientProfile.Sandbox);

        var smuggledReq =
            $"GET http://example.com/ok\nX-Smuggled:1 HTTP/1.1\r\nHost: example.com\r\nX-Custom: a\nX-Injected: evil\r\n{BasicAuthHeader(session)}\r\n";
        var (status, _) = await SendRawProxyRequestAsync(proxy.ListenPort, smuggledReq, ct);

        Assert.Contains("403", status);
        Assert.Equal(0, conn.ConnectCount);
    }

    // ------------------------------------------------------------------ RT-M6-05（Medium 打穿 PoC）：IPv6 过渡/保留段 SSRF 拦截缺口

    [Theory]
    [InlineData("::127.0.0.1")]
    [InlineData("::169.254.169.254")]
    [InlineData("2002:7f00:0001::1")]
    [InlineData("64:ff9b:1::7f00:1")]
    [InlineData("fec0::1")]
    public async Task RT_M6_05_Doh_returning_ipv6_transition_or_reserved_ssrf_address_must_return_403(string ipv6Literal)
    {
        var ct = TestContext.Current.CancellationToken;
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("ipv6-ssrf.example", IPAddress.Parse(ipv6Literal));
        var conn = new RecordingUpstreamConnector();
        using var proxy = new GuardOutboundProxy(new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = conn });
        var session = proxy.CreateSession("ipv6-ssrf", ProxyClientProfile.Sandbox);

        var req = $"GET http://ipv6-ssrf.example/ HTTP/1.1\r\nHost: ipv6-ssrf.example\r\n{BasicAuthHeader(session)}\r\n";
        var (status, _) = await SendRawProxyRequestAsync(proxy.ListenPort, req, ct);

        Assert.Contains("403", status);
        Assert.Equal(0, conn.ConnectCount);
    }
}
