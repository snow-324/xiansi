using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xiansi.Guard.Policy.Proxy;
using Xiansi.Guard.Proxy;
using Xunit;

namespace Xiansi.Guard.Tests.Proxy;

/// <summary>
/// Guard 出站代理引擎对抗测试（真实 127.0.0.1 回环端口 + 进程内假上游/假 DoH，全程免管理员零 UAC，零额外 TCP 监听）。
/// </summary>
public sealed class GuardOutboundProxyAdversarialTests
{
    private static readonly IPAddress PublicIp = IPAddress.Parse("93.184.216.34");

    private sealed class InMemoryUpstreamConnector : IProxyUpstreamConnector
    {
        private readonly Func<Stream, IPAddress, int, CancellationToken, Task> _serverHandler;
        public ConcurrentQueue<(string Ip, int Port)> Attempts { get; } = new();
        public bool FailConnect { get; set; }

        public InMemoryUpstreamConnector(Func<Stream, IPAddress, int, CancellationToken, Task> serverHandler)
        {
            _serverHandler = serverHandler;
        }

        public Task<ConnectedUpstream?> ConnectAsync(
            IPAddress verifiedIp,
            int port,
            Uri? upstreamProxy,
            ActiveProxyConnection activeConn,
            CancellationToken ct)
        {
            Attempts.Enqueue((verifiedIp.ToString(), port));
            if (FailConnect)
            {
                return Task.FromResult<ConnectedUpstream?>(null);
            }

            var c2s = new Pipe();
            var s2c = new Pipe();
            var clientSide = new DuplexPipeStream(s2c.Reader.AsStream(), c2s.Writer.AsStream());
            var serverSide = new DuplexPipeStream(c2s.Reader.AsStream(), s2c.Writer.AsStream());
            activeConn.RegisterHandle(clientSide);
            activeConn.RegisterHandle(serverSide);

            _ = Task.Run(async () =>
            {
                try
                {
                    await _serverHandler(serverSide, verifiedIp, port, ct).ConfigureAwait(false);
                }
                catch
                {
                }
                finally
                {
                    serverSide.Dispose();
                }
            }, CancellationToken.None);

            return Task.FromResult<ConnectedUpstream?>(new ConnectedUpstream(clientSide, clientSide));
        }

        private sealed class DuplexPipeStream(Stream readStream, Stream writeStream) : Stream
        {
            private int _disposed;
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() => writeStream.Flush();
            public override Task FlushAsync(CancellationToken ct) => writeStream.FlushAsync(ct);
            public override int Read(byte[] buffer, int offset, int count) => readStream.Read(buffer, offset, count);
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => readStream.ReadAsync(buffer, ct);
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => writeStream.Write(buffer, offset, count);
            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => writeStream.WriteAsync(buffer, ct);

            protected override void Dispose(bool disposing)
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0 && disposing)
                {
                    try { writeStream.Dispose(); } catch { }
                    try { readStream.Dispose(); } catch { }
                }

                base.Dispose(disposing);
            }
        }
    }

    private static string BasicAuthHeader(ProxySession s, string? overridePass = null)
    {
        var token = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{s.Username}:{overridePass ?? s.Password}"));
        return $"Proxy-Authorization: Basic {token}\r\n";
    }

    private static async Task<string> SendRawProxyRequestAsync(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        await using var stream = tcp.GetStream();
        var bytes = Encoding.ASCII.GetBytes(rawRequest);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();

        var buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int n = await stream.ReadAsync(buf, cts.Token);
        return n > 0 ? Encoding.ASCII.GetString(buf, 0, n) : string.Empty;
    }

    private static byte[] BuildSyntheticTlsClientHello(string? sniHost, int extraPaddingBytes = 0)
    {
        using var extMs = new MemoryStream();
        if (sniHost is not null)
        {
            var hostBytes = Encoding.ASCII.GetBytes(sniHost);
            using var sniData = new MemoryStream();
            Span<byte> u16 = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)(3 + hostBytes.Length));
            sniData.Write(u16);
            sniData.WriteByte(0x00);
            BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)hostBytes.Length);
            sniData.Write(u16);
            sniData.Write(hostBytes);

            var sniPayload = sniData.ToArray();
            BinaryPrimitives.WriteUInt16BigEndian(u16, 0x0000);
            extMs.Write(u16);
            BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)sniPayload.Length);
            extMs.Write(u16);
            extMs.Write(sniPayload);
        }

        if (extraPaddingBytes > 0)
        {
            Span<byte> u16 = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(u16, 0x0015);
            extMs.Write(u16);
            BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)extraPaddingBytes);
            extMs.Write(u16);
            extMs.Write(new byte[extraPaddingBytes]);
        }

        var extensions = extMs.ToArray();
        using var bodyMs = new MemoryStream();
        bodyMs.Write([0x03, 0x03]);
        bodyMs.Write(new byte[32]);
        bodyMs.WriteByte(0x00);
        bodyMs.Write([0x00, 0x02, 0x13, 0x01]);
        bodyMs.Write([0x01, 0x00]);
        if (extensions.Length > 0)
        {
            Span<byte> u16 = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(u16, (ushort)extensions.Length);
            bodyMs.Write(u16);
            bodyMs.Write(extensions);
        }

        var body = bodyMs.ToArray();
        using var hsMs = new MemoryStream();
        hsMs.WriteByte(0x01);
        hsMs.WriteByte((byte)((body.Length >> 16) & 0xFF));
        hsMs.WriteByte((byte)((body.Length >> 8) & 0xFF));
        hsMs.WriteByte((byte)(body.Length & 0xFF));
        hsMs.Write(body);
        var hs = hsMs.ToArray();

        using var recMs = new MemoryStream();
        recMs.WriteByte(0x16);
        recMs.WriteByte(0x03);
        recMs.WriteByte(0x01);
        Span<byte> lenBuf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)hs.Length);
        recMs.Write(lenBuf);
        recMs.Write(hs);
        return recMs.ToArray();
    }

    [Fact]
    public async Task Auth_407_and_valid_http_200_and_profile_allowlist_blocklist()
    {
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", PublicIp);
        doh.Enqueue("allowed.example.com", PublicIp);
        doh.Enqueue("blocked.example.com", PublicIp);

        var connector = new InMemoryUpstreamConnector(async (stream, _, _, ct) =>
        {
            var reqBuf = new byte[1024];
            _ = await stream.ReadAsync(reqBuf, ct);
            var resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray();
            await stream.WriteAsync(resp, ct);
            await stream.FlushAsync(ct);
        });

        await using var proxy = new GuardOutboundProxy(
            new GuardProxyOptions { CustomResolver = doh, UpstreamConnector = connector },
            () => new ProxyRulesConfig
            {
                PlatformAllowlist = ["allowed.example.com"],
                SandboxBlocklist = ["blocked.example.com"],
                AllowedPorts = [80, 443],
            });

        var sandboxSession = proxy.CreateSession("run-auth", ProxyClientProfile.Sandbox);
        var platformSession = proxy.CreateSession("run-plat", ProxyClientProfile.PlatformBrowser);

        var noAuth = await SendRawProxyRequestAsync(proxy.ListenPort, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 407", noAuth, StringComparison.Ordinal);

        var wrongAuth = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{BasicAuthHeader(sandboxSession, "wrong")}\r\n");
        Assert.StartsWith("HTTP/1.1 407", wrongAuth, StringComparison.Ordinal);
        Assert.Empty(connector.Attempts);

        var okHttp = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://EXAMPLE.COM./ HTTP/1.1\r\nHost: example.com\r\n{BasicAuthHeader(sandboxSession)}\r\n");
        Assert.StartsWith("HTTP/1.1 200", okHttp, StringComparison.Ordinal);
        Assert.Single(connector.Attempts);

        var platDeny = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{BasicAuthHeader(platformSession)}\r\n");
        Assert.StartsWith("HTTP/1.1 403", platDeny, StringComparison.Ordinal);

        var platAllow = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://ALLOWED.EXAMPLE.COM./ HTTP/1.1\r\nHost: allowed.example.com\r\n{BasicAuthHeader(platformSession)}\r\n");
        Assert.StartsWith("HTTP/1.1 200", platAllow, StringComparison.Ordinal);

        var sbDeny = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://blocked.example.com/ HTTP/1.1\r\nHost: blocked.example.com\r\n{BasicAuthHeader(sandboxSession)}\r\n");
        Assert.StartsWith("HTTP/1.1 403", sbDeny, StringComparison.Ordinal);
        Assert.Equal(2, connector.Attempts.Count);
    }

    [Fact]
    public async Task Tls_sni_spoof_missing_plaintext_blocked_and_2200_byte_fragmented_client_hello_passes()
    {
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("example.com", PublicIp);

        var receivedLengths = new ConcurrentQueue<int>();
        var connector = new InMemoryUpstreamConnector(async (stream, _, _, ct) =>
        {
            var total = 0;
            var buf = new byte[4096];
            while (total < 2200)
            {
                int n = await stream.ReadAsync(buf, ct);
                if (n <= 0) break;
                total += n;
            }

            receivedLengths.Enqueue(total);
            await stream.WriteAsync("TLS_OK"u8.ToArray(), ct);
            await stream.FlushAsync(ct);
        });

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            CustomResolver = doh,
            UpstreamConnector = connector,
        });

        var session = proxy.CreateSession("run-sni", ProxyClientProfile.Sandbox);
        var connectReq = $"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{BasicAuthHeader(session)}\r\n";

        async Task<byte[]> RunConnectPayloadAsync(params byte[][] chunks)
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);
            await using var stream = tcp.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes(connectReq));
            await stream.FlushAsync();

            var headBuf = new byte[512];
            int hn = await stream.ReadAsync(headBuf);
            Assert.StartsWith("HTTP/1.1 200", Encoding.ASCII.GetString(headBuf, 0, hn), StringComparison.Ordinal);

            foreach (var chunk in chunks)
            {
                await stream.WriteAsync(chunk);
                await stream.FlushAsync();
                await Task.Delay(15);
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var respBuf = new byte[256];
            try
            {
                int rn = await stream.ReadAsync(respBuf, cts.Token);
                return rn > 0 ? respBuf[..rn] : [];
            }
            catch
            {
                return [];
            }
        }

        var spoofResp = await RunConnectPayloadAsync(BuildSyntheticTlsClientHello("evil.example.com"));
        Assert.Empty(spoofResp);
        Assert.Empty(connector.Attempts);

        var noSniResp = await RunConnectPayloadAsync(BuildSyntheticTlsClientHello(null));
        Assert.Empty(noSniResp);
        Assert.Empty(connector.Attempts);

        var plainResp = await RunConnectPayloadAsync("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"u8.ToArray());
        Assert.Empty(plainResp);
        Assert.Empty(connector.Attempts);

        var bigHello = BuildSyntheticTlsClientHello("example.com", extraPaddingBytes: 2200);
        Assert.True(bigHello.Length > 2200);
        var okResp = await RunConnectPayloadAsync(bigHello[..3], bigHello[3..1024], bigHello[1024..]);
        Assert.Equal("TLS_OK", Encoding.ASCII.GetString(okResp));
        Assert.Single(connector.Attempts);
        Assert.True(receivedLengths.TryDequeue(out var gotLen));
        Assert.Equal(bigHello.Length, gotLen);
    }

    [Fact]
    public async Task Ssrf_13_deformed_ip_targets_and_dns_rebinding_blocked_with_pin_on_connect()
    {
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("mixed.test", PublicIp, IPAddress.Loopback);
        doh.Enqueue("rebind.test", PublicIp);
        doh.Enqueue("rebind.test", IPAddress.Loopback);

        var connector = new InMemoryUpstreamConnector(async (stream, _, _, ct) =>
        {
            var buf = new byte[512];
            _ = await stream.ReadAsync(buf, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray(), ct);
            await stream.FlushAsync(ct);
        });

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            CustomResolver = doh,
            UpstreamConnector = connector,
        });
        var session = proxy.CreateSession("run-ssrf", ProxyClientProfile.Sandbox);

        string[] targets =
        [
            "127.0.0.1:7897",
            "[::1]:11434",
            "[::ffff:127.0.0.1]:7897",
            "2130706433:7897",
            "0x7f000001:7897",
            "0177.0.0.1:7897",
            "127.1:7897",
            "169.254.169.254:80",
            "192.168.1.1:80",
            "10.0.0.1:80",
            "198.18.0.1:80",
            "localhost:7897",
            "foo.local:80",
        ];

        foreach (var t in targets)
        {
            var resp = await SendRawProxyRequestAsync(proxy.ListenPort, $"CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n{BasicAuthHeader(session)}\r\n");
            Assert.StartsWith("HTTP/1.1 403", resp, StringComparison.Ordinal);
        }

        Assert.Empty(connector.Attempts);

        var mixedResp = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://mixed.test/ HTTP/1.1\r\nHost: mixed.test\r\n{BasicAuthHeader(session)}\r\n");
        Assert.StartsWith("HTTP/1.1 403", mixedResp, StringComparison.Ordinal);
        Assert.Empty(connector.Attempts);

        var r1 = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://rebind.test/ HTTP/1.1\r\nHost: rebind.test\r\n{BasicAuthHeader(session)}\r\n");
        Assert.StartsWith("HTTP/1.1 200", r1, StringComparison.Ordinal);
        Assert.Equal(1, doh.GetCallCount("rebind.test"));
        Assert.True(connector.Attempts.TryDequeue(out var attempt));
        Assert.Equal(PublicIp.ToString(), attempt.Ip);

        var r2 = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://rebind.test/ HTTP/1.1\r\nHost: rebind.test\r\n{BasicAuthHeader(session)}\r\n");
        Assert.StartsWith("HTTP/1.1 403", r2, StringComparison.Ordinal);
        Assert.Empty(connector.Attempts);
    }

    [Fact]
    public async Task Upstream_unavailable_returns_502_fail_closed()
    {
        var doh = new ProgrammableMockDohResolver { FailWithUpstreamUnavailable = true };
        var connector = new InMemoryUpstreamConnector((_, _, _, _) => Task.CompletedTask) { FailConnect = true };

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxyProvider = () => new Uri("http://127.0.0.1:1"),
            CustomResolver = doh,
            UpstreamConnector = connector,
        });

        var session = proxy.CreateSession("run-502", ProxyClientProfile.Sandbox);
        var resp1 = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{BasicAuthHeader(session)}\r\n");
        Assert.StartsWith("HTTP/1.1 502", resp1, StringComparison.Ordinal);

        doh.FailWithUpstreamUnavailable = false;
        doh.Enqueue("example.com", PublicIp);
        var resp2 = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{BasicAuthHeader(session)}\r\n");
        Assert.StartsWith("HTTP/1.1 502", resp2, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RevokeAllSessions_aborts_active_tunnel_within_200ms_and_old_token_gets_407()
    {
        var doh = new ProgrammableMockDohResolver();
        doh.Enqueue("stream.example.com", PublicIp);

        var tunnelReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var connector = new InMemoryUpstreamConnector(async (stream, _, _, ct) =>
        {
            var buf = new byte[1024];
            _ = await stream.ReadAsync(buf, ct);
            await stream.WriteAsync("READY"u8.ToArray(), ct);
            await stream.FlushAsync(ct);
            tunnelReady.TrySetResult();
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
        });

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            CustomResolver = doh,
            UpstreamConnector = connector,
        });
        var session = proxy.CreateSession("run-stop", ProxyClientProfile.Sandbox);

        var testCt = TestContext.Current.CancellationToken;
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, proxy.ListenPort, testCt);
        await using var stream = tcp.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT stream.example.com:443 HTTP/1.1\r\nHost: stream.example.com:443\r\n{BasicAuthHeader(session)}\r\n"), testCt);
        await stream.FlushAsync(testCt);

        var headBuf = new byte[256];
        int hn = await stream.ReadAsync(headBuf, testCt);
        Assert.StartsWith("HTTP/1.1 200", Encoding.ASCII.GetString(headBuf, 0, hn), StringComparison.Ordinal);

        await stream.WriteAsync(BuildSyntheticTlsClientHello("stream.example.com"), testCt);
        await stream.FlushAsync(testCt);

        var readyBuf = new byte[32];
        int rn = await stream.ReadAsync(readyBuf, testCt);
        Assert.Equal("READY", Encoding.ASCII.GetString(readyBuf, 0, rn));
        await tunnelReady.Task.WaitAsync(TimeSpan.FromSeconds(3), testCt);

        var sw = Stopwatch.StartNew();
        var aborted = proxy.RevokeAllSessions("emergency_stop");
        Assert.True(aborted >= 1);

        var probeBuf = new byte[64];
        try
        {
            var n = await stream.ReadAsync(probeBuf, testCt);
            Assert.Equal(0, n);
        }
        catch (IOException)
        {
        }

        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds <= 200, $"Expected abort <= 200ms, got {sw.ElapsedMilliseconds}ms");

        var afterRevoke = await SendRawProxyRequestAsync(proxy.ListenPort, $"GET http://stream.example.com/ HTTP/1.1\r\nHost: stream.example.com\r\n{BasicAuthHeader(session)}\r\n");
        Assert.StartsWith("HTTP/1.1 407", afterRevoke, StringComparison.Ordinal);
    }
}
