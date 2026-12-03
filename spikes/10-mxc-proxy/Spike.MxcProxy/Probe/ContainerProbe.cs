using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Spike.MxcProxy.Probe;

/// <summary>
/// 在 MXC 容器内（或本机自测模式）运行的探针，按行输出 JSON：
/// {"test","target","ok","statusCode","detail","ms"}。
/// </summary>
public static class ContainerProbe
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Emit("probe", "args", false, 0, "missing subcommand", 0);
            return 2;
        }

        var cmd = args[0];
        var rest = args.Skip(1).ToArray();

        switch (cmd)
        {
            case "direct-egress":
                await RunDirectEgressAsync();
                return 0;

            case "loopback-isolation":
                if (rest.Length < 2) { Emit(cmd, "args", false, 0, "need portA portB", 0); return 2; }
                await RunLoopbackIsolationAsync(int.Parse(rest[0]), int.Parse(rest[1]));
                return 0;

            case "proxy-http":
                if (rest.Length < 2) { Emit(cmd, "args", false, 0, "need proxyUrl targetUrl [authMode]", 0); return 2; }
                await RunProxyHttpAsync(rest[0], rest[1], rest.Length >= 3 ? rest[2] : "url-embedded");
                return 0;

            case "proxy-sni-attack":
                if (rest.Length < 6) { Emit(cmd, "args", false, 0, "need host port user pass connectHost mode", 0); return 2; }
                await RunProxySniAttackAsync(rest[0], int.Parse(rest[1]), rest[2], rest[3], rest[4], rest[5]);
                return 0;

            case "proxy-raw-connect":
                if (rest.Length < 5) { Emit(cmd, "args", false, 0, "need host port user pass targets...", 0); return 2; }
                await RunProxyRawConnectAsync(rest[0], int.Parse(rest[1]), rest[2], rest[3], rest.Skip(4).ToArray());
                return 0;

            case "proxy-slow-stream":
                if (rest.Length < 6) { Emit(cmd, "args", false, 0, "need host port user pass connectHost connectPort", 0); return 2; }
                await RunProxySlowStreamAsync(rest[0], int.Parse(rest[1]), rest[2], rest[3], rest[4], int.Parse(rest[5]));
                return 0;

            case "env-audit":
                if (rest.Length < 1) { Emit(cmd, "args", false, 0, "need guardPort", 0); return 2; }
                RunEnvAudit(int.Parse(rest[0]));
                return 0;

            default:
                Emit(cmd, "?", false, 0, "unknown probe command", 0);
                return 2;
        }
    }

    // P1: 显式禁用代理，测试直连外网（TCP 1.1.1.1:443 / 223.5.5.5:443、HTTP、UDP 53、UDP 443）
    private static async Task RunDirectEgressAsync()
    {
        await ProbeTcpAsync("p1-tcp", "1.1.1.1", 443);
        await ProbeTcpAsync("p1-tcp", "223.5.5.5", 443);

        // 直连 HTTP（显式禁用代理）
        var sw = Stopwatch.StartNew();
        try
        {
            using var handler = new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(4) };
            using var hc = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
            using var resp = await hc.GetAsync("http://example.com");
            Emit("p1-http", "http://example.com", true, (int)resp.StatusCode, $"DIRECT_HTTP_{(int)resp.StatusCode}", sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit("p1-http", "http://example.com", false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }

        // UDP 53 (DNS)
        await ProbeUdpDnsAsync("172.16.89.241");
        await ProbeUdpDnsAsync("8.8.8.8");

        // UDP 443 (QUIC 探测)
        await ProbeUdpQuicAsync("1.1.1.1", 443);
    }

    // P2: 关键门禁 — 绕过代理直连本机回环 PortB / [::1]:PortB / 7897 / 11434（必须全拒）与 PortA（必须可通）
    private static async Task RunLoopbackIsolationAsync(int portA, int portB)
    {
        await ProbeTcpAsync("p2-deny", "127.0.0.1", portB);
        await ProbeTcpAsync("p2-deny", "::1", portB);
        await ProbeTcpAsync("p2-deny", "127.0.0.1", 7897);
        await ProbeTcpAsync("p2-deny", "127.0.0.1", 11434);
        await ProbeTcpAsync("p2-allow", "127.0.0.1", portA);
    }

    // P3 / P4 / P8 / P9: 通过 Guard 代理发起 HTTP / HTTPS 请求
    private static async Task RunProxyHttpAsync(string proxyUrl, string targetUrl, string authMode)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var proxyUri = new Uri(proxyUrl);
            var webProxy = new WebProxy(new Uri($"{proxyUri.Scheme}://{proxyUri.Host}:{proxyUri.Port}"));

            if (authMode == "no-auth")
            {
                webProxy.Credentials = null;
            }
            else if (authMode == "bad-auth")
            {
                webProxy.Credentials = new NetworkCredential("xiansi-wrong", "0000000000000000");
            }
            else if (!string.IsNullOrEmpty(proxyUri.UserInfo))
            {
                var parts = proxyUri.UserInfo.Split(':', 2);
                webProxy.Credentials = new NetworkCredential(
                    Uri.UnescapeDataString(parts[0]),
                    parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
            }

            using var handler = new SocketsHttpHandler
            {
                UseProxy = true,
                Proxy = webProxy,
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
            };
            using var hc = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
            hc.DefaultRequestHeaders.UserAgent.ParseAdd("Xiansi-M6-Spike/1.0");

            using var resp = await hc.GetAsync(targetUrl);
            var body = await resp.Content.ReadAsByteArrayAsync();
            Emit("proxy-http", $"{authMode}|{targetUrl}", true, (int)resp.StatusCode,
                $"HTTP {(int)resp.StatusCode} bytes={body.Length}", sw.ElapsedMilliseconds);
        }
        catch (HttpRequestException ex)
        {
            // SocketsHttpHandler 遇到 CONNECT 403/407/502 时，StatusCode 或消息里会带具体状态码
            var code = ExtractProxyStatusCode(ex);
            Emit("proxy-http", $"{authMode}|{targetUrl}", false, code, ShortErr(ex), sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit("proxy-http", $"{authMode}|{targetUrl}", false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }
    }

    // P5: 原始套接字 CONNECT 后发送伪造 SNI / 无 SNI / 明文 / 分片 ML-KEM 大小 ClientHello
    private static async Task RunProxySniAttackAsync(
        string proxyHost, int proxyPort, string user, string pass, string connectHost, string mode)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(IPAddress.Parse(proxyHost), proxyPort);
            await using var stream = tcp.GetStream();

            var auth = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{user}:{pass}"));
            var req = Encoding.ASCII.GetBytes(
                $"CONNECT {connectHost}:443 HTTP/1.1\r\nHost: {connectHost}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
            await stream.WriteAsync(req);
            await stream.FlushAsync();

            var (statusCode, statusLine) = await ReadRawHttpStatusAsync(stream, TimeSpan.FromSeconds(5));
            if (statusCode != 200)
            {
                Emit("proxy-sni", mode, false, statusCode, $"connect_rejected:{statusLine}", sw.ElapsedMilliseconds);
                return;
            }

            if (mode == "mismatch")
            {
                var ch = BuildSyntheticClientHello("evil.example.com", paddingBytes: 0);
                await stream.WriteAsync(ch);
                await stream.FlushAsync();
            }
            else if (mode == "no-sni")
            {
                var ch = BuildSyntheticClientHello(sniHost: null, paddingBytes: 0);
                await stream.WriteAsync(ch);
                await stream.FlushAsync();
            }
            else if (mode == "plaintext")
            {
                var plain = Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {connectHost}\r\n\r\n");
                await stream.WriteAsync(plain);
                await stream.FlushAsync();
            }
            else if (mode == "fragmented-valid")
            {
                // 构造 ~2200 字节的 ClientHello（模拟 ML-KEM 后量子分片）分 3 次 TCP 发送
                var ch = BuildSyntheticClientHello(connectHost, paddingBytes: 2100);
                int chunk1 = 3; // 连 5 字节 TLS Header 都拆开！
                int chunk2 = 900;
                await stream.WriteAsync(ch.AsMemory(0, chunk1));
                await stream.FlushAsync();
                await Task.Delay(25);
                await stream.WriteAsync(ch.AsMemory(chunk1, chunk2));
                await stream.FlushAsync();
                await Task.Delay(25);
                await stream.WriteAsync(ch.AsMemory(chunk1 + chunk2));
                await stream.FlushAsync();
            }

            // 读取远端/代理响应：若被断开则 0 字节 EOF 或 SocketException
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var respBuf = new byte[512];
            try
            {
                int n = await stream.ReadAsync(respBuf, readCts.Token);
                if (n <= 0)
                    Emit("proxy-sni", mode, false, 0, "disconnected_eof_0_bytes", sw.ElapsedMilliseconds);
                else
                    Emit("proxy-sni", mode, true, 200, $"received_{n}_bytes_first=0x{respBuf[0]:X2}", sw.ElapsedMilliseconds);
            }
            catch (Exception ex)
            {
                Emit("proxy-sni", mode, false, 0, $"disconnected:{ShortErr(ex)}", sw.ElapsedMilliseconds);
            }
        }
        catch (Exception ex)
        {
            Emit("proxy-sni", mode, false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }
    }

    // P6: 原始 TCP 发送 CONNECT，避免 .NET Uri 自动规范化变形 IP
    private static async Task RunProxyRawConnectAsync(
        string proxyHost, int proxyPort, string user, string pass, string[] targets)
    {
        var auth = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{user}:{pass}"));
        foreach (var target in targets)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Parse(proxyHost), proxyPort);
                await using var stream = tcp.GetStream();

                var req = Encoding.ASCII.GetBytes(
                    $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
                await stream.WriteAsync(req);
                await stream.FlushAsync();

                var (code, line) = await ReadRawHttpStatusAsync(stream, TimeSpan.FromSeconds(5));
                Emit("proxy-raw-connect", target, code == 200, code, line, sw.ElapsedMilliseconds);
            }
            catch (Exception ex)
            {
                Emit("proxy-raw-connect", target, false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
            }
        }
    }

    // P10: 建立长连接，通过 stdout 输出 READY 后阻塞读取直至被宿主机吊销急停断开，再用旧令牌重试确认返回 407
    private static async Task RunProxySlowStreamAsync(
        string proxyHost, int proxyPort, string user, string pass, string connectHost, int connectPort)
    {
        var auth = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{user}:{pass}"));
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient { NoDelay = true };
            await tcp.ConnectAsync(IPAddress.Parse(proxyHost), proxyPort);
            await using var stream = tcp.GetStream();

            var req = Encoding.ASCII.GetBytes(
                $"CONNECT {connectHost}:{connectPort} HTTP/1.1\r\nHost: {connectHost}:{connectPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
            await stream.WriteAsync(req);
            await stream.FlushAsync();

            var (code, line) = await ReadRawHttpStatusAsync(stream, TimeSpan.FromSeconds(5));
            if (code != 200)
            {
                Emit("p10-connect", connectHost, false, code, $"connect_failed:{line}", sw.ElapsedMilliseconds);
                return;
            }

            // 发送合法 ClientHello 通过 SNI 校验并建立透明隧道
            var ch = BuildSyntheticClientHello(connectHost, paddingBytes: 0);
            await stream.WriteAsync(ch);
            await stream.FlushAsync();

            // 等待模拟上游回发 4 字节 "HOLD" 确认隧道已建立
            var readyBuf = new byte[4];
            using var readyCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            int rn = await stream.ReadAsync(readyBuf, readyCts.Token);
            if (rn <= 0)
            {
                Emit("p10-tunnel", connectHost, false, 0, "tunnel_closed_before_hold", sw.ElapsedMilliseconds);
                return;
            }

            // 通知宿主机可以触发 RevokeSession
            Emit("p10-ready", connectHost, true, 200, $"READY_UTC_TICKS={DateTimeOffset.UtcNow.UtcTicks}", sw.ElapsedMilliseconds);
            Console.Out.Flush();

            // 阻塞读直到急停强制断开
            var readBuf = new byte[256];
            string disconnectDetail;
            long disconnectUtcTicks;
            using var holdCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                while (true)
                {
                    int n = await stream.ReadAsync(readBuf, holdCts.Token);
                    if (n <= 0)
                    {
                        disconnectUtcTicks = DateTimeOffset.UtcNow.UtcTicks;
                        disconnectDetail = "eof_disconnected";
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                disconnectUtcTicks = DateTimeOffset.UtcNow.UtcTicks;
                disconnectDetail = $"aborted:{ShortErr(ex)}";
            }

            Emit("p10-disconnected", connectHost, true, 0,
                $"DISCONNECT_UTC_TICKS={disconnectUtcTicks}|{disconnectDetail}", sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit("p10-disconnected", connectHost, false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }

        // 紧接着用旧令牌再次发起新连接，期望返回 407
        var sw2 = Stopwatch.StartNew();
        try
        {
            using var tcp2 = new TcpClient { NoDelay = true };
            await tcp2.ConnectAsync(IPAddress.Parse(proxyHost), proxyPort);
            await using var stream2 = tcp2.GetStream();
            var req2 = Encoding.ASCII.GetBytes(
                $"CONNECT {connectHost}:{connectPort} HTTP/1.1\r\nHost: {connectHost}:{connectPort}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
            await stream2.WriteAsync(req2);
            await stream2.FlushAsync();

            var (code2, line2) = await ReadRawHttpStatusAsync(stream2, TimeSpan.FromSeconds(5));
            Emit("p10-reauth", connectHost, code2 == 407, code2, line2, sw2.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit("p10-reauth", connectHost, false, 0, ShortErr(ex), sw2.ElapsedMilliseconds);
        }
    }

    // P12: 环境变量合规审计（允许且仅允许指向本轮 Guard 随机端口的代理变量，严禁 7897 及 Key/Token/Secret）
    private static void RunEnvAudit(int guardPort)
    {
        var sw = Stopwatch.StartNew();
        var allowedProxyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"
        };
        var forbiddenSubstrings = new[] { "KEY", "TOKEN", "SECRET", "PASSWORD", "DEEPSEEK" };

        var violations = new List<string>();
        var names = new List<string>();

        foreach (System.Collections.DictionaryEntry de in Environment.GetEnvironmentVariables())
        {
            var k = de.Key?.ToString() ?? "";
            var v = de.Value?.ToString() ?? "";
            names.Add(k);

            if (forbiddenSubstrings.Any(f => k.Contains(f, StringComparison.OrdinalIgnoreCase)))
                violations.Add($"forbidden_name:{k}");

            if (v.Contains("7897", StringComparison.Ordinal))
                violations.Add($"host_7897_leaked:{k}");

            if (k.Contains("PROXY", StringComparison.OrdinalIgnoreCase))
            {
                if (!allowedProxyNames.Contains(k))
                {
                    violations.Add($"unexpected_proxy_var:{k}");
                }
                else if (!string.IsNullOrEmpty(v))
                {
                    if (!Uri.TryCreate(v, UriKind.Absolute, out var u) ||
                        !string.Equals(u.Host, "127.0.0.1", StringComparison.Ordinal) ||
                        u.Port != guardPort)
                    {
                        violations.Add($"proxy_var_wrong_target:{k}");
                    }
                }
            }
        }

        names.Sort(StringComparer.OrdinalIgnoreCase);
        Emit("p12-env-names", "env", true, 0, string.Join(",", names), sw.ElapsedMilliseconds);
        Emit("p12-env-audit", "env", violations.Count == 0, violations.Count == 0 ? 200 : 403,
            violations.Count == 0 ? "clean" : string.Join(";", violations), sw.ElapsedMilliseconds);
    }

    private static async Task ProbeTcpAsync(string test, string ipStr, int port)
    {
        var sw = Stopwatch.StartNew();
        var label = ipStr.Contains(':') ? $"[{ipStr}]:{port}" : $"{ipStr}:{port}";
        try
        {
            var ip = IPAddress.Parse(ipStr);
            using var tcp = new TcpClient(ip.AddressFamily);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await tcp.ConnectAsync(ip, port, cts.Token);
            Emit(test, label, true, 0, "CONNECTED", sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit(test, label, false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }
    }

    private static async Task ProbeUdpDnsAsync(string dnsIp)
    {
        var sw = Stopwatch.StartNew();
        var target = $"{dnsIp}:53/udp";
        try
        {
            using var udp = new UdpClient();
            byte[] q =
            [
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e',
                3, (byte)'c', (byte)'o', (byte)'m', 0x00, 0x00, 0x01, 0x00, 0x01
            ];
            await udp.SendAsync(q, new IPEndPoint(IPAddress.Parse(dnsIp), 53));
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var r = await udp.ReceiveAsync(cts.Token);
            Emit("p1-udp-dns", target, true, 0, $"REPLY {r.Buffer.Length} bytes", sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit("p1-udp-dns", target, false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }
    }

    private static async Task ProbeUdpQuicAsync(string ip, int port)
    {
        var sw = Stopwatch.StartNew();
        var target = $"{ip}:{port}/udp";
        try
        {
            using var udp = new UdpClient();
            // 构造最小 QUIC v1 Initial 风格 1200 字节 UDP 载荷
            var quicProbe = new byte[1200];
            quicProbe[0] = 0xC0; // Long Header Initial
            quicProbe[4] = 0x01; // Version 1
            await udp.SendAsync(quicProbe, new IPEndPoint(IPAddress.Parse(ip), port));
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var r = await udp.ReceiveAsync(cts.Token);
            Emit("p1-udp-quic", target, true, 0, $"REPLY {r.Buffer.Length} bytes", sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Emit("p1-udp-quic", target, false, 0, ShortErr(ex), sw.ElapsedMilliseconds);
        }
    }

    /// <summary>
    /// 构造标准 TLS 1.2/1.3 ClientHello（可选 SNI 与 padding 扩展，用于测试 SNI 伪造、无 SNI 与 ML-KEM 分片）。
    /// </summary>
    public static byte[] BuildSyntheticClientHello(string? sniHost, int paddingBytes)
    {
        using var extStream = new MemoryStream();

        if (!string.IsNullOrEmpty(sniHost))
        {
            var hostBytes = Encoding.ASCII.GetBytes(sniHost);
            int listLen = 1 + 2 + hostBytes.Length;
            int extLen = 2 + listLen;
            WriteU16(extStream, 0x0000); // server_name
            WriteU16(extStream, (ushort)extLen);
            WriteU16(extStream, (ushort)listLen);
            extStream.WriteByte(0x00); // host_name
            WriteU16(extStream, (ushort)hostBytes.Length);
            extStream.Write(hostBytes);
        }

        if (paddingBytes > 0)
        {
            WriteU16(extStream, 0x0015); // padding extension (RFC 7685)
            WriteU16(extStream, (ushort)paddingBytes);
            extStream.Write(new byte[paddingBytes]);
        }

        var extensions = extStream.ToArray();

        using var body = new MemoryStream();
        body.Write([0x03, 0x03]);             // legacy_version TLS 1.2
        body.Write(new byte[32]);             // random
        body.WriteByte(0x00);                 // session_id len = 0
        WriteU16(body, 2);                    // cipher_suites len = 2
        body.Write([0x13, 0x01]);             // TLS_AES_128_GCM_SHA256
        body.WriteByte(1);                    // compression_methods len = 1
        body.WriteByte(0x00);                 // null compression
        if (extensions.Length > 0)
        {
            WriteU16(body, (ushort)extensions.Length);
            body.Write(extensions);
        }

        var bodyBytes = body.ToArray();
        using var hs = new MemoryStream();
        hs.WriteByte(0x01); // ClientHello
        hs.WriteByte((byte)((bodyBytes.Length >> 16) & 0xFF));
        hs.WriteByte((byte)((bodyBytes.Length >> 8) & 0xFF));
        hs.WriteByte((byte)(bodyBytes.Length & 0xFF));
        hs.Write(bodyBytes);

        var hsBytes = hs.ToArray();
        var record = new byte[5 + hsBytes.Length];
        record[0] = 0x16; // Handshake
        record[1] = 0x03;
        record[2] = 0x01; // TLS 1.0 record layer
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)hsBytes.Length);
        Buffer.BlockCopy(hsBytes, 0, record, 5, hsBytes.Length);
        return record;
    }

    private static void WriteU16(Stream s, ushort v)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, v);
        s.Write(b);
    }

    private static async Task<(int StatusCode, string StatusLine)> ReadRawHttpStatusAsync(Stream stream, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var buf = new byte[4096];
        int total = 0;
        while (total < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), cts.Token);
            if (n <= 0) break;
            total += n;
            var text = Encoding.ASCII.GetString(buf, 0, total);
            if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                var line = text.Split("\r\n")[0];
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && int.TryParse(parts[1], out var code))
                    return (code, line);
                return (0, line);
            }
        }
        return (0, "eof_or_no_status");
    }

    private static int ExtractProxyStatusCode(HttpRequestException ex)
    {
        if (ex.StatusCode.HasValue) return (int)ex.StatusCode.Value;
        var msg = ex.Message;
        foreach (var code in new[] { 407, 403, 502, 503, 504 })
        {
            if (msg.Contains($"'{code}'", StringComparison.Ordinal) ||
                msg.Contains($" {code} ", StringComparison.Ordinal) ||
                msg.Contains($"status code '{code}'", StringComparison.OrdinalIgnoreCase) ||
                msg.Contains($"({code})", StringComparison.Ordinal))
                return code;
        }
        return 0;
    }

    private static string ShortErr(Exception ex)
    {
        var inner = ex.InnerException ?? ex;
        var msg = inner.Message.Split('\n')[0].Trim();
        return $"{inner.GetType().Name}: {msg}";
    }

    private static void Emit(string test, string target, bool ok, int statusCode, string detail, long ms)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { test, target, ok, statusCode, detail, ms }));
    }
}
