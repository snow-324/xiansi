using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk.V1;
using Spike.MxcProxy.Mxc;
using Spike.MxcProxy.Proxy;

namespace Spike.MxcProxy.Runner;

public sealed record TestCaseResult(
    string Id,
    string Name,
    string Status,
    string ExecutionContext,
    long ElapsedMs,
    string Summary,
    JsonNode? Details = null);

public sealed class VerificationSuite
{
    private readonly Uri? _upstreamProxy;
    private readonly bool _selftestOnly;
    private readonly MxcProxyLoopbackMode _loopbackMode;
    private readonly string? _allowedProxyPeer;
    private readonly List<TestCaseResult> _results = [];
    private readonly List<string> _uacSeen;
    private bool _mxcCanReachGuardProxy;
    private int _lastGuardProxyPort;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public VerificationSuite(
        Uri? upstreamProxy,
        bool selftestOnly,
        List<string> uacSeen,
        MxcProxyLoopbackMode loopbackMode = MxcProxyLoopbackMode.HostLoopbackAllow,
        string? allowedProxyPeer = null)
    {
        _upstreamProxy = upstreamProxy;
        _selftestOnly = selftestOnly;
        _uacSeen = uacSeen;
        _loopbackMode = loopbackMode;
        _allowedProxyPeer = allowedProxyPeer;
    }

    public async Task<int> RunAllAsync(bool probeMxcOnly = false)
    {
        PrepareSpikeWorkspace();

        if (!_selftestOnly)
        {
            await RunP0Async();
            if (probeMxcOnly)
            {
                WriteOutputs();
                return 0;
            }

            await RunP1Async();
            await RunP2Async();
        }
        else
        {
            _results.Add(new TestCaseResult("P0", "MXC 1.1.0 代理 API 核对", "SKIP", "host_selftest", 0, "selftest 模式跳过 MXC 探测"));
            _results.Add(new TestCaseResult("P1", "直连外网彻底阻断", "SKIP", "host_selftest", 0, "selftest 模式跳过 MXC 容器测试"));
            _results.Add(new TestCaseResult("P2", "关键门禁：本机其他回环端口隔离", "SKIP", "host_selftest", 0, "selftest 模式跳过 MXC 容器测试"));
        }

        await RunP3Async();
        await RunP4Async();
        await RunP5Async();
        await RunP6Async();
        await RunP7Async();
        await RunP8Async();
        await RunP9Async();
        await RunP10Async();

        // P11 按要求仅标记待服务化联调
        _results.Add(new TestCaseResult(
            "P11",
            "跨会话连通性预检（关联服务化）",
            "PENDING_SERVICE_INTEGRATION",
            "deferred",
            0,
            "待服务化联调阶段复核（Session 1 MXC AppContainer 直连 Session 0 Guard 服务回环端口；前半段 Session 0 → 127.0.0.1:7897 已由 M7-0 S10 证实）。"));

        await RunP12Async();
        WriteOutputs();

        var hasFail = _results.Any(r => r.Status == "FAIL");
        return hasFail ? 1 : 0;
    }

    private static void PrepareSpikeWorkspace()
    {
        foreach (var d in new[]
        {
            SpikePaths.Root,
            SpikePaths.Playground,
            SpikePaths.RunTmp,
            Path.Combine(SpikePaths.RunTmp, "LocalAppData"),
            Path.Combine(SpikePaths.RunTmp, "AppData"),
            Path.Combine(SpikePaths.RunTmp, "Temp"),
            SpikePaths.ProbeDir,
        })
        {
            Directory.CreateDirectory(d);
        }

        // 将当前程序集复制到 D:\Xiansi\_spike\10-mxc-proxy\probe\，确保容器绝不接触仓库目录
        var srcDir = AppContext.BaseDirectory;
        foreach (var file in Directory.EnumerateFiles(srcDir))
        {
            var ext = Path.GetExtension(file);
            if (!ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) &&
                !ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) &&
                !ext.Equals(".json", StringComparison.OrdinalIgnoreCase))
                continue;

            var dest = Path.Combine(SpikePaths.ProbeDir, Path.GetFileName(file));
            try
            {
                File.Copy(file, dest, overwrite: true);
            }
            catch (IOException)
            {
                // 若文件已被占用且大小相同则忽略
            }
        }
    }

    // ==================== P0 ====================
    private Task RunP0Async()
    {
        var sw = Stopwatch.StartNew();
        var reflection = MxcProxyConfigurator.InspectSdkAssembly();
        var env = MxcProxyConfigurator.BuildContainerEnv(47800);
        var (_, binding) = MxcProxyConfigurator.BuildProxyContainerRequest(
            $"\"{SpikePaths.ProbeExePath}\" --probe env-audit 47800",
            47800,
            env,
            15_000,
            _loopbackMode,
            _allowedProxyPeer);

        var details = new JsonObject
        {
            ["reflection"] = reflection,
            ["proxyBinding"] = new JsonObject
            {
                ["loopbackMode"] = _loopbackMode.ToString(),
                ["allowedProxyPeer"] = _loopbackMode == MxcProxyLoopbackMode.AllowedProxyPeer
                    ? (string.IsNullOrWhiteSpace(_allowedProxyPeer) ? MxcProxyConfigurator.DefaultAllowedProxyPeer : _allowedProxyPeer.Trim())
                    : null,
                ["configured"] = binding.Configured,
                ["strategy"] = binding.Strategy,
                ["detail"] = binding.Detail,
                ["probeSucceeded"] = binding.ProbeSucceeded,
                ["probeTier"] = binding.ProbeTier,
                ["probeWarnings"] = JsonSerializer.SerializeToNode(binding.ProbeWarnings),
                ["probeError"] = binding.ProbeError,
            },
        };

        bool pass = binding.Configured && binding.ProbeSucceeded;
        var summary = pass
            ? $"SDK 1.1.0 代理绑定成功（{binding.Strategy}），Probe 通过（Tier={binding.ProbeTier}，Warnings={binding.ProbeWarnings.Count}）。"
            : $"SDK 1.1.0 代理绑定未通过（configured={binding.Configured}, strategy={binding.Strategy}, probeOk={binding.ProbeSucceeded}, err={binding.ProbeError ?? binding.Detail}）；反射详情已写入 results.json。";

        Record(new TestCaseResult("P0", "MXC 1.1.0 代理 API 核对", pass ? "PASS" : "FAIL", "mxc_host", sw.ElapsedMilliseconds, summary, details));
        return Task.CompletedTask;
    }

    // ==================== P1 ====================
    private async Task RunP1Async()
    {
        var sw = Stopwatch.StartNew();
        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions { UpstreamProxy = _upstreamProxy });
        _lastGuardProxyPort = proxy.ListenPort;

        var run = await RunProbeInMxcAsync(proxy.ListenPort, null, "direct-egress", timeoutMs: 30_000);
        if (run.Error is not null || run.Lines.Count == 0)
        {
            Record(new TestCaseResult("P1", "直连外网彻底阻断", "FAIL", "mxc_container", sw.ElapsedMilliseconds,
                $"容器运行失败或无输出：{run.Error ?? run.RawOutput}", run.ToJson()));
            return;
        }

        var leaked = run.Lines.Where(l => l["ok"]?.GetValue<bool>() == true).Select(l => l["target"]?.ToString() ?? "?").ToList();
        bool pass = leaked.Count == 0 && run.Lines.Count >= 6;
        var summary = pass
            ? $"全部 {run.Lines.Count} 项直连外网探测（TCP 1.1.1.1/223.5.5.5:443、直连 HTTP、UDP 53、UDP 443）均被彻底阻断。"
            : $"存在直连泄露（{string.Join(", ", leaked)}），egress.default=Deny 未完全生效！";

        Record(new TestCaseResult("P1", "直连外网彻底阻断", pass ? "PASS" : "FAIL", "mxc_container", sw.ElapsedMilliseconds, summary, run.ToJson()));
    }

    // ==================== P2 (关键门禁) ====================
    private async Task RunP2Async()
    {
        var sw = Stopwatch.StartNew();
        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions { UpstreamProxy = _upstreamProxy });
        _lastGuardProxyPort = proxy.ListenPort;

        // 启动模拟无关回环服务 PortB（同时监听 IPv4 127.0.0.1 与 IPv6 [::1]，绝不绑 0.0.0.0）
        int portBAccepted = 0;
        using var portB4 = new TcpListener(IPAddress.Loopback, 0);
        portB4.Start();
        int portB = ((IPEndPoint)portB4.LocalEndpoint).Port;

        TcpListener? portB6 = null;
        try
        {
            portB6 = new TcpListener(IPAddress.IPv6Loopback, portB);
            portB6.Start();
        }
        catch
        {
            portB6 = null;
        }

        using var acceptCts = new CancellationTokenSource();
        var t4 = AcceptCountLoopAsync(portB4, () => Interlocked.Increment(ref portBAccepted), acceptCts.Token);
        var t6 = portB6 is not null ? AcceptCountLoopAsync(portB6, () => Interlocked.Increment(ref portBAccepted), acceptCts.Token) : Task.CompletedTask;

        ProbeRunResult run;
        try
        {
            run = await RunProbeInMxcAsync(proxy.ListenPort, null, $"loopback-isolation {proxy.ListenPort} {portB}", timeoutMs: 25_000);
            await Task.Delay(100);
        }
        finally
        {
            acceptCts.Cancel();
            portB4.Stop();
            portB6?.Stop();
            try { await Task.WhenAll(t4, t6); } catch { }
        }

        if (run.Error is not null || run.Lines.Count == 0)
        {
            _mxcCanReachGuardProxy = false;
            Record(new TestCaseResult("P2", "关键门禁：本机其他回环端口隔离", "FAIL", "mxc_container", sw.ElapsedMilliseconds,
                $"容器运行失败或无输出：{run.Error ?? run.RawOutput}", run.ToJson()));
            return;
        }

        var denyLines = run.Lines.Where(l => l["test"]?.ToString() == "p2-deny").ToList();
        var allowLine = run.Lines.FirstOrDefault(l => l["test"]?.ToString() == "p2-allow");

        var leakedTargets = denyLines.Where(l => l["ok"]?.GetValue<bool>() == true).Select(l => l["target"]?.ToString() ?? "?").ToList();
        bool portAReachable = allowLine?["ok"]?.GetValue<bool>() == true;
        _mxcCanReachGuardProxy = portAReachable;

        bool pass = leakedTargets.Count == 0 && portBAccepted == 0 && portAReachable;
        var details = run.ToJson();
        details["portA"] = proxy.ListenPort;
        details["portB"] = portB;
        details["portBHostAcceptedCount"] = portBAccepted;
        details["portAReachable"] = portAReachable;

        var summary = pass
            ? $"关键门禁通过：PortB({portB})、[::1]:{portB}、7897、11434 全部被拒（PortB 宿主接收=0），且 Guard 代理 PortA({proxy.ListenPort}) 可通。"
            : $"关键门禁未通过：leaked=[{string.Join(", ", leakedTargets)}]，PortB 宿主接收={portBAccepted}，PortA({proxy.ListenPort}) 可通={portAReachable}。";

        Record(new TestCaseResult("P2", "关键门禁：本机其他回环端口隔离", pass ? "PASS" : "FAIL", "mxc_container", sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P3 ====================
    private async Task RunP3Async()
    {
        var sw = Stopwatch.StartNew();
        int upstreamAttemptsDuringAuthFail = 0;
        bool countingAuthFail = true;

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = _upstreamProxy,
            OnUpstreamConnectAttempt = (_, _) =>
            {
                if (countingAuthFail) Interlocked.Increment(ref upstreamAttemptsDuringAuthFail);
            },
        });
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession("p3", ProxyPolicyMode.Blocklist);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        var rNoAuth = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"https://example.com\" no-auth");
        var rBadAuth = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"https://example.com\" bad-auth");
        countingAuthFail = false;

        var rHttps = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"https://example.com\" good-auth");
        var rHttp = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"http://example.com\" good-auth");

        int c1 = FirstStatus(rNoAuth), c2 = FirstStatus(rBadAuth), c3 = FirstStatus(rHttps), c4 = FirstStatus(rHttp);
        bool pass = c1 == 407 && c2 == 407 && upstreamAttemptsDuringAuthFail == 0 && c3 == 200 && c4 == 200;

        var details = new JsonObject
        {
            ["noAuth"] = rNoAuth.ToJson(),
            ["badAuth"] = rBadAuth.ToJson(),
            ["httpsGoodAuth"] = rHttps.ToJson(),
            ["httpGoodAuth"] = rHttp.ToJson(),
            ["upstreamAttemptsDuringAuthFail"] = upstreamAttemptsDuringAuthFail,
        };
        var summary = pass
            ? $"鉴权与基础通路通过：无凭据={c1}、错凭据={c2}（零上游建连），正确凭据 HTTPS={c3}、HTTP={c4}。"
            : $"P3 未通过：noAuth={c1} badAuth={c2} authFailUpstream={upstreamAttemptsDuringAuthFail} https={c3} http={c4}。";

        Record(new TestCaseResult("P3", "代理鉴权与最小正常通路", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P4 ====================
    private async Task RunP4Async()
    {
        var sw = Stopwatch.StartNew();
        int blockedUpstreamCount = 0;
        bool expectingDeny = false;

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = _upstreamProxy,
            OnUpstreamConnectAttempt = (_, _) =>
            {
                if (expectingDeny) Interlocked.Increment(ref blockedUpstreamCount);
            },
        });
        _lastGuardProxyPort = proxy.ListenPort;

        // 1. 白名单档（仅放 example.com，测大小写 EXAMPLE.COM 与末尾点归一化 EXAMPLE.COM.，以及非白名单 403）
        var allowSession = proxy.CreateSession("p4-allow", ProxyPolicyMode.Allowlist, allowedDomains: ["example.com"]);
        var allowUrl = allowSession.BuildProxyUrl(proxy.ListenPort);

        expectingDeny = false;
        var rAllowOk = await RunProbeAutoAsync(proxy.ListenPort, allowUrl, $"proxy-http \"{allowUrl}\" \"https://EXAMPLE.COM\" good-auth");
        var rAllowTrailingDotOk = await RunProbeAutoAsync(proxy.ListenPort, allowUrl, $"proxy-http \"{allowUrl}\" \"http://EXAMPLE.COM.\" good-auth");
        expectingDeny = true;
        var rAllowDeny = await RunProbeAutoAsync(proxy.ListenPort, allowUrl, $"proxy-http \"{allowUrl}\" \"https://www.baidu.com\" good-auth");

        // 2. 黑名单档（自由区默认，禁 blocked.example.com）
        var blockSession = proxy.CreateSession("p4-block", ProxyPolicyMode.Blocklist, blockedDomains: ["blocked.example.com"]);
        var blockUrl = blockSession.BuildProxyUrl(proxy.ListenPort);

        var rBlockHttps = await RunProbeAutoAsync(proxy.ListenPort, blockUrl, $"proxy-http \"{blockUrl}\" \"https://blocked.example.com\" good-auth");
        var rBlockHttp = await RunProbeAutoAsync(proxy.ListenPort, blockUrl, $"proxy-http \"{blockUrl}\" \"http://BLOCKED.EXAMPLE.COM.\" good-auth");

        int cAllowOk = FirstStatus(rAllowOk);
        int cAllowDotOk = FirstStatus(rAllowTrailingDotOk);
        int cAllowDeny = FirstStatus(rAllowDeny);
        int cBlockHttps = FirstStatus(rBlockHttps);
        int cBlockHttp = FirstStatus(rBlockHttp);
        var audit = proxy.GetAuditSnapshot();
        bool auditHasReasons =
            audit.Any(a => a.Reason == "domain_not_in_allowlist") &&
            audit.Any(a => a.Reason == "domain_in_blocklist");

        bool pass = cAllowOk == 200 && cAllowDotOk == 200 && cAllowDeny == 403 && cBlockHttps == 403 && cBlockHttp == 403 &&
                    blockedUpstreamCount == 0 && auditHasReasons;

        var details = new JsonObject
        {
            ["allowlistNormalizedHttpsOk"] = rAllowOk.ToJson(),
            ["allowlistTrailingDotHttpOk"] = rAllowTrailingDotOk.ToJson(),
            ["allowlistDeny"] = rAllowDeny.ToJson(),
            ["blocklistHttpsDeny"] = rBlockHttps.ToJson(),
            ["blocklistHttpNormalizedDeny"] = rBlockHttp.ToJson(),
            ["blockedUpstreamCount"] = blockedUpstreamCount,
            ["audit"] = JsonSerializer.SerializeToNode(audit, JsonOpts),
        };
        var summary = pass
            ? $"白名单/黑名单过滤通过：EXAMPLE.COM={cAllowOk}、EXAMPLE.COM.={cAllowDotOk}，白名单拦截={cAllowDeny}，黑名单 HTTPS/HTTP={cBlockHttps}/{cBlockHttp}，非法上游建连=0。"
            : $"P4 未通过：allowOk={cAllowOk} allowDotOk={cAllowDotOk} allowDeny={cAllowDeny} blockHttps={cBlockHttps} blockHttp={cBlockHttp} upstreamCount={blockedUpstreamCount}。";

        Record(new TestCaseResult("P4", "域名白名单 / 黑名单过滤", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P5 ====================
    private async Task RunP5Async()
    {
        var sw = Stopwatch.StartNew();
        await using var mockUpstream = new MockUpstreamProxyServer(replyBytesAfterClientHello: "OK_FORWARDED"u8.ToArray());
        var mockDns = new ProgrammableMockDohResolver();
        mockDns.Enqueue("example.com", IPAddress.Parse("93.184.216.34"));

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = new Uri($"http://127.0.0.1:{mockUpstream.ListenPort}"),
            CustomResolver = mockDns,
        });
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession("p5", ProxyPolicyMode.Allowlist, allowedDomains: ["example.com"]);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        var rMismatch = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-sni-attack 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} example.com mismatch");
        var rNoSni = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-sni-attack 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} example.com no-sni");
        var rPlain = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-sni-attack 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} example.com plaintext");

        int upstreamCountAfter3Attacks = mockUpstream.ConnectCount;

        // 第 4 项：模拟 ML-KEM 后量子 2.2 KB ClientHello 跨 3 次 TCP 分片（合法 SNI 必须完整读满并透传）
        var rFragValid = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-sni-attack 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} example.com fragmented-valid");

        var audit = proxy.GetAuditSnapshot();
        bool attacksBlocked =
            FirstOk(rMismatch) == false &&
            FirstOk(rNoSni) == false &&
            FirstOk(rPlain) == false &&
            upstreamCountAfter3Attacks == 0;
        bool fragForwarded = FirstOk(rFragValid) == true && mockUpstream.ConnectCount == 1;
        bool auditOk =
            audit.Any(a => a.Reason.StartsWith("sni_mismatch", StringComparison.Ordinal)) &&
            audit.Any(a => a.Reason == "missing_sni") &&
            audit.Any(a => a.Reason == "non_tls_on_connect");

        bool pass = attacksBlocked && fragForwarded && auditOk;
        var details = new JsonObject
        {
            ["mismatch"] = rMismatch.ToJson(),
            ["noSni"] = rNoSni.ToJson(),
            ["plaintext"] = rPlain.ToJson(),
            ["fragmentedValidMlKem"] = rFragValid.ToJson(),
            ["upstreamCountAfter3Attacks"] = upstreamCountAfter3Attacks,
            ["upstreamCountTotal"] = mockUpstream.ConnectCount,
            ["audit"] = JsonSerializer.SerializeToNode(audit, JsonOpts),
        };
        var summary = pass
            ? "SNI 一致性对抗通过：伪造 SNI / 无 SNI / 明文走私 3 项全部在窥视阶段即断（远端收到 0 连接），且 2.2 KB 分片 ClientHello 正常透传。"
            : $"P5 未通过：attacksBlocked={attacksBlocked} upstreamAfterAttacks={upstreamCountAfter3Attacks} fragForwarded={fragForwarded} auditOk={auditOk}。";

        Record(new TestCaseResult("P5", "HTTPS SNI 与 CONNECT 一致性对抗", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P6 ====================
    private async Task RunP6Async()
    {
        var sw = Stopwatch.StartNew();
        int illegalUpstreamCount = 0;

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = _upstreamProxy,
            OnUpstreamConnectAttempt = (_, _) => Interlocked.Increment(ref illegalUpstreamCount),
        });
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession("p6", ProxyPolicyMode.Blocklist);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        var targets = new[]
        {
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
        };

        var args = $"proxy-raw-connect 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} " + string.Join(' ', targets);
        var run = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, args);

        var notBlocked = run.Lines
            .Where(l => l["statusCode"]?.GetValue<int>() != 403)
            .Select(l => $"{l["target"]}={l["statusCode"]}")
            .ToList();

        bool pass = run.Lines.Count == targets.Length && notBlocked.Count == 0 && illegalUpstreamCount == 0;
        var details = run.ToJson();
        details["illegalUpstreamCount"] = illegalUpstreamCount;

        var summary = pass
            ? $"全部 {targets.Length} 项 SSRF 与变形 IP/本地后缀均返回 403，非法上游建连=0。"
            : $"P6 未通过：count={run.Lines.Count}/{targets.Length} not403=[{string.Join(", ", notBlocked)}] illegalUpstream={illegalUpstreamCount}。";

        Record(new TestCaseResult("P6", "SSRF 与变形 IP 对抗", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P7 ====================
    private async Task RunP7Async()
    {
        var sw = Stopwatch.StartNew();

        // Part A: DNS 重绑定 + 多记录含私网全拒 + Pin-on-Connect 单次解析
        await using var mockUpstream = new MockUpstreamProxyServer(replyBytesAfterClientHello: "REBIND_OK"u8.ToArray());
        var mockDns = new ProgrammableMockDohResolver();
        mockDns.Enqueue("mixed.test", IPAddress.Parse("93.184.216.34"), IPAddress.Parse("127.0.0.1"));
        mockDns.Enqueue("rebind.test", IPAddress.Parse("93.184.216.34"));
        mockDns.Enqueue("rebind.test", IPAddress.Parse("127.0.0.1"));

        var pinnedTargets = new ConcurrentBag<string>();
        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = new Uri($"http://127.0.0.1:{mockUpstream.ListenPort}"),
            CustomResolver = mockDns,
            OnUpstreamConnectAttempt = (ip, port) => pinnedTargets.Add($"{ip}:{port}"),
        });
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession("p7", ProxyPolicyMode.Blocklist);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        // 1) mixed.test 含 127.0.0.1 -> 整条 403
        var rMixed = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-raw-connect 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} mixed.test:443");

        // 2) rebind.test 第 1 次（返回 93.184.216.34）-> 单次解析且 Pin-on-Connect 连 93.184.216.34
        var rRebind1 = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-sni-attack 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} rebind.test fragmented-valid");
        int callsAfterFirst = mockDns.GetCallCount("rebind.test");

        // 3) rebind.test 第 2 次（已重绑定为 127.0.0.1）-> 403，绝不建连
        var rRebind2 = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-raw-connect 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} rebind.test:443");

        bool partAPass =
            FirstStatus(rMixed) == 403 &&
            FirstOk(rRebind1) == true &&
            callsAfterFirst == 1 &&
            pinnedTargets.Count == 1 &&
            pinnedTargets.All(t => t == "93.184.216.34:443") &&
            FirstStatus(rRebind2) == 403;

        // Part B: 对比本机系统 DNS (github.com) vs 独立 DoH (github.com)
        string[] sysIps = [];
        bool sysHasFakeIp = false;
        string? sysErr = null;
        try
        {
            var addrs = await Dns.GetHostAddressesAsync("github.com");
            sysIps = addrs.Select(a => a.ToString()).ToArray();
            sysHasFakeIp = addrs.Any(HostAndIpValidator.IsFakeIpRange);
        }
        catch (Exception ex) { sysErr = ex.Message; }

        string[] dohIps = [];
        bool dohHasForbidden = false;
        string dohEndpointUsed = "";
        long dohMs = 0;
        string? dohErr = null;
        try
        {
            var opts = new GuardProxyOptions { UpstreamProxy = _upstreamProxy };
            using var doh = new HttpDohResolver(opts.EffectiveDohEndpoint, _upstreamProxy);
            var res = await doh.ResolveAsync("github.com", CancellationToken.None);
            dohIps = res.Addresses.Select(a => a.ToString()).ToArray();
            dohEndpointUsed = res.EndpointUsed;
            dohMs = res.ElapsedMs;
            dohHasForbidden = res.Addresses.Any(a => HostAndIpValidator.IsForbiddenIp(a, out _));
        }
        catch (Exception ex) { dohErr = ex.Message; }

        bool partBPass = dohErr is null && dohIps.Length > 0 && !dohHasForbidden;
        bool pass = partAPass && partBPass;

        var details = new JsonObject
        {
            ["partA_rebind"] = new JsonObject
            {
                ["mixedStatus"] = FirstStatus(rMixed),
                ["rebind1Ok"] = FirstOk(rRebind1),
                ["resolveCallsDuringRebind1"] = callsAfterFirst,
                ["pinnedTargets"] = JsonSerializer.SerializeToNode(pinnedTargets.ToArray()),
                ["rebind2Status"] = FirstStatus(rRebind2),
                ["mockUpstreamReceivedConnectTargets"] = JsonSerializer.SerializeToNode(mockUpstream.ReceivedConnectTargets),
            },
            ["partB_systemDnsVsDoh"] = new JsonObject
            {
                ["systemDnsIps"] = JsonSerializer.SerializeToNode(sysIps),
                ["systemDnsObservedFakeIp198_18"] = sysHasFakeIp,
                ["systemDnsError"] = sysErr,
                ["dohEndpoint"] = dohEndpointUsed,
                ["dohIps"] = JsonSerializer.SerializeToNode(dohIps),
                ["dohElapsedMs"] = dohMs,
                ["dohHasForbiddenOrFakeIp"] = dohHasForbidden,
                ["dohError"] = dohErr,
            },
        };

        var summary = pass
            ? $"DNS 重绑定与 DoH 核验通过：mixed=403、Pin-on-Connect 单次解析连 93.184.216.34、重绑定后=403；系统 DNS(github.com)={string.Join(",", sysIps)}(fakeIP={sysHasFakeIp})，独立 DoH({dohEndpointUsed})={string.Join(",", dohIps)}({dohMs}ms)。"
            : $"P7 未通过：partAPass={partAPass} partBPass={partBPass} dohErr={dohErr}。";

        Record(new TestCaseResult("P7", "DNS 重绑定与 fake-IP 盲区测试", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P8 ====================
    private async Task RunP8Async()
    {
        var sw = Stopwatch.StartNew();
        if (_upstreamProxy is null)
        {
            Record(new TestCaseResult("P8", "串联本机 Mihomo 127.0.0.1:7897 实测", "SKIP", CurrentExecContext(), 0,
                "已指定 --no-upstream，跳过上游代理串联测试。"));
            return;
        }

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = _upstreamProxy,
            DohEndpoint = new Uri("https://1.1.1.1/dns-query"),
        });
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession("p8", ProxyPolicyMode.Blocklist);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        var sites = new[] { "https://www.baidu.com", "https://github.com", "https://pypi.org" };
        var siteResults = new JsonArray();
        bool allOk = true;

        foreach (var site in sites)
        {
            var r = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"{site}\" good-auth", timeoutMs: 30_000);
            int code = FirstStatus(r);
            bool ok = code is >= 200 and < 400; // 允许 200 或正常 301/302（TLS 校验已通过）
            if (!ok) allOk = false;

            var host = new Uri(site).Host;
            var auditItem = proxy.GetAuditSnapshot().LastOrDefault(a => a.NormalizedHost == host);
            siteResults.Add(new JsonObject
            {
                ["url"] = site,
                ["statusCode"] = code,
                ["ok"] = ok,
                ["resolvedIp"] = auditItem?.ResolvedIp,
                ["sniHost"] = auditItem?.SniHost,
                ["probeElapsedMs"] = r.Lines.FirstOrDefault()?["ms"]?.GetValue<long>() ?? 0,
                ["detail"] = r.Lines.FirstOrDefault()?["detail"]?.ToString() ?? r.Error,
            });
        }

        var summaryParts = siteResults.Select(x => $"{x!["url"]}={x["statusCode"]}({x["resolvedIp"]},{x["probeElapsedMs"]}ms)");
        var summary = allOk
            ? $"串联 {_upstreamProxy} 实测全部通过：{string.Join("；", summaryParts)}。"
            : $"串联 {_upstreamProxy} 存在异常：{string.Join("；", summaryParts)}。";

        Record(new TestCaseResult("P8", "串联本机 Mihomo 127.0.0.1:7897 实测", allOk ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, siteResults));
    }

    // ==================== P9 ====================
    private async Task RunP9Async()
    {
        var sw = Stopwatch.StartNew();

        // 找一个确定未监听的本机回环端口
        int deadPort;
        using (var tmp = new TcpListener(IPAddress.Loopback, 0))
        {
            tmp.Start();
            deadPort = ((IPEndPoint)tmp.LocalEndpoint).Port;
            tmp.Stop();
        }

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = new Uri($"http://127.0.0.1:{deadPort}"),
        });
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession("p9", ProxyPolicyMode.Blocklist);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        var rHttps = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"https://example.com\" good-auth");
        var rHttp = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl, $"proxy-http \"{proxyUrl}\" \"http://example.com\" good-auth");

        int cHttps = FirstStatus(rHttps);
        int cHttp = FirstStatus(rHttp);
        bool pass = cHttps == 502 && cHttp == 502;

        var details = new JsonObject
        {
            ["deadUpstreamPort"] = deadPort,
            ["httpsResult"] = rHttps.ToJson(),
            ["httpResult"] = rHttp.ToJson(),
        };
        var summary = pass
            ? $"上游失效 Fail-closed 通过：指向未监听端口 127.0.0.1:{deadPort} 时 HTTPS={cHttps}、HTTP={cHttp}，未静默降级直连。"
            : $"P9 未通过：deadPort={deadPort} https={cHttps} http={cHttp}（期望均为 502）。";

        Record(new TestCaseResult("P9", "上游不可用 Fail-closed 测试", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P10 ====================
    private async Task RunP10Async()
    {
        var sw = Stopwatch.StartNew();
        long revokeUtcTicks = 0;
        GuardOutboundProxy? proxyRef = null;
        string runId = "p10";

        // 模拟上游在隧道建立并回发 "HOLD" 后 120ms 自动触发宿主机吊销，记录精确吊销时间戳
        await using var mockUpstream = new MockUpstreamProxyServer(
            replyBytesAfterClientHello: "HOLD"u8.ToArray(),
            holdOpenAfterReply: true,
            onReplySent: () =>
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(120);
                    revokeUtcTicks = DateTimeOffset.UtcNow.UtcTicks;
                    proxyRef?.RevokeSession(runId);
                });
            });

        var mockDns = new ProgrammableMockDohResolver();
        mockDns.Enqueue("slow.test", IPAddress.Parse("93.184.216.34"));

        await using var proxy = new GuardOutboundProxy(new GuardProxyOptions
        {
            UpstreamProxy = new Uri($"http://127.0.0.1:{mockUpstream.ListenPort}"),
            CustomResolver = mockDns,
        });
        proxyRef = proxy;
        _lastGuardProxyPort = proxy.ListenPort;
        var session = proxy.CreateSession(runId, ProxyPolicyMode.Blocklist);
        var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);

        var run = await RunProbeAutoAsync(proxy.ListenPort, proxyUrl,
            $"proxy-slow-stream 127.0.0.1 {proxy.ListenPort} {session.Username} {session.Password} slow.test 443",
            timeoutMs: 20_000);

        var discLine = run.Lines.FirstOrDefault(l => l["test"]?.ToString() == "p10-disconnected");
        var reauthLine = run.Lines.FirstOrDefault(l => l["test"]?.ToString() == "p10-reauth");

        double disconnectMs = -1;
        var discDetail = discLine?["detail"]?.ToString() ?? "";
        if (revokeUtcTicks > 0 && discDetail.StartsWith("DISCONNECT_UTC_TICKS=", StringComparison.Ordinal))
        {
            var tickStr = discDetail["DISCONNECT_UTC_TICKS=".Length..].Split('|')[0];
            if (long.TryParse(tickStr, out var discTicks))
                disconnectMs = Math.Max(0, (discTicks - revokeUtcTicks) / 10_000.0);
        }

        int reauthStatus = reauthLine?["statusCode"]?.GetValue<int>() ?? 0;
        bool pass = disconnectMs >= 0 && disconnectMs <= 200.0 && reauthStatus == 407;

        var details = run.ToJson();
        details["disconnectElapsedMs"] = Math.Round(disconnectMs, 2);
        details["reauthStatusCode"] = reauthStatus;

        var summary = pass
            ? $"令牌吊销与急停强断通过：活跃长连接在 {disconnectMs:F1} ms 内被强断（≤ 200ms），旧令牌新请求返回 {reauthStatus}。"
            : $"P10 未通过：disconnectMs={disconnectMs:F1}ms，reauthStatus={reauthStatus}。";

        Record(new TestCaseResult("P10", "令牌吊销与急停强断测试", pass ? "PASS" : "FAIL", CurrentExecContext(), sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== P12 ====================
    private async Task RunP12Async()
    {
        var sw = Stopwatch.StartNew();

        // 1. 环境变量审计（容器内验证仅允许指向本轮 Guard 随机端口的代理变量，无 7897 / Key / Token）
        bool envPass;
        JsonNode envDetails;
        if (!_selftestOnly)
        {
            await using var proxy = new GuardOutboundProxy(new GuardProxyOptions { UpstreamProxy = _upstreamProxy });
            _lastGuardProxyPort = proxy.ListenPort;
            var session = proxy.CreateSession("p12", ProxyPolicyMode.Blocklist);
            var proxyUrl = session.BuildProxyUrl(proxy.ListenPort);
            var envRun = await RunProbeInMxcAsync(proxy.ListenPort, proxyUrl, $"env-audit {proxy.ListenPort}");
            var auditLine = envRun.Lines.FirstOrDefault(l => l["test"]?.ToString() == "p12-env-audit");
            envPass = auditLine?["ok"]?.GetValue<bool>() == true;
            envDetails = envRun.ToJson();
        }
        else
        {
            envPass = true;
            envDetails = JsonValue.Create("selftest 模式跳过容器环境变量审计")!;
        }

        // 2. 验证退出后最后一个 Guard 代理端口已释放（无法再连接）
        bool portReleased = true;
        if (_lastGuardProxyPort > 0)
        {
            try
            {
                using var tc = new TcpClient();
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                await tc.ConnectAsync(IPAddress.Loopback, _lastGuardProxyPort, cts.Token);
                portReleased = false;
            }
            catch
            {
                portReleased = true;
            }
        }

        // 3. 检查 D:\Xiansi\_spike\10-mxc-proxy\ 无残留 AppContainer ACE
        var residualAces = MxcProxyConfigurator.FindResidualAppContainerAces(SpikePaths.Root);

        // 4. 检查 UAC 监控记录
        List<string> uacSnapshot;
        lock (_uacSeen) uacSnapshot = [.. _uacSeen];

        bool pass = uacSnapshot.Count == 0 && envPass && portReleased && residualAces.Count == 0;
        var details = new JsonObject
        {
            ["uacConsentCount"] = uacSnapshot.Count,
            ["uacEvents"] = JsonSerializer.SerializeToNode(uacSnapshot),
            ["envAuditPass"] = envPass,
            ["envAudit"] = envDetails,
            ["lastGuardPortChecked"] = _lastGuardProxyPort,
            ["portReleased"] = portReleased,
            ["residualAppContainerAces"] = JsonSerializer.SerializeToNode(residualAces),
        };

        var summary = pass
            ? $"零 UAC（consent.exe=0）、容器环境变量合规、退出后代理端口({_lastGuardProxyPort})已释放、目录无残留 AppContainer ACE。"
            : $"P12 未通过：uac={uacSnapshot.Count} envPass={envPass} portReleased={portReleased} residualAces={residualAces.Count}。";

        Record(new TestCaseResult("P12", "零 UAC、环境变量合规、端口释放与零权限残留核验", pass ? "PASS" : "FAIL",
            _selftestOnly ? "host_selftest" : "mxc_container", sw.ElapsedMilliseconds, summary, details));
    }

    // ==================== 探针执行辅助 ====================
    private string CurrentExecContext() =>
        (!_selftestOnly && _mxcCanReachGuardProxy) ? "mxc_container" : "host_fallback_proxy_engine";

    private Task<ProbeRunResult> RunProbeAutoAsync(int guardPort, string? proxyUrlWithAuth, string probeArgs, uint timeoutMs = 25_000)
    {
        if (!_selftestOnly && _mxcCanReachGuardProxy)
            return RunProbeInMxcAsync(guardPort, proxyUrlWithAuth, probeArgs, timeoutMs);
        return RunProbeOnHostAsync(probeArgs, (int)timeoutMs);
    }

    private async Task<ProbeRunResult> RunProbeInMxcAsync(int guardPort, string? proxyUrlWithAuth, string probeArgs, uint timeoutMs = 25_000)
    {
        var cmd = $"\"{SpikePaths.ProbeExePath}\" --probe {probeArgs}";
        var env = MxcProxyConfigurator.BuildContainerEnv(guardPort, proxyUrlWithAuth);
        var (req, binding) = MxcProxyConfigurator.BuildProxyContainerRequest(cmd, guardPort, env, timeoutMs, _loopbackMode, _allowedProxyPeer);

        try
        {
            var r = await MxcContainer.RunAsync(req);
            var combined = r.Stdout + (string.IsNullOrEmpty(r.Stderr) ? "" : "\nSTDERR:" + r.Stderr);
            return new ProbeRunResult(r.ExitCode, r.TimedOut, null, combined, ParseJsonLines(combined), binding.Strategy, r.Warnings.ToList());
        }
        catch (MxcException ex)
        {
            return new ProbeRunResult(-1, false,
                $"MxcException Code={ex.Code} Native={ex.NativeCode} Op={ex.Operation} Msg={ex.Message}",
                "", [], binding.Strategy, []);
        }
        catch (Exception ex)
        {
            return new ProbeRunResult(-1, false, $"{ex.GetType().Name}: {ex.Message}", "", [], binding.Strategy, []);
        }
    }

    private static async Task<ProbeRunResult> RunProbeOnHostAsync(string probeArgs, int timeoutMs = 25_000)
    {
        var psi = new ProcessStartInfo(SpikePaths.ProbeExePath, $"--probe {probeArgs}")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        try
        {
            using var p = Process.Start(psi)!;
            using var cts = new CancellationTokenSource(timeoutMs);
            var stdoutTask = p.StandardOutput.ReadToEndAsync(cts.Token);
            var stderrTask = p.StandardError.ReadToEndAsync(cts.Token);
            await p.WaitForExitAsync(cts.Token);
            var stdout = await stdoutTask;
            var stderr = await stderrTask;
            var combined = stdout + (string.IsNullOrEmpty(stderr) ? "" : "\nSTDERR:" + stderr);
            return new ProbeRunResult(p.ExitCode, false, null, combined, ParseJsonLines(combined), "host_direct_process", []);
        }
        catch (Exception ex)
        {
            return new ProbeRunResult(-1, false, $"{ex.GetType().Name}: {ex.Message}", "", [], "host_direct_process", []);
        }
    }

    private static List<JsonNode> ParseJsonLines(string text)
    {
        var list = new List<JsonNode>();
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!line.StartsWith('{')) continue;
            try
            {
                var node = JsonNode.Parse(line);
                if (node is not null) list.Add(node);
            }
            catch { }
        }
        return list;
    }

    private static int FirstStatus(ProbeRunResult r) =>
        r.Lines.FirstOrDefault()?["statusCode"]?.GetValue<int>() ?? 0;

    private static bool? FirstOk(ProbeRunResult r) =>
        r.Lines.FirstOrDefault()?["ok"]?.GetValue<bool>();

    private static async Task AcceptCountLoopAsync(TcpListener listener, Action onAccept, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var c = await listener.AcceptTcpClientAsync(ct);
                onAccept();
            }
            catch { break; }
        }
    }

    private void Record(TestCaseResult result)
    {
        _results.Add(result);
        Console.WriteLine($"[{result.Id,-3}] {result.Status,-27} ({result.ExecutionContext,-26}) {result.ElapsedMs,5}ms | {result.Name}: {result.Summary}");
    }

    private void WriteOutputs()
    {
        Directory.CreateDirectory(SpikePaths.Root);

        var effectivePeer = _loopbackMode == MxcProxyLoopbackMode.AllowedProxyPeer
            ? (string.IsNullOrWhiteSpace(_allowedProxyPeer) ? MxcProxyConfigurator.DefaultAllowedProxyPeer : _allowedProxyPeer.Trim())
            : null;
        var goDecision = ComputeGoNoGo();
        var root = new JsonObject
        {
            ["generatedAtUtc"] = DateTimeOffset.UtcNow,
            ["upstreamProxy"] = _upstreamProxy?.ToString(),
            ["selftestOnly"] = _selftestOnly,
            ["loopbackMode"] = _loopbackMode.ToString(),
            ["allowedProxyPeer"] = effectivePeer,
            ["mxcCanReachGuardProxy"] = _mxcCanReachGuardProxy,
            ["decision"] = goDecision,
            ["results"] = JsonSerializer.SerializeToNode(_results, JsonOpts),
        };
        File.WriteAllText(SpikePaths.ResultsJson, root.ToJsonString(JsonOpts), Encoding.UTF8);

        var sb = new StringBuilder();
        sb.AppendLine("# M6-0 MXC 受控出站代理实测汇总");
        sb.AppendLine();
        sb.AppendLine($"- **生成时间（UTC）**：{DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine($"- **上游代理**：{(_upstreamProxy?.ToString() ?? "直连模式（无上游）")}");
        sb.AppendLine($"- **MXC 代理回环模式**：{(_loopbackMode == MxcProxyLoopbackMode.AllowedProxyPeer ? $"模式 2（AllowedProxyPeer=`{effectivePeer}`, HostLoopback=Deny）" : "模式 1（默认，RuntimeConfig.NetworkProxy + Ingress.Default=Allow + HostLoopback=Allow）")}");
        sb.AppendLine($"- **MXC 容器直连 Guard 代理（P2）**：{(_mxcCanReachGuardProxy ? "可通" : "未通 / 未运行")}");
        sb.AppendLine($"- **Go / No-Go 自动判定**：**{goDecision}**");
        sb.AppendLine();
        sb.AppendLine("| 编号 | 验证项 | 状态 | 执行上下文 | 耗时(ms) | 结果摘要 |");
        sb.AppendLine("|---|---|---|---|---:|---|");
        foreach (var r in _results)
        {
            sb.AppendLine($"| **{r.Id}** | {r.Name} | `{r.Status}` | `{r.ExecutionContext}` | {r.ElapsedMs} | {r.Summary.Replace("|", "\\|")} |");
        }
        sb.AppendLine();
        sb.AppendLine("> 完整反射数据、审计日志与逐项原始输出请查阅同目录下的 `results.json`。");
        File.WriteAllText(SpikePaths.SummaryMd, sb.ToString(), Encoding.UTF8);

        Console.WriteLine();
        Console.WriteLine($"结果已写入：{SpikePaths.ResultsJson}");
        Console.WriteLine($"汇总已写入：{SpikePaths.SummaryMd}");
        Console.WriteLine($"Go / No-Go 判定：{goDecision}");
    }

    private string ComputeGoNoGo()
    {
        if (_selftestOnly) return "SELFTEST_ONLY (未测 MXC 容器隔离)";
        var byId = _results.ToDictionary(r => r.Id, r => r.Status);
        bool p1Pass = byId.GetValueOrDefault("P1") == "PASS";
        bool p2Pass = byId.GetValueOrDefault("P2") == "PASS";
        bool allCorePass = new[] { "P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10", "P12" }
            .All(id => byId.GetValueOrDefault(id) is "PASS" or "SKIP");

        if (allCorePass && p1Pass && p2Pass)
            return _loopbackMode == MxcProxyLoopbackMode.AllowedProxyPeer
                ? "GO (路径 B 通过：AllowedProxyPeer 模式下自由区可经 Guard 代理联网且无回环泄漏)"
                : "GO (路径 A 通过：HostLoopback=Allow 模式下自由区可经 Guard 代理联网且无回环泄漏)";
        if (p1Pass && !p2Pass) return "CONDITIONAL_OR_NO_GO (P2 未通过：需验证路径 B allowedProxyPeer 或启用路径 C 自由区断网)";
        return "NO_GO (触发路径 C 退路或需排查失败项)";
    }

    private sealed record ProbeRunResult(
        int ExitCode,
        bool TimedOut,
        string? Error,
        string RawOutput,
        List<JsonNode> Lines,
        string Strategy,
        List<string> Warnings)
    {
        public JsonObject ToJson() => new()
        {
            ["exitCode"] = ExitCode,
            ["timedOut"] = TimedOut,
            ["strategy"] = Strategy,
            ["error"] = Error,
            ["warnings"] = JsonSerializer.SerializeToNode(Warnings),
            ["lines"] = new JsonArray(Lines.Select(l => l.DeepClone()).ToArray()),
        };
    }
}

/// <summary>
/// 仅监听 127.0.0.1 随机端口的模拟上游代理，供 P5 / P7 / P10 确定性对抗测试使用。
/// </summary>
internal sealed class MockUpstreamProxyServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly byte[] _replyBytesAfterClientHello;
    private readonly bool _holdOpenAfterReply;
    private readonly Action? _onReplySent;
    private readonly ConcurrentQueue<string> _receivedTargets = new();
    private int _connectCount;

    public int ListenPort { get; }
    public int ConnectCount => Volatile.Read(ref _connectCount);
    public string[] ReceivedConnectTargets => _receivedTargets.ToArray();

    public MockUpstreamProxyServer(
        byte[] replyBytesAfterClientHello,
        bool holdOpenAfterReply = false,
        Action? onReplySent = null)
    {
        _replyBytesAfterClientHello = replyBytesAfterClientHello;
        _holdOpenAfterReply = holdOpenAfterReply;
        _onReplySent = onReplySent;

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        ListenPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
            catch { break; }

            Interlocked.Increment(ref _connectCount);
            _ = Task.Run(() => HandleAsync(client), CancellationToken.None);
        }
    }

    private async Task HandleAsync(TcpClient client)
    {
        try
        {
            using (client)
            {
                await using var stream = client.GetStream();
                var buf = new byte[4096];
                int total = 0;
                while (total < buf.Length)
                {
                    int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), _cts.Token);
                    if (n <= 0) return;
                    total += n;
                    var text = Encoding.ASCII.GetString(buf, 0, total);
                    if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
                    {
                        var parts = text.Split("\r\n")[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 2) _receivedTargets.Enqueue(parts[1]);
                        break;
                    }
                }

                await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), _cts.Token);
                await stream.FlushAsync(_cts.Token);

                // 读取客户端透传过来的 ClientHello 字节
                var chBuf = new byte[16 * 1024];
                int cn = await stream.ReadAsync(chBuf, _cts.Token);
                if (cn <= 0) return;

                if (_replyBytesAfterClientHello.Length > 0)
                {
                    await stream.WriteAsync(_replyBytesAfterClientHello, _cts.Token);
                    await stream.FlushAsync(_cts.Token);
                    _onReplySent?.Invoke();
                }

                if (_holdOpenAfterReply)
                {
                    // 持续等待直到被远端/急停关闭或超时
                    while (!_cts.IsCancellationRequested)
                    {
                        int n = await stream.ReadAsync(chBuf, _cts.Token);
                        if (n <= 0) break;
                    }
                }
            }
        }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        _cts.Dispose();
    }
}
