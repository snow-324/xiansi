using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Bilibili;
using Xiansi.Guard.Policy.Bilibili;
using Xunit;

namespace Xiansi.Guard.Tests.Bilibili;

/// <summary>
/// B 站真实持久化平台浏览器执行器单测与对抗测试：
/// - 默认脚本路径自动解析（彻底消除 playwright_worker_not_configured）
/// - 硬红线：禁止触碰用户真实浏览器 Profile、严守 *.bilibili.com 域名白名单
/// - 风控（-352 / -412 / 滑块验证码）触发熔断冷却
/// - 交互式 login_start 保活与急停 KillActive 强杀 JobObject 进程树
/// - 执行脚本静态安全红线检查（零 --no-sandbox / 零键鼠注入 / 零公网监听）
/// </summary>
public sealed class BilibiliPlatformBrowserTransportTests : IDisposable
{
    private readonly string _tempDir;

    public BilibiliPlatformBrowserTransportTests()
    {
        _tempDir = Path.Combine(@"D:\Xiansi\_spike\bili-browser-tests", Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void DefaultConstructor_AutoResolvesBundledWorkerScript()
    {
        var transport = new ChromiumPlaywrightTransport();
        Assert.False(string.IsNullOrWhiteSpace(transport.WorkerScriptPath));
        Assert.True(File.Exists(transport.WorkerScriptPath), $"Resolved worker script not found: {transport.WorkerScriptPath}");
        Assert.EndsWith(ChromiumPlaywrightTransport.WorkerFileName, transport.WorkerScriptPath, StringComparison.OrdinalIgnoreCase);

        // 也验证从模拟发布目录解析
        var fakePublishDir = Path.Combine(_tempDir, "publish-guard");
        var workerDir = Path.Combine(fakePublishDir, "Bilibili", "Workers");
        Directory.CreateDirectory(workerDir);
        var fakeWorker = Path.Combine(workerDir, ChromiumPlaywrightTransport.WorkerFileName);
        File.WriteAllText(fakeWorker, "// stub", Encoding.UTF8);

        var resolved = ChromiumPlaywrightTransport.ResolveWorkerScriptPath(configuredPath: null, baseDir: fakePublishDir);
        Assert.Equal(Path.GetFullPath(fakeWorker), resolved);
    }

    [Fact]
    public async Task ExplicitMissingWorkerScript_ReturnsNotConfiguredError()
    {
        var ct = TestContext.Current.CancellationToken;
        var missingPath = Path.Combine(_tempDir, "does-not-exist.mjs");
        var transport = new ChromiumPlaywrightTransport(workerScriptPath: missingPath);
        Assert.Null(transport.WorkerScriptPath);

        var profileDir = Path.Combine(_tempDir, "isolated_profile");
        using var doc = await transport.ExecuteAsync(profileDir, "login_status", ChromiumBilibiliPlatformBrowser.HomeUrl, new { }, ct);
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("playwright_worker_not_configured", doc.RootElement.GetProperty("error_code").GetString());
    }

    [Theory]
    [InlineData(@"C:\Users\Owner\AppData\Local\Google\Chrome\User Data")]
    [InlineData(@"C:\Users\Owner\AppData\Local\Google\Chrome\User Data\Default")]
    [InlineData(@"C:\Users\Owner\AppData\Local\Microsoft\Edge\User Data\Profile 1")]
    [InlineData(@"C:\Users\Owner\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default")]
    [InlineData(@"C:\Users\Owner\AppData\Local\BraveSoftware\Brave-Browser\User Data")]
    public async Task RealUserBrowserProfileDirectory_IsStrictlyForbidden(string realProfilePath)
    {
        var ct = TestContext.Current.CancellationToken;
        Assert.True(ChromiumPlaywrightTransport.IsRealBrowserProfileDirectory(realProfilePath));

        var transport = new ChromiumPlaywrightTransport();
        using var doc = await transport.ExecuteAsync(realProfilePath, "login_status", ChromiumBilibiliPlatformBrowser.HomeUrl, new { }, ct);
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("real_browser_profile_forbidden", doc.RootElement.GetProperty("error_code").GetString());
    }

    [Theory]
    [InlineData("https://evil.example.com/bilibili.com", "bili_host_not_allowed")]
    [InlineData("https://bilibili.com.evil.test/", "bili_host_not_allowed")]
    [InlineData("http://www.bilibili.com/", "scheme_not_allowed:http")]
    [InlineData("file:///C:/Windows/win.ini", "scheme_not_allowed:file")]
    [InlineData("https://user:pass@www.bilibili.com/", "url_userinfo_forbidden")]
    public async Task NonWhitelistTargetUrl_IsBlockedBeforeLaunchingProcess(string maliciousUrl, string expectedCode)
    {
        var ct = TestContext.Current.CancellationToken;
        var transport = new ChromiumPlaywrightTransport();
        var profileDir = Path.Combine(_tempDir, "isolated_profile");
        using var doc = await transport.ExecuteAsync(profileDir, "login_status", maliciousUrl, new { }, ct);
        Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(expectedCode, doc.RootElement.GetProperty("error_code").GetString());
    }

    [Fact]
    public async Task BundledWorkerScript_IndependentlyEnforcesWhitelistAndProfileIsolation()
    {
        var ct = TestContext.Current.CancellationToken;
        var workerPath = ChromiumPlaywrightTransport.ResolveWorkerScriptPath();
        Assert.NotNull(workerPath);

        // 1) 直接向真实脚本喂非白名单 URL，脚本自身必须拒绝（不依赖 C# 层）
        var badUrlReq = JsonSerializer.Serialize(new
        {
            action = "login_status",
            target_url = "https://evil.example.com/",
            profile_dir = Path.Combine(_tempDir, "isolated_profile"),
            browser_executable = "msedge.exe",
            allow_loopback_for_test = false,
            payload = new { },
        });
        using (var doc = await RunNodeWorkerRawAsync(workerPath!, badUrlReq, ct))
        {
            Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("bili_host_not_allowed", doc.RootElement.GetProperty("error_code").GetString());
        }

        // 2) 直接向真实脚本喂真实 Edge Profile 目录，脚本自身必须拒绝
        var realProfileReq = JsonSerializer.Serialize(new
        {
            action = "login_status",
            target_url = "https://www.bilibili.com/",
            profile_dir = @"C:\Users\Owner\AppData\Local\Microsoft\Edge\User Data",
            browser_executable = "msedge.exe",
            allow_loopback_for_test = false,
            payload = new { },
        });
        using (var doc = await RunNodeWorkerRawAsync(workerPath!, realProfileReq, ct))
        {
            Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("real_browser_profile_forbidden", doc.RootElement.GetProperty("error_code").GetString());
        }
    }

    [Fact]
    public async Task RiskControlErrorFromWorker_TripsCircuitBreakerAndBlocksSubsequentCalls()
    {
        var ct = TestContext.Current.CancellationToken;
        var stubWorker = Path.Combine(_tempDir, "risk-stub.mjs");
        File.WriteAllText(
            stubWorker,
            """
            const chunks = [];
            process.stdin.on('data', c => chunks.push(c));
            process.stdin.on('end', () => {
              const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));
              if (req.action === 'like') {
                process.stdout.write(JSON.stringify({ ok: false, api_code: -352, http_status: 200, captcha_detected: true, error_code: 'bili_risk_control', error_message: 'geetest slider' }) + '\n');
              } else {
                process.stdout.write(JSON.stringify({ ok: true, logged_in: true, mid: 1001, username: '小号测试' }) + '\n');
              }
            });
            """,
            Encoding.UTF8);

        var breaker = new BilibiliCircuitBreaker(cooldownDuration: TimeSpan.FromMinutes(15));
        var transport = new ChromiumPlaywrightTransport(workerScriptPath: stubWorker);
        var profileDir = Path.Combine(_tempDir, "isolated_profile");
        var browser = new ChromiumBilibiliPlatformBrowser(profileDir, breaker, transport);

        var likeRes = await browser.LikeVideoAsync("BV1xx411c7mD", ct);
        Assert.False(likeRes.Ok);
        Assert.Equal("bili_risk_cooldown", likeRes.ErrorCode);
        Assert.True(likeRes.CaptchaDetected);
        Assert.Equal(-352, likeRes.ApiCode);
        Assert.True(breaker.GetState().InCooldown);

        // 熔断期内后续动作立刻被挡，不再启动 worker
        var followRes = await browser.FollowUserAsync(12345, ct);
        Assert.False(followRes.Ok);
        Assert.Equal("bili_risk_cooldown", followRes.ErrorCode);
    }

    [Fact]
    public async Task InteractiveLoginStart_StaysAlivePassesCdpWsAndIsKilledByEmergencyStop()
    {
        var ct = TestContext.Current.CancellationToken;
        var pidFile = Path.Combine(_tempDir, "login.pid");
        var wsCaptureFile = Path.Combine(_tempDir, "captured-ws.txt");
        var stubWorker = Path.Combine(_tempDir, "interactive-login-stub.mjs");
        File.WriteAllText(
            stubWorker,
            $$"""
            import fs from 'node:fs';
            const chunks = [];
            process.stdin.on('data', c => chunks.push(c));
            process.stdin.on('end', () => {
              const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));
              if (req.action === 'login_start') {
                fs.writeFileSync({{JsonSerializer.Serialize(pidFile)}}, String(process.pid), 'utf8');
                process.stdout.write(JSON.stringify({
                  ok: true,
                  qr_url: req.target_url,
                  session_hint: '请扫码登录',
                  cdp_ws_url: 'ws://127.0.0.1:59999/devtools/browser/test',
                  keep_alive: true
                }) + '\n');
                setInterval(() => {}, 10000);
                return;
              }
              if (req.action === 'login_status') {
                fs.writeFileSync({{JsonSerializer.Serialize(wsCaptureFile)}}, String(req.cdp_ws_url || ''), 'utf8');
                process.stdout.write(JSON.stringify({ ok: true, logged_in: true, mid: 8888, username: '扫码小号' }) + '\n');
              }
            });
            """,
            Encoding.UTF8);

        var breaker = new BilibiliCircuitBreaker();
        var transport = new ChromiumPlaywrightTransport(workerScriptPath: stubWorker);
        var profileDir = Path.Combine(_tempDir, "isolated_profile");
        var browser = new ChromiumBilibiliPlatformBrowser(profileDir, breaker, transport);

        try
        {
            var start = await browser.StartQrLoginAsync(ct);
            Assert.True(start.Ok);
            Assert.Equal(ChromiumBilibiliPlatformBrowser.LoginUrl, start.QrUrl);
            Assert.Equal("请扫码登录", start.SessionHint);

            Assert.True(File.Exists(pidFile));
            var loginPid = int.Parse(File.ReadAllText(pidFile).Trim());
            using var loginProc = Process.GetProcessById(loginPid);
            Assert.False(loginProc.HasExited);

            // 登录窗口存活期间查询 login_status，应自动复用内部 cdp_ws_url 避免 Profile 锁冲突
            var status = await browser.GetLoginStatusAsync(ct);
            Assert.True(status.Ok);
            Assert.True(status.LoggedIn);
            Assert.Equal(8888, status.Mid);
            Assert.Equal("扫码小号", status.Username);
            Assert.Equal("ws://127.0.0.1:59999/devtools/browser/test", File.ReadAllText(wsCaptureFile).Trim());

            // 急停 KillActive 必须立刻强杀保活的交互登录进程树
            browser.KillActive();
            var exited = loginProc.WaitForExit(5000);
            Assert.True(exited, "Interactive login worker should be terminated immediately by KillActive()");
        }
        finally
        {
            browser.KillActive();
        }
    }

    [Fact]
    public void BundledWorkerScript_ObeysStaticSecurityRedlines()
    {
        var workerPath = ChromiumPlaywrightTransport.ResolveWorkerScriptPath();
        Assert.NotNull(workerPath);
        var source = File.ReadAllText(workerPath!, Encoding.UTF8);

        // 不得出现 --no-sandbox（检查实际参数字符串）
        Assert.DoesNotContain("'--no-sandbox'", source, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"--no-sandbox\"", source, StringComparison.OrdinalIgnoreCase);
        // 零公网监听
        Assert.DoesNotContain("0.0.0.0", source, StringComparison.Ordinal);
        // 零输入注入 API
        Assert.DoesNotContain("SendInput", source, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SetCursorPos", source, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SetWindowsHookEx", source, StringComparison.OrdinalIgnoreCase);
        // 保留必要护栏
        Assert.Contains("real_browser_profile_forbidden", source, StringComparison.Ordinal);
        Assert.Contains("bili_host_not_allowed", source, StringComparison.Ordinal);
        Assert.Contains("ai_disclosure_control_missing", source, StringComparison.Ordinal);
    }

    private static async Task<JsonDocument> RunNodeWorkerRawAsync(string workerPath, string reqJson, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "node",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(workerPath);

        using var proc = Process.Start(psi)!;
        await proc.StandardInput.WriteLineAsync(reqJson.AsMemory(), ct);
        proc.StandardInput.Close();
        var stdout = await proc.StandardOutput.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        return JsonDocument.Parse(stdout);
    }
}
