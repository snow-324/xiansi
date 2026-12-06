using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Bilibili;
using Xiansi.Guard.Browser;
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

    [Fact]
    public void ChromiumLocator_PrefersChromeOverEdge_AndPlaywrightChromiumBeforeEdgeFallback()
    {
        const string pf = @"C:\Program Files";
        const string pf86 = @"C:\Program Files (x86)";
        const string localApp = @"C:\Users\Owner\AppData\Local";
        const string chromeExe = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        const string pwRoot = @"C:\Users\Owner\AppData\Local\ms-playwright";
        const string pwRevDir = @"C:\Users\Owner\AppData\Local\ms-playwright\chromium-1148";
        const string pwExe = @"C:\Users\Owner\AppData\Local\ms-playwright\chromium-1148\chrome-win\chrome.exe";
        const string edgeExe = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";

        // 1) Chrome 与 Edge 同时存在时，必须优先选用 Chrome（杜绝 Windows Edge 微软账号静默签入）
        var bothPresent = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { chromeExe, edgeExe, pwExe };
        var picked1 = ChromiumLocator.FindPlatformBrowser(
            preferredPath: null,
            fileExists: bothPresent.Contains,
            directoryExists: d => string.Equals(d, pwRoot, StringComparison.OrdinalIgnoreCase),
            enumeratePlaywrightChromiumDirs: _ => [pwRevDir],
            programFiles: pf,
            programFilesX86: pf86,
            localAppData: localApp,
            playwrightBrowsersPath: null);
        Assert.Equal(chromeExe, picked1);

        // 2) 无 Chrome 但存在 Playwright Chromium 与 Edge 时，优先 Playwright Chromium
        var pwAndEdge = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { pwExe, edgeExe };
        var picked2 = ChromiumLocator.FindPlatformBrowser(
            preferredPath: null,
            fileExists: pwAndEdge.Contains,
            directoryExists: d => string.Equals(d, pwRoot, StringComparison.OrdinalIgnoreCase),
            enumeratePlaywrightChromiumDirs: _ => [pwRevDir],
            programFiles: pf,
            programFilesX86: pf86,
            localAppData: localApp,
            playwrightBrowsersPath: null);
        Assert.Equal(pwExe, picked2);

        // 3) 仅当无 Chrome 与 Playwright Chromium 时，才回退到 Edge
        var onlyEdge = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { edgeExe };
        var picked3 = ChromiumLocator.FindPlatformBrowser(
            preferredPath: null,
            fileExists: onlyEdge.Contains,
            directoryExists: _ => false,
            enumeratePlaywrightChromiumDirs: _ => [],
            programFiles: pf,
            programFilesX86: pf86,
            localAppData: localApp,
            playwrightBrowsersPath: null);
        Assert.Equal(edgeExe, picked3);
    }

    [Fact]
    public async Task WorkerScript_EdgeFallbackIsolationArgsAndPreferences_DisableAutoSignInWithoutNoSandbox()
    {
        var ct = TestContext.Current.CancellationToken;
        var workerPath = ChromiumPlaywrightTransport.ResolveWorkerScriptPath();
        Assert.NotNull(workerPath);

        var profileDir = Path.Combine(_tempDir, "iso_prefs_profile");
        var defaultDir = Path.Combine(profileDir, "Default");
        var networkDir = Path.Combine(defaultDir, "Network");
        Directory.CreateDirectory(networkDir);
        var cookieFile = Path.Combine(networkDir, "Cookies");
        File.WriteAllText(cookieFile, "keep-bili-cookies", Encoding.UTF8);
        File.WriteAllText(Path.Combine(defaultDir, "Preferences"), """{"custom_keep":"yes"}""", Encoding.UTF8);

        var probeScript = Path.Combine(_tempDir, "probe-isolation.mjs");
        var workerUrl = new Uri(Path.GetFullPath(workerPath!)).AbsoluteUri;
        File.WriteAllText(
            probeScript,
            $$"""
            import fs from 'node:fs';
            import { buildLaunchArgs, ensureIsolatedProfilePreferences } from {{JsonSerializer.Serialize(workerUrl)}};
            const profileDir = {{JsonSerializer.Serialize(profileDir)}};
            const headedArgs = buildLaunchArgs(profileDir, true, 'https://passport.bilibili.com/login');
            const prefsPath = ensureIsolatedProfilePreferences(profileDir);
            const prefs = JSON.parse(fs.readFileSync(prefsPath, 'utf8'));
            let realBlocked = false;
            try {
              ensureIsolatedProfilePreferences('C:\\Users\\Owner\\AppData\\Local\\Microsoft\\Edge\\User Data');
            } catch (e) {
              realBlocked = String(e.message || e).includes('real_browser_profile_forbidden');
            }
            process.stdout.write(JSON.stringify({ headedArgs, prefs, realBlocked }) + '\n');
            """,
            Encoding.UTF8);

        var psi = new ProcessStartInfo
        {
            FileName = "node",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(probeScript);
        using var proc = Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync(ct);
        var stderr = await proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        Assert.True(proc.ExitCode == 0, $"Node probe failed: {stderr}");

        using var doc = JsonDocument.Parse(stdout);
        var root = doc.RootElement;
        var args = root.GetProperty("headedArgs").EnumerateArray().Select(x => x.GetString()!).ToList();

        // 必含禁自动签入、禁云同步、禁密码管理器参数，且绝不含 --no-sandbox
        Assert.Contains("--disable-sync", args);
        Assert.Contains("--disable-component-update", args);
        Assert.Contains("--no-first-run", args);
        Assert.Contains("--no-default-browser-check", args);
        Assert.Contains("--password-store=basic", args);
        Assert.DoesNotContain(args, a => a.Contains("--no-sandbox", StringComparison.OrdinalIgnoreCase));

        var disableFeaturesArg = Assert.Single(args, a => a.StartsWith("--disable-features=", StringComparison.Ordinal));
        foreach (var feat in new[]
        {
            "msEdgeAutoSignIn",
            "msImplicitSignIn",
            "msExplicitSignIn",
            "msAccountConsistency",
            "msEdgeSync",
            "EdgeAutoSignIn",
            "SigninIntercept",
            "AutofillServerCommunication",
        })
        {
            Assert.Contains(feat, disableFeaturesArg, StringComparison.Ordinal);
        }

        // Default\Preferences 明确禁用自动登录与云同步，且保留已有偏好与 B 站 Cookie 文件
        var prefs = root.GetProperty("prefs");
        Assert.False(prefs.GetProperty("signin").GetProperty("allowed").GetBoolean());
        Assert.False(prefs.GetProperty("signin").GetProperty("allowed_on_next_startup").GetBoolean());
        Assert.False(prefs.GetProperty("browser").GetProperty("signin").GetProperty("allowed").GetBoolean());
        Assert.True(prefs.GetProperty("sync").GetProperty("disabled").GetBoolean());
        Assert.Equal("yes", prefs.GetProperty("custom_keep").GetString());
        Assert.Equal("keep-bili-cookies", File.ReadAllText(cookieFile, Encoding.UTF8));

        // 对抗：向真实 Edge Profile 写入 Preferences 必须被拒绝
        Assert.True(root.GetProperty("realBlocked").GetBoolean());
    }

    [Fact]
    public async Task LoginStatus_OnEmptyProfile_ReturnsLoggedOutInMillisecondsWithoutSpawningBrowser()
    {
        var ct = TestContext.Current.CancellationToken;
        var spawnedSentinel = Path.Combine(_tempDir, "worker-was-spawned.txt");
        var stubWorker = Path.Combine(_tempDir, "should-not-run.mjs");
        File.WriteAllText(
            stubWorker,
            $$"""
            import fs from 'node:fs';
            fs.writeFileSync({{JsonSerializer.Serialize(spawnedSentinel)}}, 'spawned', 'utf8');
            process.stdout.write(JSON.stringify({ ok: true, logged_in: true, mid: 1, username: 'oops' }) + '\n');
            """,
            Encoding.UTF8);

        var emptyProfile = Path.Combine(_tempDir, "brand_new_empty_profile");
        var transport = new ChromiumPlaywrightTransport(workerScriptPath: stubWorker);
        var breaker = new BilibiliCircuitBreaker();
        var browser = new ChromiumBilibiliPlatformBrowser(emptyProfile, breaker, transport);

        var sw = Stopwatch.StartNew();
        var status = await browser.GetLoginStatusAsync(ct);
        sw.Stop();

        Assert.True(status.Ok);
        Assert.False(status.LoggedIn);
        Assert.False(File.Exists(spawnedSentinel), "Empty profile login_status must not spawn worker/browser");
        Assert.True(sw.ElapsedMilliseconds < 2000, $"Expected millisecond fast-path, got {sw.ElapsedMilliseconds}ms");

        // 也验证直接调用真实 worker 脚本时，空 Profile 同样零启浏览器毫秒返回
        var realWorkerPath = ChromiumPlaywrightTransport.ResolveWorkerScriptPath()!;
        var rawReq = JsonSerializer.Serialize(new
        {
            action = "login_status",
            target_url = "https://www.bilibili.com/",
            profile_dir = emptyProfile,
            browser_executable = "nonexistent-browser.exe",
            allow_loopback_for_test = false,
            payload = new { },
        });
        using var doc = await RunNodeWorkerRawAsync(realWorkerPath, rawReq, ct);
        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.False(doc.RootElement.GetProperty("logged_in").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("fast_path").GetBoolean());
    }

    [Fact]
    public async Task LoginStatus_WithPersistedCookies_CallsWorkerAndUsesShortCacheUntilInvalidated()
    {
        var ct = TestContext.Current.CancellationToken;
        var countFile = Path.Combine(_tempDir, "call-count.txt");
        var stubWorker = Path.Combine(_tempDir, "cookie-status-stub.mjs");
        File.WriteAllText(
            stubWorker,
            $$"""
            import fs from 'node:fs';
            const countFile = {{JsonSerializer.Serialize(countFile)}};
            const prev = fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, 'utf8').trim()) || 0 : 0;
            const next = prev + 1;
            fs.writeFileSync(countFile, String(next), 'utf8');
            process.stdout.write(JSON.stringify({ ok: true, logged_in: true, mid: 2026, username: '小号' + next }) + '\n');
            """,
            Encoding.UTF8);

        var profileWithCookies = Path.Combine(_tempDir, "profile_with_cookies");
        var networkDir = Path.Combine(profileWithCookies, "Default", "Network");
        Directory.CreateDirectory(networkDir);
        File.WriteAllText(Path.Combine(networkDir, "Cookies"), "sqlite-stub", Encoding.UTF8);

        var transport = new ChromiumPlaywrightTransport(
            workerScriptPath: stubWorker,
            statusCacheTtl: TimeSpan.FromSeconds(10));
        var breaker = new BilibiliCircuitBreaker();
        var browser = new ChromiumBilibiliPlatformBrowser(profileWithCookies, breaker, transport);

        var first = await browser.GetLoginStatusAsync(ct);
        Assert.True(first.Ok);
        Assert.True(first.LoggedIn);
        Assert.Equal("小号1", first.Username);

        // 短缓存期内再次查询不重复冷启动浏览器
        var second = await browser.GetLoginStatusAsync(ct);
        Assert.True(second.Ok);
        Assert.Equal("小号1", second.Username);
        Assert.Equal("1", File.ReadAllText(countFile, Encoding.UTF8).Trim());

        // KillActive 后缓存失效，重新查询会刷新
        browser.KillActive();
        var third = await browser.GetLoginStatusAsync(ct);
        Assert.True(third.Ok);
        Assert.Equal("小号2", third.Username);
        Assert.Equal("2", File.ReadAllText(countFile, Encoding.UTF8).Trim());
    }

    [Fact]
    public async Task WorkerScript_OnlyMarksMainFrameBlocked_AndUsesBackgroundTargetForReuse()
    {
        var ct = TestContext.Current.CancellationToken;
        var workerPath = ChromiumPlaywrightTransport.ResolveWorkerScriptPath();
        Assert.NotNull(workerPath);
        var source = File.ReadAllText(workerPath!, Encoding.UTF8);

        // 复用到活跃窗口时必须使用 background: true 且优先走已有标签静默查 nav，不抢前台弹窗
        Assert.Contains("background: true", source, StringComparison.Ordinal);
        Assert.Contains("tryLoginStatusOnExistingTab", source, StringComparison.Ordinal);

        // 用 Node 实际执行导出函数 shouldRecordBlockedNavigation：
        // 主文档 frameId 命中必须返回 true，子 iframe（例如 s1.hdslb.com）不同 frameId 必须返回 false
        var workerUrl = new Uri(workerPath!).AbsoluteUri;
        var evalScript =
            $"import({JsonSerializer.Serialize(workerUrl)}).then(m => {{" +
            "const out = {" +
            "  same: m.shouldRecordBlockedNavigation('MAIN_1', 'MAIN_1')," +
            "  subframe: m.shouldRecordBlockedNavigation('SUB_IFRAME_2', 'MAIN_1')," +
            "  missing: m.shouldRecordBlockedNavigation(undefined, 'MAIN_1')" +
            "};" +
            "console.log(JSON.stringify(out));" +
            "});";

        var psi = new ProcessStartInfo
        {
            FileName = "node",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("--input-type=module");
        psi.ArgumentList.Add("-e");
        psi.ArgumentList.Add(evalScript);

        using var proc = Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync(ct);
        var stderr = await proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        Assert.True(proc.ExitCode == 0, $"node exit={proc.ExitCode} stderr={stderr}");

        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("same").GetBoolean());
        Assert.False(doc.RootElement.GetProperty("subframe").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("missing").GetBoolean());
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
