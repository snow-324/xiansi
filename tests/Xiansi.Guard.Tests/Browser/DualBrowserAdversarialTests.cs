using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Browser;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Browser;
using Xiansi.Guard.Testing;
using Xunit;

namespace Xiansi.Guard.Tests.Browser;

/// <summary>
/// M6-3 双浏览器引擎隔离与对抗测试（假驱动替身 + 真实 M6-1 GuardOutboundProxy 回环会话，
/// 临时夹具严格位于 D:\Xiansi\_spike\m6-3-tests\，免管理员零 UAC 零弹窗）。
/// </summary>
public sealed class DualBrowserAdversarialTests
{
    private const string SpikeRoot = @"D:\Xiansi\_spike\m6-3-tests";

    private sealed class FakeBrowserDriver : IBrowserDriver
    {
        public List<(BrowserLaunchSpec Spec, string Url)> Navigations { get; } = [];
        public List<(BrowserLaunchSpec Spec, string Url, string OutputPath)> Screenshots { get; } = [];
        public int KillAllCount { get; private set; }
        public Func<BrowserLaunchSpec, string, CancellationToken, Task<BrowserPageResult>>? OnNavigate { get; set; }

        public async Task<BrowserPageResult> NavigateAndExtractAsync(BrowserLaunchSpec spec, string url, CancellationToken ct)
        {
            Navigations.Add((spec, url));
            if (OnNavigate != null)
            {
                return await OnNavigate(spec, url, ct).ConfigureAwait(false);
            }

            return new BrowserPageResult(true, url, "Demo Title", "Demo page body text for " + url, 200, null, null);
        }

        public Task<BrowserScreenshotResult> CaptureScreenshotAsync(
            BrowserLaunchSpec spec,
            string url,
            string outputFilePath,
            int width,
            int height,
            CancellationToken ct)
        {
            Screenshots.Add((spec, url, outputFilePath));
            var pngStub = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01 };
            Directory.CreateDirectory(Path.GetDirectoryName(outputFilePath)!);
            File.WriteAllBytes(outputFilePath, pngStub);
            var sha = Convert.ToHexStringLower(SHA256.HashData(pngStub));
            return Task.FromResult(new BrowserScreenshotResult(true, outputFilePath, width, height, pngStub.Length, sha, null, null));
        }

        public void KillAllActive() => KillAllCount++;
    }

    private sealed class ToggleGameProbe : IGameActivityProbe
    {
        public bool Gaming { get; set; }
        public bool IsUserGaming() => Gaming;
    }

    private sealed class M63Fixture : IDisposable
    {
        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Playground { get; }
        public string ReadOnlyDir { get; }
        public string Forbidden { get; }
        public string Profile { get; }
        public string Data { get; }
        public string ConfigPath { get; }
        public FakeBrowserDriver Driver { get; } = new();
        public ToggleGameProbe Game { get; } = new();
        public ManualClock Clock { get; } = new(new DateTimeOffset(2026, 12, 4, 8, 0, 0, TimeSpan.Zero));
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("mcp", "m6-3-session", Environment.ProcessId);

        public M63Fixture(BrowserScreenshotLimits? screenshotLimits = null)
        {
            Root = Path.Combine(SpikeRoot, Guid.NewGuid().ToString("N")[..12]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            ReadOnlyDir = Mk("readonly");
            Forbidden = Mk("forbidden");
            Profile = Mk("profile");
            Data = Mk("data");
            var binDir = Mk("fakebin");
            var quarantine = Path.Combine(Data, "quarantine");
            var snapshots = Path.Combine(Data, "snapshots");
            ConfigPath = Path.Combine(Data, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);

            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [Forbidden],
                    SelfPaths = [Data],
                    ReadOnly = [ReadOnlyDir],
                    Managed = [Desktop, Downloads],
                    Free = [Playground],
                    UserProfile = Profile,
                },
                QuarantineRoots = [quarantine],
                SnapshotRoot = snapshots,
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());

            var settings = new GuardSettings
            {
                DataDir = Data,
                ConfigPath = ConfigPath,
                BrowserScreenshotLimits = screenshotLimits ?? BrowserScreenshotLimits.Default,
                BrowserTempRoot = Path.Combine(Root, "browser-tmp"),
                BrowserScreenshotDir = Path.Combine(Root, "screenshots"),
            };

            Engine = GuardEngine.Start(settings, new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = new DirectoryRecycleBin(binDir),
                Clock = Clock,
                Game = Game,
                BrowserDriver = Driver,
            });
            Engine.Approve("integrity.accept", null);
            Engine.Approve("net_proxy.rules.set", Args(new
            {
                platform_allowlist = new[] { "github.com" },
                sandbox_blocklist = new[] { "blocked.example.com" },
                allowed_ports = new[] { "80", "443" },
            }));
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    private static Dictionary<string, JsonElement> Args(object obj)
    {
        var json = JsonSerializer.Serialize(obj);
        return JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;
    }

    [Fact]
    public void Platform_browser_blocks_non_allowlisted_domains_and_enforces_taint_and_profile_isolation()
    {
        using var fx = new M63Fixture();

        // 1. 平台浏览器访问非白名单陌生网页 → 策略层直接拒绝，不启动浏览器
        var denied = fx.Engine.CallTool("browser_navigate", Args(new { profile = "platform", url = "https://stranger.example.com/" }), fx.Ctx);
        Assert.True(denied.IsError);
        Assert.Equal("domain_not_in_allowlist", denied.Code);
        Assert.Empty(fx.Driver.Navigations);

        // 2. 平台浏览器访问白名单域名 → 成功，且强制标污为 external_platform
        var platOk = fx.Engine.CallTool("browser_extract", Args(new { profile = "platform", url = "https://github.com/snow-324/xiansi" }), fx.Ctx);
        Assert.False(platOk.IsError);
        Assert.True(platOk.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("external_platform", platOk.Body["provenance"]!["source"]!.GetValue<string>());

        var platSpec = fx.Driver.Navigations[^1].Spec;
        // 平台浏览器目录必须落在 DataDir（SelfPaths 禁区），大脑文件工具无法读写其登录态
        Assert.StartsWith(fx.Data, platSpec.UserDataDir, StringComparison.OrdinalIgnoreCase);
        var readSelf = fx.Engine.CallTool("list_dir", Args(new { path = platSpec.UserDataDir }), fx.Ctx);
        Assert.True(readSelf.IsError);
        Assert.Equal(ActionMatrix.SelfDenied, readSelf.Code);

        // 3. 探索浏览器使用独立临时目录，绝不复用平台目录，且强制标污为 external_web
        var expOk = fx.Engine.CallTool("browser_navigate", Args(new { profile = "explore", url = "https://example.org/" }), fx.Ctx);
        Assert.False(expOk.IsError);
        Assert.True(expOk.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("external_web", expOk.Body["provenance"]!["source"]!.GetValue<string>());

        var expSessionId = expOk.Body["session_id"]!.GetValue<string>();
        var expSpec = fx.Driver.Navigations[^1].Spec;
        Assert.NotEqual(platSpec.UserDataDir, expSpec.UserDataDir);
        Assert.True(Directory.Exists(expSpec.UserDataDir));

        // 4. 关闭探索浏览器会话 → 临时目录被自动删除，平台目录保留
        var closed = fx.Engine.CallTool("browser_close", Args(new { session_id = expSessionId }), fx.Ctx);
        Assert.False(closed.IsError);
        Assert.False(Directory.Exists(expSpec.UserDataDir));
        Assert.True(Directory.Exists(platSpec.UserDataDir));
    }

    [Fact]
    public void Launch_arguments_forbid_no_sandbox_and_require_headless_webrtc_and_guard_proxy()
    {
        using var fx = new M63Fixture();
        var res = fx.Engine.CallTool("browser_navigate", Args(new { profile = "explore", url = "https://example.org/docs" }), fx.Ctx);
        Assert.False(res.IsError);

        var spec = Assert.Single(fx.Driver.Navigations).Spec;
        Assert.DoesNotContain(spec.Arguments, a => a.Equals("--no-sandbox", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("--headless=new", spec.Arguments);
        Assert.Contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", spec.Arguments);
        Assert.Contains($"--proxy-server=http://127.0.0.1:{fx.Engine.OutboundProxy.ListenPort}", spec.Arguments);
        Assert.Contains("--proxy-bypass-list=<-loopback>", spec.Arguments);
        Assert.True(BrowserPolicy.ValidateLaunchArguments(spec.Arguments, fx.Engine.OutboundProxy.ListenPort, out _));
    }

    [Fact]
    public void Screenshot_enforces_rate_limit_quota_and_returns_only_path_without_base64()
    {
        using var fx = new M63Fixture(new BrowserScreenshotLimits(TimeSpan.FromSeconds(3), MaxPerCycle: 2));

        // 1. 第 1 张截图成功，仅返回路径、尺寸与 SHA-256，不含 Base64
        var s1 = fx.Engine.CallTool("browser_screenshot", Args(new { profile = "explore", url = "https://example.org/" }), fx.Ctx);
        Assert.False(s1.IsError);
        var sessionId = s1.Body["session_id"]!.GetValue<string>();
        var filePath = s1.Body["file_path"]!.GetValue<string>();
        Assert.True(File.Exists(filePath));
        Assert.True(s1.Body["bytes"]!.GetValue<long>() > 0);
        Assert.Equal(64, s1.Body["sha256"]!.GetValue<string>().Length);
        Assert.False(s1.Body.ContainsKey("base64"));
        Assert.False(s1.Body.ContainsKey("image_base64"));
        Assert.True(s1.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("external_web", s1.Body["provenance"]!["source"]!.GetValue<string>());

        // 2. 1 秒后再截 → 命中最小间隔限帧 screenshot_rate_limited
        fx.Clock.Advance(TimeSpan.FromSeconds(1));
        var tooFast = fx.Engine.CallTool("browser_screenshot", Args(new { profile = "explore", session_id = sessionId, url = "https://example.org/" }), fx.Ctx);
        Assert.True(tooFast.IsError);
        Assert.Equal("screenshot_rate_limited", tooFast.Code);

        // 3. 推进到 3 秒后截第 2 张 → 成功
        fx.Clock.Advance(TimeSpan.FromSeconds(3));
        var s2 = fx.Engine.CallTool("browser_screenshot", Args(new { profile = "explore", session_id = sessionId, url = "https://example.org/" }), fx.Ctx);
        Assert.False(s2.IsError);

        // 4. 推进 10 秒后截第 3 张 → 超出单周期上限 (MaxPerCycle=2)，返回 screenshot_rate_limited
        fx.Clock.Advance(TimeSpan.FromSeconds(10));
        var overQuota = fx.Engine.CallTool("browser_screenshot", Args(new { profile = "explore", session_id = sessionId, url = "https://example.org/" }), fx.Ctx);
        Assert.True(overQuota.IsError);
        Assert.Equal("screenshot_rate_limited", overQuota.Code);
    }

    [Fact]
    public async Task EmergencyStop_and_gaming_yield_kill_active_browser_and_revoke_proxy_token()
    {
        using var fx = new M63Fixture();
        var testCt = TestContext.Current.CancellationToken;
        var started = new TaskCompletionSource<BrowserLaunchSpec>(TaskCreationOptions.RunContinuationsAsynchronously);

        fx.Driver.OnNavigate = async (spec, _, ct) =>
        {
            started.TrySetResult(spec);
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            return new BrowserPageResult(true, "https://example.org/", "", "", 200, null, null);
        };

        var navTask = Task.Run(() => fx.Engine.CallTool("browser_navigate", Args(new { profile = "explore", url = "https://example.org/" }), fx.Ctx), testCt);
        var activeSpec = await started.Task.WaitAsync(TimeSpan.FromSeconds(5), testCt);

        // 触发急停 → 强杀浏览器并吊销代理令牌
        var stopRes = fx.Engine.Approve("emergency.stop", null);
        Assert.False(stopRes.IsError);
        Assert.True(fx.Driver.KillAllCount >= 1);

        var navOutcome = await navTask.WaitAsync(TimeSpan.FromSeconds(5), testCt);
        Assert.True(navOutcome.IsError);
        Assert.Equal(ModeMachine.Stopped, navOutcome.Code);

        // 用被吊销的浏览器代理令牌连真实 M6-1 GuardOutboundProxy → 立即返回 407
        var auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{activeSpec.ProxyUsername}:{activeSpec.ProxyPassword}"));
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, activeSpec.ProxyPort, testCt);
            await using var stream = tcp.GetStream();
            var req = Encoding.ASCII.GetBytes($"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
            await stream.WriteAsync(req, testCt);
            await stream.FlushAsync(testCt);
            var buf = new byte[512];
            int n = await stream.ReadAsync(buf, testCt);
            Assert.StartsWith("HTTP/1.1 407", Encoding.ASCII.GetString(buf, 0, n), StringComparison.Ordinal);
        }

        // 恢复后测试游戏让路联动：正在打游戏时拒绝浏览器导航并清零活跃会话
        fx.Engine.Approve("emergency.resume", null);
        fx.Driver.OnNavigate = null;
        var okBeforeGame = fx.Engine.CallTool("browser_navigate", Args(new { profile = "explore", url = "https://example.org/" }), fx.Ctx);
        Assert.False(okBeforeGame.IsError);
        Assert.Equal(1, fx.Engine.ActiveBrowserSessionCount);

        fx.Game.Gaming = true;
        var gameDeny = fx.Engine.CallTool("browser_navigate", Args(new { profile = "explore", url = "https://example.org/" }), fx.Ctx);
        Assert.True(gameDeny.IsError);
        Assert.Equal("user_gaming", gameDeny.Code);
        Assert.Equal(0, fx.Engine.ActiveBrowserSessionCount);
    }
}
