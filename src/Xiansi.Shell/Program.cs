using System.IO;
using System.Text.Json.Nodes;
using System.Windows;
using Xiansi.Common.Processes;
using Xiansi.Shell.Bridge;
using Xiansi.Shell.Host;
using Xiansi.Shell.Ui;

namespace Xiansi.Shell;

public sealed record ShellOptions(string DataDir, bool Headless, bool SelfTest, string? UiDistDir = null, bool SelfTestWebViewOnly = false)
{
    public static ShellOptions Parse(string[] args)
    {
        var data = @"D:\Xiansi\data\shell";
        string? uiDist = null;
        for (var i = 0; i + 1 < args.Length; i++)
        {
            if (args[i] == "--data")
            {
                data = args[i + 1];
            }
            else if (args[i] == "--ui-dist")
            {
                uiDist = args[i + 1];
            }
        }

        return new ShellOptions(
            data,
            args.Contains("--headless"),
            args.Contains("--selftest"),
            uiDist,
            args.Contains("--selftest-webview"));
    }

    /// <summary>解析控制台前端产物目录（优先启动参数 <c>--ui-dist</c>，其次环境变量，其次输出目录与开发仓库的 <c>ui\dist</c>）。</summary>
    public string? ResolveUiDistDir()
    {
        if (!string.IsNullOrWhiteSpace(UiDistDir))
        {
            return Path.GetFullPath(UiDistDir);
        }

        var env = Environment.GetEnvironmentVariable("XIANSI_UI_DIST");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return Path.GetFullPath(env);
        }

        var beside = Path.Combine(AppContext.BaseDirectory, "ui", "dist");
        if (File.Exists(Path.Combine(beside, "index.html")))
        {
            return beside;
        }

        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            var dir = new DirectoryInfo(start);
            for (var depth = 0; dir != null && depth < 8; depth++, dir = dir.Parent)
            {
                var candidate = Path.Combine(dir.FullName, "ui", "dist");
                if (File.Exists(Path.Combine(candidate, "index.html")))
                {
                    return candidate;
                }
            }
        }

        return null;
    }
}

/// <summary>
/// Shell 入口。三种运行方式：
/// 正常（Supervisor 拉起，标准输入输出是它给的匿名管道）：托盘 + 控制台（WebView2 虚拟主机 + <see cref="ConsoleBridge"/>）+ <see cref="ShellHost"/>；
/// <c>--headless</c>：只跑 <see cref="ShellHost"/>（混沌测试用，不创建任何窗口和托盘）；
/// <c>--selftest</c>：界面冒烟自测——窗口在屏幕外、不激活、不进任务栏，初始化 WebView2（加载最小夹具页面并完成一条桥接消息收发）和托盘后写结果并退出。
/// </summary>
public static class Program
{
    private const string SelfTestFixtureHtml = """
        <!doctype html>
        <html>
        <head><meta charset="utf-8"><title>Xiansi Bridge SelfTest</title></head>
        <body>
        <div id="status">init</div>
        <script>
        (function () {
          if (!window.chrome || !window.chrome.webview) return;
          window.chrome.webview.addEventListener('message', function (e) {
            var msg = e.data;
            if (msg && msg.v === 1 && msg.kind === 'response' && msg.id === 1 && msg.ok === true) {
              document.getElementById('status').textContent = 'ok';
              window.chrome.webview.postMessage({ v: 1, kind: 'request', id: 2, method: 'mode.get', params: {} });
            }
          });
          window.chrome.webview.postMessage({ v: 1, kind: 'request', id: 1, method: 'overview.get', params: {} });
        })();
        </script>
        </body>
        </html>
        """;

    [STAThread]
    public static int Main(string[] args)
    {
        var hardening = ProcessHardening.ApplyStartupBaseline(ProcessHardeningProfile.DesktopUi);
        var o = ShellOptions.Parse(args);
        Directory.CreateDirectory(o.DataDir);
        var logPath = Path.Combine(o.DataDir, "shell.log");
        var logLock = new object();
        void Log(string s)
        {
            lock (logLock)
            {
                File.AppendAllText(logPath, $"{DateTimeOffset.Now:O} [{Environment.ProcessId}] {s}{Environment.NewLine}");
            }
        }

        Log($"start headless={o.Headless} selftest={o.SelfTest} hardening={hardening.Summary}");
        if (o.Headless)
        {
            return RunHostAsync(Log).GetAwaiter().GetResult();
        }

        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown, ThemeMode = ThemeMode.System };
        var exit = 0;
        app.Startup += async (_, _) =>
        {
            TrayController? tray = null;
            ConsoleBridge? bridge = null;
            ConsoleWindow? console = null;
            try
            {
                if (o.SelfTest || o.SelfTestWebViewOnly)
                {
                    var fixtureDir = o.UiDistDir ?? PrepareSelfTestFixture(o.DataDir);
                    var selfBackend = new SelfTestBridgeBackend();
                    bridge = new ConsoleBridge(selfBackend, log: Log);
                    console = new ConsoleWindow(Path.Combine(o.DataDir, "webview2"), fixtureDir, bridge, offscreen: true, log: Log);

                    console.Show();
                    await console.InitAsync();
                    var roundTripOk = await console.WaitForSelfTestRoundTripAsync(TimeSpan.FromSeconds(15));
                    Log($"webview_selftest webview_ready={console.WebViewReady} bridge_roundtrip={roundTripOk}");

                    if (o.SelfTestWebViewOnly)
                    {
                        console.ShutdownClose();
                        bridge.Dispose();
                        app.Shutdown(roundTripOk && console.WebViewReady ? 0 : 1);
                        return;
                    }

                    tray = new TrayController(null, () => { });
                    Log($"tray created={tray.IsCreated}");
                    foreach (var s in Enum.GetValues<TrayState>())
                    {
                        tray.Update(new ShellView(s, s == TrayState.SafeMode, null, null, false, null));
                    }

                    Log($"SELFTEST PASS webview_ready={console.WebViewReady} tray_created={tray.IsCreated} bridge_roundtrip={roundTripOk}");
                    console.ShutdownClose();
                    bridge.Dispose();
                    tray.Dispose();
                    app.Shutdown(0);
                    return;
                }

                ShellHost? host = null;
                if (Console.IsInputRedirected)
                {
                    host = new ShellHost(Console.OpenStandardInput(), Console.OpenStandardOutput(), new RealRelauncher(), Log);
                }

                var uiDistDir = o.ResolveUiDistDir() ?? EnsureFallbackDistDir(o.DataDir);
                IBridgeBackend backend = host != null ? new ShellBridgeBackend(host) : new SelfTestBridgeBackend();
                bridge = new ConsoleBridge(backend, log: Log);
                console = new ConsoleWindow(Path.Combine(o.DataDir, "webview2"), uiDistDir, bridge, offscreen: false, log: Log);
                Action showConsole = () =>
                {
                    if (console.WindowState == WindowState.Minimized)
                    {
                        console.WindowState = WindowState.Normal;
                    }

                    console.Show();
                    console.Activate();
                };
                tray = new TrayController(host, showConsole);
                Log($"tray created={tray.IsCreated} ui_dist={uiDistDir}");

                using var showCts = new CancellationTokenSource();
                EventWaitHandle? showSignal = null;
                try
                {
                    showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\Xiansi.Shell.ShowConsole");
                    var sig = showSignal;
                    _ = Task.Run(() =>
                    {
                        var handles = new WaitHandle[] { sig, showCts.Token.WaitHandle };
                        while (!showCts.IsCancellationRequested)
                        {
                            var idx = WaitHandle.WaitAny(handles);
                            if (idx != 0)
                            {
                                break;
                            }

                            _ = app.Dispatcher.BeginInvoke(showConsole);
                        }
                    });
                }
                catch (Exception ex)
                {
                    Log("show_signal_init_failed " + ex.Message);
                }

                if (host != null)
                {
                    host.ViewChanged += v => app.Dispatcher.BeginInvoke(() => tray.Update(v));
                    host.Notice += t => app.Dispatcher.BeginInvoke(() => tray.Balloon("闲思", t));

                    bridge.StartPolling();
                    _ = console.InitAsync().ContinueWith(
                        t => Log("webview init " + (t.IsCompletedSuccessfully ? "ok" : t.Exception?.GetBaseException().Message)),
                        TaskScheduler.Default);

                    var code = await host.RunAsync(CancellationToken.None);
                    exit = code;
                    showCts.Cancel();
                    showSignal?.Dispose();
                    console.ShutdownClose();
                    bridge.Dispose();
                    tray.Dispose();
                    app.Shutdown(code);
                }
            }
            catch (Exception ex)
            {
                Log("FAIL " + ex);
                console?.ShutdownClose();
                bridge?.Dispose();
                tray?.Dispose();
                exit = 1;
                app.Shutdown(1);
            }
        };
        app.Run();
        return exit;
    }

    private static string PrepareSelfTestFixture(string dataDir)
    {
        var dir = Path.Combine(dataDir, "selftest-fixture");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "index.html"), SelfTestFixtureHtml);
        return dir;
    }

    private static string EnsureFallbackDistDir(string dataDir)
    {
        var dir = Path.Combine(dataDir, "ui-fallback");
        Directory.CreateDirectory(dir);
        var index = Path.Combine(dir, "index.html");
        if (!File.Exists(index))
        {
            File.WriteAllText(index, "<!doctype html><html><head><meta charset='utf-8'><title>闲思控制台</title></head><body><h1>未找到控制台前端构建产物</h1><p>请通过 --ui-dist 指定 ui/dist 目录。</p></body></html>");
        }

        return dir;
    }

    private static async Task<int> RunHostAsync(Action<string> log)
    {
        var host = new ShellHost(Console.OpenStandardInput(), Console.OpenStandardOutput(), new RealRelauncher(), log);
        host.Notice += t => log("notice: " + t);
        host.ViewChanged += v => log($"view tray={v.Tray} guard_connected={v.GuardConnected} alert={v.SecurityAlert ?? "-"}");
        return await host.RunAsync(CancellationToken.None);
    }

    private sealed class SelfTestBridgeBackend : IBridgeBackend
    {
        public ShellView View { get; } = new(TrayState.Sleeping, false, null, null, true, null)
        {
            ActivityMode = "full_autonomous",
            CoreConnected = true,
        };

#pragma warning disable CS0067
        public event Action<ShellView>? ViewChanged;
        public event Action<string>? Notice;
        public event Action<string>? JournalAppended;
        public event Action<JsonObject>? CycleStream;
#pragma warning restore CS0067

        public Task<EmergencyResult> EmergencyStopAsync() => Task.FromResult(new EmergencyResult(true, "selftest", true));

        public Task<EmergencyResult> ResumeAsync() => Task.FromResult(new EmergencyResult(true, "selftest", true));

        public (string CommandId, bool Accepted) SendUserCommand(string text, string? ticketId) => ("selftest-cmd", true);

        public bool SetActivityMode(string coreModeName) => true;

        public Task<GuardPipeCallResult> CallGuardAsync(string method, JsonObject? args, CancellationToken ct) =>
            Task.FromResult(new GuardPipeCallResult(true, method switch
            {
                "mode.get" => new JsonObject { ["ok"] = true, ["mode"] = "Sandbox", ["expires_at"] = null, ["emergency_stopped"] = false, ["integrity_locked"] = false, ["lock_reason"] = null },
                "status" => new JsonObject { ["ok"] = true, ["mode"] = "Sandbox", ["breaker"] = false, ["pre_quarantine"] = false, ["pending_cards"] = 0, ["open_alerts"] = 0, ["reviewer_configured"] = false },
                "cards.list" => new JsonObject { ["ok"] = true, ["cards"] = new JsonArray() },
                "alerts.list" => new JsonObject { ["ok"] = true, ["alerts"] = new JsonArray() },
                _ => new JsonObject { ["ok"] = true },
            }));

        public Task<CoreWireCallResult> CallCoreAsync(string method, JsonObject? args, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(new CoreWireCallResult(true, new JsonObject
            {
                ["limits"] = new JsonObject
                {
                    ["daily"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 8m },
                    ["monthly"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 60m },
                    ["hourly"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 5m },
                },
                ["used"] = new JsonObject { ["today_cny"] = 0m, ["month_cny"] = 0m, ["last_hour_cny"] = 0m },
                ["guard_review_month_cny"] = 0m,
                ["capped"] = new JsonArray(),
                ["autonomous_paused"] = false,
                ["override"] = null,
            }));
    }
}
