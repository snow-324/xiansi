using System.IO;
using System.Text;
using System.Windows;
using Xiansi.Shell.Host;
using Xiansi.Shell.Ui;

namespace Xiansi.Shell;

public sealed record ShellOptions(string DataDir, bool Headless, bool SelfTest)
{
    public static ShellOptions Parse(string[] args)
    {
        var data = @"D:\Xiansi\data\shell";
        for (var i = 0; i + 1 < args.Length; i++)
        {
            if (args[i] == "--data")
            {
                data = args[i + 1];
            }
        }

        return new ShellOptions(data, args.Contains("--headless"), args.Contains("--selftest"));
    }
}

/// <summary>
/// Shell 入口。三种运行方式：
/// 正常（Supervisor 拉起，标准输入输出是它给的匿名管道）：托盘 + 控制台 + <see cref="ShellHost"/>；
/// <c>--headless</c>：只跑 <see cref="ShellHost"/>（混沌测试用，不创建任何窗口和托盘）；
/// <c>--selftest</c>：界面冒烟自测——窗口在屏幕外、不激活、不进任务栏，初始化 WebView2 和托盘后写结果并退出。
/// </summary>
public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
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

        Log($"start headless={o.Headless} selftest={o.SelfTest}");
        if (o.Headless)
        {
            return RunHostAsync(Log).GetAwaiter().GetResult();
        }

        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown, ThemeMode = ThemeMode.System };
        var exit = 0;
        app.Startup += async (_, _) =>
        {
            try
            {
                var console = new ConsoleWindow(Path.Combine(o.DataDir, "webview2"), offscreen: o.SelfTest);
                ShellHost? host = null;
                if (!o.SelfTest && Console.IsInputRedirected)
                {
                    host = new ShellHost(Console.OpenStandardInput(), Console.OpenStandardOutput(), new RealRelauncher(), Log);
                }

                var tray = new TrayController(host, () =>
                {
                    console.Show();
                    console.Activate();
                });
                Log($"tray created={tray.IsCreated}");
                if (host != null)
                {
                    host.ViewChanged += v => app.Dispatcher.BeginInvoke(() =>
                    {
                        tray.Update(v);
                        console.Update(v);
                    });
                    host.Notice += t => app.Dispatcher.BeginInvoke(() => tray.Balloon("闲思", t));
                }

                if (o.SelfTest)
                {
                    console.Show();
                    await console.InitAsync();
                    foreach (var s in Enum.GetValues<TrayState>())
                    {
                        tray.Update(new ShellView(s, s == TrayState.SafeMode, null, null, false, null));
                    }

                    Log($"SELFTEST PASS webview_ready={console.WebViewReady} tray_created={tray.IsCreated}");
                    tray.Dispose();
                    app.Shutdown(0);
                    return;
                }

                if (host != null)
                {
                    // 在后台初始化 WebView2（不显示窗口，用户点「打开控制台」才显示）
                    _ = console.InitAsync().ContinueWith(t => Log("webview init " + (t.IsCompletedSuccessfully ? "ok" : t.Exception?.GetBaseException().Message)), TaskScheduler.Default);
                    var code = await host.RunAsync(CancellationToken.None);
                    exit = code;
                    tray.Dispose();
                    app.Shutdown(code);
                }
            }
            catch (Exception ex)
            {
                Log("FAIL " + ex);
                exit = 1;
                app.Shutdown(1);
            }
        };
        app.Run();
        return exit;
    }

    private static async Task<int> RunHostAsync(Action<string> log)
    {
        var host = new ShellHost(Console.OpenStandardInput(), Console.OpenStandardOutput(), new RealRelauncher(), log);
        host.Notice += t => log("notice: " + t);
        host.ViewChanged += v => log($"view tray={v.Tray} guard_connected={v.GuardConnected} alert={v.SecurityAlert ?? "-"}");
        return await host.RunAsync(CancellationToken.None);
    }
}
