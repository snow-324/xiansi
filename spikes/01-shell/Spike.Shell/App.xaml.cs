using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using H.NotifyIcon;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace Spike.Shell;

/// <summary>
/// M0 spike：托盘 + WebView2。--selftest 模式下窗口放在屏幕外、不抢焦点、不进任务栏，
/// 完成 WebView2 初始化、页面→主机消息、执行一段 JS、创建托盘图标后把结果写入日志并自行退出。
/// 不对任何窗口做输入或自动化。
/// </summary>
public partial class App : Application
{
    private TaskbarIcon? _tray;
    private const string LogPath = @"D:\Xiansi\_spike\01-shell\shell-selftest.log";
    private readonly Stopwatch _sw = Stopwatch.StartNew();

    private void Log(string s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
        File.AppendAllText(LogPath, $"[{_sw.ElapsedMilliseconds,6} ms] {s}\n");
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        bool selftest = e.Args.Contains("--selftest");
        try
        {
            if (File.Exists(LogPath)) File.Delete(LogPath);
            Log($"start pid={Environment.ProcessId} selftest={selftest} runtime={Environment.Version} ThemeMode={ThemeMode}");
            Log("WebView2 runtime: " + CoreWebView2Environment.GetAvailableBrowserVersionString());

            _tray = new TaskbarIcon
            {
                ToolTipText = "闲思 M0 spike",
                Icon = System.Drawing.SystemIcons.Information,
                ContextMenu = new ContextMenu(),
            };
            var exit = new MenuItem { Header = "退出" };
            exit.Click += (_, _) => Shutdown();
            _tray.ContextMenu.Items.Add(exit);
            _tray.ForceCreate(enablesEfficiencyMode: false);
            Log($"tray created: IsCreated={_tray.IsCreated}");

            var web = new WebView2();
            var win = new Window
            {
                Title = "闲思 spike",
                Width = 800,
                Height = 600,
                Content = web,
                ShowActivated = !selftest,
                ShowInTaskbar = !selftest,
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = selftest ? -20000 : 100,
                Top = selftest ? -20000 : 100,
            };
            win.Show();

            var env = await CoreWebView2Environment.CreateAsync(
                userDataFolder: @"D:\Xiansi\_spike\01-shell\webview2-data");
            await web.EnsureCoreWebView2Async(env);
            Log($"CoreWebView2 ready, browser pid={web.CoreWebView2.BrowserProcessId}");

            var nav = new TaskCompletionSource<bool>();
            web.CoreWebView2.NavigationCompleted += (_, a) => nav.TrySetResult(a.IsSuccess);
            var msg = new TaskCompletionSource<string>();
            web.CoreWebView2.WebMessageReceived += (_, a) => msg.TrySetResult(a.TryGetWebMessageAsString());
            web.CoreWebView2.NavigateToString(
                "<html><head><meta charset='utf-8'><title>xiansi-ok</title></head><body><h1>闲思</h1>" +
                "<script>window.chrome.webview.postMessage('hello-from-page');</script></body></html>");
            Log($"navigation success={await nav.Task}");
            Log($"web message: {await msg.Task.WaitAsync(TimeSpan.FromSeconds(10))}");
            var title = await web.CoreWebView2.ExecuteScriptAsync("document.title");
            Log($"ExecuteScript document.title => {title}");
            Log($"shell working set MB={Process.GetCurrentProcess().WorkingSet64 / 1048576}");

            if (selftest)
            {
                await Task.Delay(1500);
                Log("SELFTEST PASS");
                _tray.Dispose();
                win.Close();
                Shutdown(0);
            }
        }
        catch (Exception ex)
        {
            Log("SELFTEST FAIL: " + ex);
            Shutdown(1);
        }
    }
}
