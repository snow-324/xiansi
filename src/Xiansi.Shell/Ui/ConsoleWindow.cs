using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Ui;

/// <summary>
/// 控制台窗口（本阶段只放占位页；React 界面在 M4）。WebView2 的用户数据目录显式指定（默认 D:\Xiansi\data\shell\webview2\）。
/// 页面只经 WebView2 消息和 Shell 说话，拿不到任何令牌。
/// </summary>
public sealed class ConsoleWindow : Window
{
    private const string PlaceholderHtml = """
        <html><head><meta charset='utf-8'><title>闲思控制台</title>
        <style>body{font-family:'Segoe UI','Microsoft YaHei UI',sans-serif;margin:32px;color:#222}h1{font-weight:600}#s{margin-top:16px;padding:12px;background:#f3f3f3;border-radius:8px}</style></head>
        <body><h1>闲思</h1><p>控制台界面将在 M4 实现（React + Fluent UI）。</p><div id='s'>状态：启动中</div>
        <script>window.xiansiSet=function(t){document.getElementById('s').textContent=t};window.chrome.webview.postMessage('ready');</script></body></html>
        """;

    private readonly WebView2 _web = new();
    private readonly string _userDataDir;
    private bool _ready;
    private string _pendingStatus = "状态：启动中";

    public ConsoleWindow(string webViewUserDataDir, bool offscreen)
    {
        _userDataDir = webViewUserDataDir;
        Title = "闲思控制台";
        Width = 720;
        Height = 480;
        Content = _web;
        if (offscreen)
        {
            // 测试：窗口放在屏幕外、不激活、不进任务栏
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = -20000;
            Top = -20000;
            ShowActivated = false;
            ShowInTaskbar = false;
        }

        Closing += (_, e) =>
        {
            // 关闭窗口只是隐藏，托盘继续
            e.Cancel = true;
            Hide();
        };
    }

    public bool WebViewReady => _ready;

    public async Task InitAsync()
    {
        Directory.CreateDirectory(_userDataDir);
        var env = await CoreWebView2Environment.CreateAsync(userDataFolder: _userDataDir);
        await _web.EnsureCoreWebView2Async(env);
        var loaded = new TaskCompletionSource<bool>();
        _web.CoreWebView2.WebMessageReceived += (_, a) =>
        {
            if (a.TryGetWebMessageAsString() == "ready")
            {
                loaded.TrySetResult(true);
            }
        };
        _web.CoreWebView2.NavigateToString(PlaceholderHtml);
        await loaded.Task.WaitAsync(TimeSpan.FromSeconds(20));
        _ready = true;
        await SetStatusAsync(_pendingStatus);
    }

    public async Task SetStatusAsync(string text)
    {
        _pendingStatus = text;
        if (_ready)
        {
            await _web.CoreWebView2.ExecuteScriptAsync($"window.xiansiSet({System.Text.Json.JsonSerializer.Serialize(text)})");
        }
    }

    public void Update(ShellView v) => _ = SetStatusAsync("状态：" + TrayController.Label(v.Tray, v) + (v.GuardConnected ? " · Guard 已连接" : " · Guard 未连接") + (v.SecurityAlert != null ? " · ⚠ " + v.SecurityAlert : string.Empty));
}
