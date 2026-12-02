using System.IO;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using Xiansi.Shell.Bridge;

namespace Xiansi.Shell.Ui;

/// <summary>
/// 控制台窗口（WPF + WebView2）：
/// <list type="bullet">
/// <item>用虚拟主机映射加载 <c>ui/dist</c>（<c>https://console.xiansi.example/</c>，跨域访问 <see cref="CoreWebView2HostResourceAccessKind.Deny"/>）；</item>
/// <item>拦截其他一切导航、新窗口、下载；禁止 HostObject 与脚本弹窗，发布版关闭开发者工具、默认右键菜单和浏览器快捷键；</item>
/// <item>WebView2 层只负责在核对 <c>e.Source</c> 后把消息转发给 <see cref="ConsoleBridge"/>，不直接触碰任何令牌或审批管道。</item>
/// </list>
/// </summary>
public sealed class ConsoleWindow : Window
{
    public const string ConsoleEntryUrl = "https://console.xiansi.example/index.html";

    private readonly WebView2 _web = new();
    private readonly string _userDataDir;
    private readonly string _uiDistDir;
    private readonly ConsoleBridge _bridge;
    private readonly Action<string> _log;
    private readonly TaskCompletionSource<bool> _roundTripConfirm = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _ready;
    private bool _closedForShutdown;

    public ConsoleWindow(string webViewUserDataDir, string uiDistDir, ConsoleBridge bridge, bool offscreen, Action<string>? log = null)
    {
        _userDataDir = webViewUserDataDir;
        _uiDistDir = uiDistDir;
        _bridge = bridge;
        _log = log ?? (_ => { });

        Title = "闲思控制台";
        Width = 1120;
        Height = 760;
        MinWidth = 860;
        MinHeight = 560;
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
            if (_closedForShutdown)
            {
                return;
            }

            // 关闭窗口只是隐藏，托盘继续
            e.Cancel = true;
            Hide();
        };

        _bridge.EventEmitted += OnBridgeEvent;
    }

    public bool WebViewReady => _ready;

    public async Task InitAsync()
    {
        if (!Directory.Exists(_uiDistDir) || !File.Exists(Path.Combine(_uiDistDir, "index.html")))
        {
            throw new DirectoryNotFoundException($"Console UI dist directory or index.html not found: {_uiDistDir}");
        }

        Directory.CreateDirectory(_userDataDir);
        var env = await CoreWebView2Environment.CreateAsync(userDataFolder: _userDataDir);
        await _web.EnsureCoreWebView2Async(env);

        var core = _web.CoreWebView2;
        var settings = core.Settings;
        settings.AreHostObjectsAllowed = false;
        settings.AreDefaultScriptDialogsEnabled = false;
        settings.AreDefaultContextMenusEnabled = false;
        settings.AreBrowserAcceleratorKeysEnabled = false;
#if DEBUG
        settings.AreDevToolsEnabled = true;
#else
        settings.AreDevToolsEnabled = false;
#endif

        core.SetVirtualHostNameToFolderMapping(
            BridgeValidator.ConsoleHostName,
            _uiDistDir,
            CoreWebView2HostResourceAccessKind.Deny);

        core.NavigationStarting += (_, e) =>
        {
            if (!BridgeValidator.IsAllowedOrigin(e.Uri))
            {
                e.Cancel = true;
                _log("webview_nav_blocked");
                return;
            }

            _bridge.ResetSession();
        };

        core.NewWindowRequested += (_, e) =>
        {
            e.Handled = true;
            _log("webview_newwindow_blocked");
        };

        core.DownloadStarting += (_, e) =>
        {
            e.Cancel = true;
            e.Handled = true;
            _log("webview_download_blocked");
        };

        core.WebMessageReceived += (_, a) =>
        {
            var source = a.Source;
            if (!BridgeValidator.IsAllowedOrigin(source))
            {
                _log("webview_msg_origin_dropped");
                return;
            }

            string rawJson;
            try
            {
                rawJson = a.WebMessageAsJson;
            }
            catch (Exception)
            {
                return;
            }

            _ = ForwardMessageAsync(source, rawJson);
        };

        var loaded = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnNavCompleted(object? s, CoreWebView2NavigationCompletedEventArgs e)
        {
            core.NavigationCompleted -= OnNavCompleted;
            if (e.IsSuccess)
            {
                loaded.TrySetResult(true);
            }
            else
            {
                loaded.TrySetException(new InvalidOperationException($"Console navigation failed: {e.WebErrorStatus}"));
            }
        }

        core.NavigationCompleted += OnNavCompleted;
        core.Navigate(ConsoleEntryUrl);
        await loaded.Task.WaitAsync(TimeSpan.FromSeconds(20));
        _ready = true;
    }

    /// <summary>等待自检夹具页面完成「发请求 → 收到回复 → 确认回复」的完整往返。</summary>
    public Task<bool> WaitForSelfTestRoundTripAsync(TimeSpan timeout) =>
        _roundTripConfirm.Task.WaitAsync(timeout);

    public void ShutdownClose()
    {
        _closedForShutdown = true;
        _bridge.EventEmitted -= OnBridgeEvent;
        Close();
    }

    private async Task ForwardMessageAsync(string source, string rawJson)
    {
        var reply = await _bridge.HandleMessageAsync(source, rawJson).ConfigureAwait(false);
        if (reply == null)
        {
            return;
        }

        // 自检夹具页面收到 id=1 的 ok 回复后会发出 id=2 的确认请求
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(rawJson) is System.Text.Json.Nodes.JsonObject reqObj
                && reqObj["id"] is System.Text.Json.Nodes.JsonValue idv
                && idv.TryGetValue<long>(out var reqId)
                && reqId == 2)
            {
                _roundTripConfirm.TrySetResult(true);
            }
        }
        catch (System.Text.Json.JsonException)
        {
        }

        await Dispatcher.InvokeAsync(() =>
        {
            if (!_closedForShutdown && _web.CoreWebView2 != null)
            {
                _web.CoreWebView2.PostWebMessageAsJson(reply);
            }
        });
    }

    private void OnBridgeEvent(string eventJson)
    {
        if (_closedForShutdown)
        {
            return;
        }

        _ = Dispatcher.BeginInvoke(() =>
        {
            if (!_closedForShutdown && _web.CoreWebView2 != null)
            {
                _web.CoreWebView2.PostWebMessageAsJson(eventJson);
            }
        });
    }
}
