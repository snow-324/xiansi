using System.IO;
using System.Windows;
using System.Windows.Controls;
using H.NotifyIcon;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Ui;

/// <summary>
/// 托盘：图标显示状态（睡觉、醒着、让路、暂停、安全模式），菜单提供「紧急停止」「打开控制台」。
/// 菜单只响应用户自己的点击——不对任何窗口做自动化。
/// </summary>
public sealed class TrayController : IDisposable
{
    private readonly TaskbarIcon _tray;
    private readonly ShellHost? _host;
    private readonly Action _openConsole;
    private readonly MenuItem _status = new() { IsEnabled = false };
    private readonly MenuItem _stop = new() { Header = "紧急停止" };
    private readonly MenuItem _resume = new() { Header = "恢复自主", Visibility = Visibility.Collapsed };
    private readonly MenuItem _leaveSafe = new() { Header = "退出安全模式", Visibility = Visibility.Collapsed };
    private readonly MenuItem _console = new() { Header = "打开控制台" };
    private readonly MenuItem _quit = new() { Header = "退出闲思" };
    private TrayState _state = TrayState.Starting;

    public TrayController(ShellHost? host, Action openConsole)
    {
        _host = host;
        _openConsole = openConsole;
        _tray = new TaskbarIcon { ContextMenu = new ContextMenu() };
        foreach (var item in new Control[] { _status, new Separator(), _stop, _resume, _leaveSafe, new Separator(), _console, _quit })
        {
            _tray.ContextMenu.Items.Add(item);
        }

        _stop.Click += async (_, _) =>
        {
            if (_host != null)
            {
                var r = await _host.EmergencyStopAsync();
                Balloon("紧急停止", r.GuardOk ? "已切回沙箱模式，Core 已暂停。点「恢复自主」继续。" : "Core 已通知暂停；Guard 未确认切回沙箱，请检查。");
            }
        };
        _resume.Click += async (_, _) =>
        {
            if (_host != null)
            {
                var r = await _host.ResumeAsync();
                Balloon("恢复自主", r.GuardOk ? "已解除紧急停止，Core 恢复全自主。" : "Core 已恢复；Guard 未确认解除紧急停止，请检查。");
            }
        };
        _leaveSafe.Click += (_, _) => _host?.RequestLeaveSafeMode();
        _console.Click += (_, _) => _openConsole();
        _quit.Click += (_, _) =>
        {
            if (_host?.RequestQuit() != true)
            {
                Application.Current.Shutdown();
            }
        };
        _tray.TrayLeftMouseUp += (_, _) => _openConsole();
        _tray.TrayMouseDoubleClick += (_, _) => _openConsole();
        Apply(TrayState.Starting, null);
        _tray.ForceCreate(enablesEfficiencyMode: false);
    }

    public bool IsCreated => _tray.IsCreated;

    public TrayState State => _state;

    public void Update(ShellView v) => Apply(v.Tray, v);

    private void Apply(TrayState s, ShellView? v)
    {
        _state = s;
        _tray.Icon = Render(s);
        var label = Label(s, v);
        _tray.ToolTipText = "闲思 · " + label;
        _status.Header = label;
        _resume.Visibility = s == TrayState.Paused ? Visibility.Visible : Visibility.Collapsed;
        _leaveSafe.Visibility = s == TrayState.SafeMode ? Visibility.Visible : Visibility.Collapsed;
    }

    public static string Label(TrayState s, ShellView? v) => s switch
    {
        TrayState.Sleeping => "睡觉中" + (v?.NextWake is { } n ? "（下次醒来 " + n[..Math.Min(16, n.Length)].Replace('T', ' ') + "）" : string.Empty),
        TrayState.Awake => "醒着",
        TrayState.Yielding => "让路中（检测到游戏" + (v?.GameProcess is { } g ? "：" + Path.GetFileName(g) : string.Empty) + "）",
        TrayState.Paused => "已暂停（紧急停止）",
        TrayState.SafeMode => "安全模式（Core 未运行）",
        _ => "启动中",
    };

    public void Balloon(string title, string text) => _tray.ShowNotification(title, text);

    private static readonly Dictionary<TrayState, System.Drawing.Icon> IconCache = [];

    /// <summary>画一个 32×32 的状态图标：颜色表示状态，暂停带两竖，安全模式带叉。（每种状态只画一次。）</summary>
    internal static System.Drawing.Icon Render(TrayState s)
    {
        if (IconCache.TryGetValue(s, out var cached))
        {
            return cached;
        }

        var color = s switch
        {
            TrayState.Sleeping => System.Drawing.Color.FromArgb(0x4A, 0x90, 0xD9),
            TrayState.Awake => System.Drawing.Color.FromArgb(0x3C, 0xB3, 0x71),
            TrayState.Yielding => System.Drawing.Color.FromArgb(0xE0, 0xA1, 0x1B),
            TrayState.Paused => System.Drawing.Color.FromArgb(0xD9, 0x4A, 0x4A),
            TrayState.SafeMode => System.Drawing.Color.FromArgb(0x80, 0x80, 0x80),
            _ => System.Drawing.Color.FromArgb(0xB0, 0xB0, 0xB0),
        };
        using var bmp = new System.Drawing.Bitmap(32, 32);
        using (var g = System.Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using var fill = new System.Drawing.SolidBrush(color);
            using var white = new System.Drawing.Pen(System.Drawing.Color.White, 2);
            g.FillEllipse(fill, 3, 3, 26, 26);
            g.DrawEllipse(white, 3, 3, 26, 26);
            if (s == TrayState.SafeMode)
            {
                using var p = new System.Drawing.Pen(System.Drawing.Color.White, 3);
                g.DrawLine(p, 10, 10, 22, 22);
                g.DrawLine(p, 22, 10, 10, 22);
            }
            else if (s == TrayState.Paused)
            {
                g.FillRectangle(System.Drawing.Brushes.White, 10, 9, 4, 14);
                g.FillRectangle(System.Drawing.Brushes.White, 18, 9, 4, 14);
            }
        }

        var icon = System.Drawing.Icon.FromHandle(bmp.GetHicon());
        IconCache[s] = icon;
        return icon;
    }

    public void Dispose() => _tray.Dispose();
}
