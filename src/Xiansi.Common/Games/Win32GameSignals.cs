using System.Diagnostics;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Graphics.Dwm;
using Windows.Win32.Graphics.Gdi;
using Windows.Win32.System.Threading;
using Windows.Win32.UI.WindowsAndMessaging;

namespace Xiansi.Common.Games;

/// <summary>
/// 真实的系统信号。只读：不对任何窗口做输入、置顶或激活（总方案 11 节）。
/// </summary>
public sealed unsafe class Win32GameSignals : IGameSignals
{
    private static readonly HashSet<string> ShellClasses = ["Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"];

    private readonly Func<int?>? _gpu;

    public Win32GameSignals(Func<int?>? gpu = null) => _gpu = gpu;

    public UserNotificationState QueryNotificationState()
    {
        var hr = PInvoke.SHQueryUserNotificationState(out var s);
        return hr.Failed ? UserNotificationState.Unknown : (UserNotificationState)(int)s;
    }

    public ForegroundWindowInfo? GetForegroundWindow() => Describe(PInvoke.GetForegroundWindow(), requireVisible: true);

    /// <summary>描述一个窗口句柄（测试里传入不可见窗口时 requireVisible=false）。</summary>
    public static ForegroundWindowInfo? Describe(nint hwndValue, bool requireVisible) => Describe(new HWND(hwndValue), requireVisible);

    private static ForegroundWindowInfo? Describe(HWND hwnd, bool requireVisible)
    {
        if (hwnd.IsNull)
        {
            return null;
        }

        Span<char> buf = stackalloc char[256];
        int n;
        fixed (char* p = buf)
        {
            n = PInvoke.GetClassName(hwnd, p, 256);
        }

        var cls = new string(buf[..n]);
        uint pid;
        PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        var image = ImagePath((int)pid);
        if (ShellClasses.Contains(cls) || (requireVisible && !PInvoke.IsWindowVisible(hwnd)))
        {
            return new ForegroundWindowInfo(cls, image, false, false);
        }

        RECT r;
        if (PInvoke.DwmGetWindowAttribute(hwnd, DWMWINDOWATTRIBUTE.DWMWA_EXTENDED_FRAME_BOUNDS, &r, (uint)sizeof(RECT)).Failed)
        {
            PInvoke.GetWindowRect(hwnd, out r);
        }

        var mon = PInvoke.MonitorFromWindow(hwnd, MONITOR_FROM_FLAGS.MONITOR_DEFAULTTONEAREST);
        var mi = new MONITORINFO { cbSize = (uint)sizeof(MONITORINFO) };
        PInvoke.GetMonitorInfo(mon, &mi);
        var m = mi.rcMonitor;
        var covers = r.left <= m.left && r.top <= m.top && r.right >= m.right && r.bottom >= m.bottom;
        var style = (WINDOW_STYLE)(uint)PInvoke.GetWindowLongPtr(hwnd, WINDOW_LONG_PTR_INDEX.GWL_STYLE);
        var borderless = (style & (WINDOW_STYLE.WS_CAPTION | WINDOW_STYLE.WS_THICKFRAME)) == 0;
        return new ForegroundWindowInfo(cls, image, covers, borderless);
    }

    public IReadOnlyList<RunningProcess> EnumerateProcesses()
    {
        var list = new List<RunningProcess>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                list.Add(new RunningProcess(p.Id, p.ProcessName));
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // 进程在枚举过程中退出
            }
            finally
            {
                p.Dispose();
            }
        }

        return list;
    }

    public string? GetProcessImagePath(int pid) => ImagePath(pid);

    public string? GetMainWindowTitle(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.MainWindowTitle;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    public int? GpuUtilizationPercent() => _gpu?.Invoke();

    private static string? ImagePath(int pid)
    {
        var h = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h.IsNull)
        {
            return null;
        }

        try
        {
            Span<char> buf = stackalloc char[1024];
            uint len = 1024;
            fixed (char* p = buf)
            {
                return PInvoke.QueryFullProcessImageName(h, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, p, &len) ? new string(buf[..(int)len]) : null;
            }
        }
        finally
        {
            PInvoke.CloseHandle(h);
        }
    }

    /// <summary>NVML（随 NVIDIA 驱动提供）的 GPU 占用读取；没有 nvml.dll 时返回 null。默认不启用。</summary>
    public static Func<int?>? TryCreateNvmlReader()
    {
        try
        {
            if (NvmlInterop.nvmlInit_v2() != 0 || NvmlInterop.nvmlDeviceGetHandleByIndex_v2(0, out var dev) != 0)
            {
                return null;
            }

            return () => NvmlInterop.nvmlDeviceGetUtilizationRates(dev, out var u) == 0 ? (int)u.gpu : null;
        }
        catch (DllNotFoundException)
        {
            return null;
        }
    }

    private static class NvmlInterop
    {
        [DllImport("nvml.dll")]
        internal static extern int nvmlInit_v2();

        [DllImport("nvml.dll")]
        internal static extern int nvmlDeviceGetHandleByIndex_v2(uint i, out nint dev);

        [DllImport("nvml.dll")]
        internal static extern int nvmlDeviceGetUtilizationRates(nint dev, out Util u);

        [StructLayout(LayoutKind.Sequential)]
        internal struct Util
        {
            public uint gpu;
            public uint memory;
        }
    }
}
