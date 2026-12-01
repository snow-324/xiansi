using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Graphics.Dwm;
using Windows.Win32.Graphics.Gdi;
using Windows.Win32.System.Threading;
using Windows.Win32.UI.Shell;
using Windows.Win32.UI.WindowsAndMessaging;

// M0 spike：游戏判定与降频。只读取系统状态，不对任何窗口做输入或置顶；
// 自建的“全屏无边框”测试窗口不带 WS_VISIBLE，不会出现在屏幕上。
Console.OutputEncoding = Encoding.UTF8;
var results = @"D:\ai work\闲思\spikes\07-game-detect\results";
Directory.CreateDirectory(results);
var report = new StringBuilder();
void R(string s) { Console.WriteLine(s); report.AppendLine(s); }

// ---------- 1. 先给自己降频：EcoQoS + BELOW_NORMAL ----------
unsafe
{
    var st = new PROCESS_POWER_THROTTLING_STATE
    {
        Version = PInvoke.PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask = PInvoke.PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask = PInvoke.PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    };
    var ok = PInvoke.SetProcessInformation(PInvoke.GetCurrentProcess(), PROCESS_INFORMATION_CLASS.ProcessPowerThrottling, &st, (uint)sizeof(PROCESS_POWER_THROTTLING_STATE));
    var ok2 = PInvoke.SetPriorityClass(PInvoke.GetCurrentProcess(), PROCESS_CREATION_FLAGS.BELOW_NORMAL_PRIORITY_CLASS);
    var back = new PROCESS_POWER_THROTTLING_STATE { Version = PInvoke.PROCESS_POWER_THROTTLING_CURRENT_VERSION };
    var ok3 = PInvoke.GetProcessInformation(PInvoke.GetCurrentProcess(), PROCESS_INFORMATION_CLASS.ProcessPowerThrottling, &back, (uint)sizeof(PROCESS_POWER_THROTTLING_STATE));
    var pri = PInvoke.GetPriorityClass(PInvoke.GetCurrentProcess());
    R($"## EcoQoS / 优先级\n- SetProcessInformation(ProcessPowerThrottling)={(bool)ok}，读回 ControlMask=0x{back.ControlMask:X} StateMask=0x{back.StateMask:X}（{(bool)ok3}）");
    R($"- SetPriorityClass(BELOW_NORMAL)={(bool)ok2}，读回 0x{pri:X}（0x4000=BELOW_NORMAL）；Process.PriorityClass={Process.GetCurrentProcess().PriorityClass}");
}

// ---------- 2. 游戏清单：Steam / Epic / Minecraft ----------
var gameDirs = GameLibrary.Discover(R);

var swIdx = Stopwatch.StartNew();
var exeCount = GameLibrary.IndexExeNames(gameDirs);
R($"- 启动时索引游戏库 exe 名：{exeCount} 个，耗时 {swIdx.ElapsedMilliseconds} ms（之后缓存）；默认排除：{string.Join(",", GameLibrary.Excluded)}");
var fastHits = GameLibrary.MatchRunningFast(gameDirs);
R($"- 优化版匹配（排除清单生效）当前命中：{(fastHits.Count == 0 ? "无" : string.Join("; ", fastHits))}");

// ---------- 3. NVML ----------
var nvml = Nvml.TryInit(R);

// ---------- 4. 单次检查 ----------
GameCheck Check(bool withGpu, bool fast = false)
{
    var sw = Stopwatch.StartNew();
    PInvoke.SHQueryUserNotificationState(out var quns);
    var t1 = sw.Elapsed.TotalMilliseconds;
    var fg = PInvoke.GetForegroundWindow();
    var fs = Fullscreen.Describe(fg);
    var t2 = sw.Elapsed.TotalMilliseconds;
    var hit = fast ? GameLibrary.MatchRunningFast(gameDirs) : GameLibrary.MatchRunning(gameDirs);
    var t3 = sw.Elapsed.TotalMilliseconds;
    uint? gpu = withGpu && nvml ? Nvml.Utilization() : null;
    var t4 = sw.Elapsed.TotalMilliseconds;
    bool quNsGame = quns is QUERY_USER_NOTIFICATION_STATE.QUNS_RUNNING_D3D_FULL_SCREEN or QUERY_USER_NOTIFICATION_STATE.QUNS_BUSY
        or QUERY_USER_NOTIFICATION_STATE.QUNS_PRESENTATION_MODE;
    bool gaming = quNsGame || fs.CoversMonitorBorderless || hit.Count > 0;
    return new GameCheck(quns.ToString(), fs, hit, gpu, gaming, t1, t2 - t1, t3 - t2, t4 - t3, sw.Elapsed.TotalMilliseconds);
}

var first = Check(true);
R("\n## 本机当前状态（一次完整检查）");
R($"- SHQueryUserNotificationState = {first.Quns}");
R($"- 前台窗口：class={first.Fg.Class} 进程={first.Fg.Process} 覆盖整屏={first.Fg.CoversMonitor} 无边框={first.Fg.Borderless} → 覆盖整屏无边框={first.Fg.CoversMonitorBorderless}");
R($"- 游戏清单命中：{(first.Hits.Count == 0 ? "无" : string.Join("; ", first.Hits))}");
R($"- GPU 占用（NVML）：{(first.Gpu is { } g ? g + "%" : "不可用")}");
R($"- 判定（原始做法）：{(first.Gaming ? "在打游戏" : "不在打游戏")}");
var firstFast = Check(true, fast: true);
R($"- 判定（优化版 + 排除清单）：{(firstFast.Gaming ? "在打游戏" : "不在打游戏")}；命中={(firstFast.Hits.Count == 0 ? "无" : string.Join("; ", firstFast.Hits))}");

// ---------- 5. 用不可见的全屏无边框窗口验证判定逻辑 ----------
R("\n## 判定逻辑自测（不可见窗口，不上屏）");
unsafe
{
    int w = PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_CXSCREEN), h = PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_CYSCREEN);
    {
        const string cls = "Static", title = "xiansi-m0-probe";
        var popup = PInvoke.CreateWindowEx(WINDOW_EX_STYLE.WS_EX_TOOLWINDOW | WINDOW_EX_STYLE.WS_EX_NOACTIVATE, cls, title, WINDOW_STYLE.WS_POPUP, 0, 0, w, h, HWND.Null, null, null, null);
        var framed = PInvoke.CreateWindowEx(WINDOW_EX_STYLE.WS_EX_TOOLWINDOW | WINDOW_EX_STYLE.WS_EX_NOACTIVATE, cls, title, WINDOW_STYLE.WS_OVERLAPPEDWINDOW, 0, 0, w, h, HWND.Null, null, null, null);
        var small = PInvoke.CreateWindowEx(WINDOW_EX_STYLE.WS_EX_TOOLWINDOW | WINDOW_EX_STYLE.WS_EX_NOACTIVATE, cls, title, WINDOW_STYLE.WS_POPUP, 100, 100, 800, 600, HWND.Null, null, null, null);
        foreach (var (name, hwnd, expect) in new[] { ("全屏无边框 WS_POPUP", popup, true), ("全屏带边框 WS_OVERLAPPEDWINDOW", framed, false), ("小尺寸 WS_POPUP", small, false) })
        {
            var d = Fullscreen.Describe(hwnd, requireVisible: false);
            R($"- {name}: 可见={PInvoke.IsWindowVisible(hwnd)} 覆盖整屏={d.CoversMonitor} 无边框={d.Borderless} → 判定={d.CoversMonitorBorderless}（期望 {expect}）{(d.CoversMonitorBorderless == expect ? " PASS" : " FAIL")}");
            PInvoke.DestroyWindow(hwnd);
        }
    }
}

// ---------- 6. 开销 ----------
R("\n## 单次检查开销（BELOW_NORMAL + EcoQoS 下，200 次）");
foreach (var (withGpu, fast) in new[] { (false, false), (true, false), (true, true) })
{
    var list = new List<GameCheck>();
    var cpu0 = Process.GetCurrentProcess().TotalProcessorTime;
    for (int i = 0; i < 200; i++) list.Add(Check(withGpu, fast));
    var cpu = (Process.GetCurrentProcess().TotalProcessorTime - cpu0).TotalMilliseconds / 200;
    static string S(IEnumerable<double> v) { var s = v.OrderBy(x => x).ToList(); return $"平均 {s.Average():F3} / P50 {s[s.Count / 2]:F3} / P99 {s[(int)(s.Count * 0.99)]:F3}"; }
    R($"- {(fast ? "优化版匹配 + " : "逐个取路径 + ")}{(withGpu ? "含 NVML" : "不含 GPU")}：总耗时 {S(list.Select(x => x.TotalMs))} ms；CPU 时间约 {cpu:F3} ms/次");
    R($"  - SHQueryUserNotificationState {S(list.Select(x => x.QunsMs))}；前台窗口几何 {S(list.Select(x => x.FgMs))}；进程匹配 {S(list.Select(x => x.ProcMs))}{(withGpu ? "；NVML " + S(list.Select(x => x.GpuMs)) : "")}");
}
File.WriteAllText(Path.Combine(results, "game-detect.md"), "# 游戏判定与降频实测\n\n" + report);
if (nvml) Nvml.Shutdown();

record GameCheck(string Quns, FgInfo Fg, List<string> Hits, uint? Gpu, bool Gaming, double QunsMs, double FgMs, double ProcMs, double GpuMs, double TotalMs);
record FgInfo(string Class, string Process, bool CoversMonitor, bool Borderless)
{
    public bool CoversMonitorBorderless => CoversMonitor && Borderless;
}

static class Fullscreen
{
    static readonly HashSet<string> ShellClasses = ["Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"];
    public static unsafe FgInfo Describe(HWND hwnd, bool requireVisible = true)
    {
        if (hwnd.IsNull) return new("(none)", "-", false, false);
        Span<char> buf = stackalloc char[256];
        int n;
        fixed (char* p = buf) n = PInvoke.GetClassName(hwnd, p, 256);
        var cls = new string(buf[..n]);
        uint pid;
        PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        var proc = ProcName(pid);
        if (ShellClasses.Contains(cls) || (requireVisible && !PInvoke.IsWindowVisible(hwnd))) return new(cls, proc, false, false);
        RECT r;
        // 优先用 DWM 的真实边界（排除阴影），失败再用 GetWindowRect
        if (PInvoke.DwmGetWindowAttribute(hwnd, DWMWINDOWATTRIBUTE.DWMWA_EXTENDED_FRAME_BOUNDS, &r, (uint)sizeof(RECT)).Failed)
            PInvoke.GetWindowRect(hwnd, out r);
        var mon = PInvoke.MonitorFromWindow(hwnd, MONITOR_FROM_FLAGS.MONITOR_DEFAULTTONEAREST);
        var mi = new MONITORINFO { cbSize = (uint)sizeof(MONITORINFO) };
        PInvoke.GetMonitorInfo(mon, &mi);
        var m = mi.rcMonitor;
        bool covers = r.left <= m.left && r.top <= m.top && r.right >= m.right && r.bottom >= m.bottom;
        var style = (WINDOW_STYLE)(uint)PInvoke.GetWindowLong(hwnd, WINDOW_LONG_PTR_INDEX.GWL_STYLE);
        bool borderless = (style & (WINDOW_STYLE.WS_CAPTION | WINDOW_STYLE.WS_THICKFRAME)) == 0;
        return new(cls, proc, covers, borderless);
    }

    public static unsafe string ProcName(uint pid)
    {
        var h = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h.IsNull) return $"pid {pid}";
        try
        {
            Span<char> buf = stackalloc char[1024];
            uint len = 1024;
            fixed (char* p = buf)
                if (!PInvoke.QueryFullProcessImageName(h, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, p, &len)) return $"pid {pid}";
            return new string(buf[..(int)len]);
        }
        finally { PInvoke.CloseHandle(h); }
    }
}

static class GameLibrary
{
    public static List<(string kind, string dir)> Discover(Action<string> R)
    {
        var dirs = new List<(string, string)>();
        R("\n## 游戏清单来源");
        // Steam：HKCU\Software\Valve\Steam\SteamPath → steamapps\libraryfolders.vdf → 各库的 steamapps\common
        var steam = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Valve\Steam", "SteamPath", null) as string;
        if (steam != null)
        {
            var vdf = Path.Combine(steam, "steamapps", "libraryfolders.vdf");
            var libs = new List<string> { steam };
            if (File.Exists(vdf))
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(vdf), "\"path\"\\s+\"([^\"]+)\""))
                    libs.Add(m.Groups[1].Value.Replace(@"\\", @"\"));
            foreach (var l in libs.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var common = Path.Combine(l, "steamapps", "common");
                if (Directory.Exists(common)) dirs.Add(("Steam", Path.GetFullPath(common)));
            }
            R($"- Steam：SteamPath={steam}，库 {libs.Count} 个，common 目录 {dirs.Count(d => d.Item1 == "Steam")} 个");
        }
        else R("- Steam：未安装（注册表无 SteamPath）");
        // Epic：C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests\*.item 的 InstallLocation
        var man = @"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests";
        int epic = 0;
        if (Directory.Exists(man))
            foreach (var f in Directory.EnumerateFiles(man, "*.item"))
            {
                try
                {
                    var loc = JsonDocument.Parse(File.ReadAllText(f)).RootElement.GetProperty("InstallLocation").GetString();
                    if (!string.IsNullOrEmpty(loc)) { dirs.Add(("Epic", Path.GetFullPath(loc))); epic++; }
                }
                catch { }
            }
        R(Directory.Exists(man) ? $"- Epic：清单 {epic} 个" : "- Epic：未安装（无 Manifests 目录）");
        R("- Minecraft：按进程名 Minecraft.Windows.exe / MinecraftLauncher.exe，以及窗口标题含 Minecraft 的 javaw.exe");
        return dirs;
    }

    static readonly string[] McNames = ["Minecraft.Windows", "MinecraftLauncher", "Minecraft"];
    /// <summary>默认排除：装在 Steam 库里但不是游戏的常驻工具（可由用户在界面增删）。</summary>
    public static readonly HashSet<string> Excluded = new(StringComparer.OrdinalIgnoreCase) { "wallpaper32", "wallpaper64", "webwallpaper32", "steamwebhelper", "vrmonitor", "vrserver", "vrcompositor", "vrdashboard" };
    static HashSet<string>? _exeNames;
    public static int IndexExeNames(List<(string kind, string dir)> dirs)
    {
        _exeNames = new(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, d) in dirs)
            try { foreach (var f in Directory.EnumerateFiles(d, "*.exe", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint })) _exeNames.Add(Path.GetFileNameWithoutExtension(f)); }
            catch { }
        return _exeNames.Count;
    }
    public static List<string> MatchRunningFast(List<(string kind, string dir)> dirs)
    {
        var hits = new List<string>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                var n = p.ProcessName;
                if (McNames.Contains(n, StringComparer.OrdinalIgnoreCase)) { hits.Add($"Minecraft: {n}"); continue; }
                if (n.Equals("javaw", StringComparison.OrdinalIgnoreCase) && p.MainWindowTitle.Contains("Minecraft", StringComparison.OrdinalIgnoreCase)) { hits.Add("Minecraft(Java): javaw"); continue; }
                if (_exeNames is null || !_exeNames.Contains(n) || Excluded.Contains(n)) continue;
                var path = Fullscreen.ProcName((uint)p.Id); // 只对名字命中的进程取完整路径，防同名误报
                foreach (var (kind, dir) in dirs)
                    if (path.StartsWith(dir + @"\", StringComparison.OrdinalIgnoreCase)) { hits.Add($"{kind}: {Path.GetFileName(path)}"); break; }
            }
            catch { }
            finally { p.Dispose(); }
        }
        return hits;
    }
    public static List<string> MatchRunning(List<(string kind, string dir)> dirs)
    {
        var hits = new List<string>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (McNames.Contains(p.ProcessName, StringComparer.OrdinalIgnoreCase)) { hits.Add($"Minecraft: {p.ProcessName}"); continue; }
                if (p.ProcessName.Equals("javaw", StringComparison.OrdinalIgnoreCase) && p.MainWindowTitle.Contains("Minecraft", StringComparison.OrdinalIgnoreCase))
                { hits.Add("Minecraft(Java): javaw"); continue; }
                if (dirs.Count == 0) continue;
                var path = Fullscreen.ProcName((uint)p.Id);
                if (!path.Contains('\\')) continue;
                foreach (var (kind, dir) in dirs)
                    if (path.StartsWith(dir + @"\", StringComparison.OrdinalIgnoreCase)) { hits.Add($"{kind}: {Path.GetFileName(path)}"); break; }
            }
            catch { }
            finally { p.Dispose(); }
        }
        return hits;
    }
}

static unsafe class Nvml
{
    [DllImport("nvml.dll")] static extern int nvmlInit_v2();
    [DllImport("nvml.dll")] static extern int nvmlShutdown();
    [DllImport("nvml.dll")] static extern int nvmlDeviceGetHandleByIndex_v2(uint i, out nint dev);
    [DllImport("nvml.dll")] static extern int nvmlDeviceGetUtilizationRates(nint dev, out Util u);
    [DllImport("nvml.dll")] static extern int nvmlDeviceGetName(nint dev, byte* name, uint len);
    [DllImport("nvml.dll")] static extern int nvmlSystemGetDriverVersion(byte* v, uint len);
    struct Util { public uint gpu, memory; }
    static nint _dev;
    public static bool TryInit(Action<string> R)
    {
        R("\n## NVML");
        try
        {
            var sw = Stopwatch.StartNew();
            int rc = nvmlInit_v2();
            if (rc != 0) { R($"- nvmlInit_v2 rc={rc}"); return false; }
            nvmlDeviceGetHandleByIndex_v2(0, out _dev);
            byte* n = stackalloc byte[96]; nvmlDeviceGetName(_dev, n, 96);
            byte* v = stackalloc byte[80]; nvmlSystemGetDriverVersion(v, 80);
            R($"- 已加载（System32\\nvml.dll，随驱动提供），初始化 {sw.ElapsedMilliseconds} ms；GPU0={Marshal.PtrToStringUTF8((nint)n)}，驱动 {Marshal.PtrToStringUTF8((nint)v)}");
            return true;
        }
        catch (DllNotFoundException) { R("- 没有 nvml.dll（非 NVIDIA 显卡），GPU 信号不可用"); return false; }
    }
    public static uint Utilization() => nvmlDeviceGetUtilizationRates(_dev, out var u) == 0 ? u.gpu : uint.MaxValue;
    public static void Shutdown() => nvmlShutdown();
}
