using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Browser;
using Xiansi.Guard.Policy.VirtualDesktop;

namespace Xiansi.Guard.VirtualDesktop;

/// <summary>
/// 生产虚拟桌面驱动：
/// - CreateDesktopW 创建隐藏桌面 + CreateProcessW(lpDesktop, SW_SHOWNOACTIVATE) 启动目标程序与原生 STA Worker；
/// - 复用 JobObjectProcessHost（JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE）托管全部进程树；
/// - PrintWindow(PW_RENDERFULLCONTENT) 离屏抓帧，全程零切桌面、零输入注入、零 UAC。
/// </summary>
public sealed class WindowsVirtualDesktopDriver : IVirtualDesktopDriver
{
    private sealed class DesktopSession : IDisposable
    {
        public required string SessionId { get; init; }
        public required string DesktopName { get; init; }
        public required nint DesktopHandle { get; set; }
        public required JobObjectProcessHost JobHost { get; init; }
        public required int TargetPid { get; init; }
        public required string ProcessName { get; init; }
        public required string IpcDir { get; init; }
        public nint TargetHwnd { get; set; }
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                JobHost.KillTree();
            }
            catch
            {
            }

            if (DesktopHandle != 0)
            {
                // 等待子进程句柄释放后再关闭隐藏桌面句柄
                Thread.Sleep(150);
                _ = VirtualDesktopWin32.CloseDesktop(DesktopHandle);
                DesktopHandle = 0;
            }
        }
    }

    private readonly ConcurrentDictionary<string, DesktopSession> _sessions = new(StringComparer.Ordinal);

    public async Task<VdLaunchResult> LaunchAsync(VdLaunchSpec spec, CancellationToken ct)
    {
        var desktopName = $"XiansiVd_{Guid.NewGuid():N}"[..20];
        var hDesktop = VirtualDesktopWin32.CreateDesktopW(
            desktopName,
            0,
            0,
            0,
            VirtualDesktopWin32.DesktopAllAccess,
            0);
        if (hDesktop == 0)
        {
            var err = new Win32Exception(Marshal.GetLastWin32Error()).Message;
            return new VdLaunchResult(false, null, null, null, null, "vd_desktop_create_failed", err);
        }

        var job = JobObjectProcessHost.CreateKillOnClose();
        var cmdLine = string.IsNullOrWhiteSpace(spec.Arguments)
            ? $"\"{spec.AppPath}\""
            : $"\"{spec.AppPath}\" {spec.Arguments}";

        if (!StartProcessOnDesktop(desktopName, cmdLine, spec.WorkingDir, out var pi, out var startErr))
        {
            job.Dispose();
            _ = VirtualDesktopWin32.CloseDesktop(hDesktop);
            return new VdLaunchResult(false, null, null, null, null, "vd_launch_failed", startErr);
        }

        try
        {
            try
            {
                using var proc = Process.GetProcessById(pi.dwProcessId);
                _ = job.TryAssign(proc);
            }
            catch
            {
            }

            var processName = Path.GetFileNameWithoutExtension(spec.AppPath);
            var session = new DesktopSession
            {
                SessionId = spec.SessionId,
                DesktopName = desktopName,
                DesktopHandle = hDesktop,
                JobHost = job,
                TargetPid = pi.dwProcessId,
                ProcessName = processName,
                IpcDir = spec.IpcDir,
            };

            // 等待目标可见窗口出现在隐藏桌面上
            var deadline = DateTime.UtcNow.AddSeconds(Math.Clamp(spec.TimeoutSeconds, 1, 30));
            nint hwnd = 0;
            while (DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                var wins = VirtualDesktopWin32.EnumerateDesktopWindowsForPid(hDesktop, pi.dwProcessId);
                if (wins.Count > 0)
                {
                    hwnd = wins[0];
                    break;
                }

                await Task.Delay(100, ct).ConfigureAwait(false);
            }

            if (hwnd == 0)
            {
                session.Dispose();
                return new VdLaunchResult(false, null, null, null, null, "vd_window_timeout", "no visible window detected on hidden desktop");
            }

            session.TargetHwnd = hwnd;
            _sessions[spec.SessionId] = session;

            var title = VirtualDesktopWin32.ReadWindowTitle(hwnd);
            var fingerprint = BuildFingerprint(hwnd, pi.dwProcessId);
            return new VdLaunchResult(true, Path.GetFileName(spec.AppPath), processName, title, fingerprint);
        }
        finally
        {
            if (pi.hThread != 0) _ = VirtualDesktopWin32.CloseHandle(pi.hThread);
            if (pi.hProcess != 0) _ = VirtualDesktopWin32.CloseHandle(pi.hProcess);
        }
    }

    public Task<VdFrameResult> CaptureFrameAsync(string sessionId, string outputFilePath, int? maxWidth, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!_sessions.TryGetValue(sessionId, out var session))
        {
            return Task.FromResult(new VdFrameResult(false, string.Empty, 0, 0, 0, string.Empty, string.Empty, string.Empty, "vd_session_not_found"));
        }

        var hwnd = RefreshWindowHandle(session);
        if (hwnd == 0)
        {
            return Task.FromResult(new VdFrameResult(false, string.Empty, 0, 0, 0, string.Empty, string.Empty, string.Empty, "vd_window_closed"));
        }

        var cap = VirtualDesktopWin32.CaptureWindowToPng(hwnd, outputFilePath, maxWidth);
        if (!cap.Ok)
        {
            return Task.FromResult(new VdFrameResult(false, string.Empty, 0, 0, 0, string.Empty, string.Empty, string.Empty, "vd_capture_failed", cap.Error));
        }

        var title = VirtualDesktopWin32.ReadWindowTitle(hwnd);
        var fp = BuildFingerprint(hwnd, session.TargetPid);
        return Task.FromResult(new VdFrameResult(true, outputFilePath, cap.Width, cap.Height, cap.Bytes, cap.Sha256, title, fp));
    }

    public async Task<VdUiaTreeResult> ReadUiaTreeAsync(string sessionId, CancellationToken ct)
    {
        if (!_sessions.TryGetValue(sessionId, out var session))
        {
            return new VdUiaTreeResult(false, string.Empty, string.Empty, string.Empty, [], "vd_session_not_found");
        }

        var hwnd = RefreshWindowHandle(session);
        if (hwnd == 0)
        {
            return new VdUiaTreeResult(false, session.ProcessName, string.Empty, string.Empty, [], "vd_window_closed");
        }

        var req = new UiaWorkerRequest("tree", hwnd.ToInt64(), MaxNodes: VirtualDesktopLimits.Default.MaxUiaNodes + 1);
        var resp = await RunWorkerAsync(session, req, ct).ConfigureAwait(false);
        var fp = BuildFingerprint(hwnd, session.TargetPid);
        var title = resp?.WindowTitle ?? VirtualDesktopWin32.ReadWindowTitle(hwnd);
        if (resp == null || !resp.Succeeded)
        {
            return new VdUiaTreeResult(false, session.ProcessName, title, fp, [], resp?.ErrorCode ?? "uia_worker_failed", resp?.ErrorDetail);
        }

        return new VdUiaTreeResult(true, session.ProcessName, title, fp, resp.Nodes ?? []);
    }

    public async Task<VdUiaActionResult> ExecuteUiaActionAsync(
        string sessionId,
        string elementId,
        VirtualDesktopActionKind action,
        string? value,
        CancellationToken ct)
    {
        if (!_sessions.TryGetValue(sessionId, out var session))
        {
            return new VdUiaActionResult(false, null, null, null, string.Empty, string.Empty, "vd_session_not_found");
        }

        var hwnd = RefreshWindowHandle(session);
        if (hwnd == 0)
        {
            return new VdUiaActionResult(false, null, null, null, string.Empty, string.Empty, "vd_window_closed");
        }

        var actionName = action switch
        {
            VirtualDesktopActionKind.Invoke => "invoke",
            VirtualDesktopActionKind.SetValue => "set_value",
            VirtualDesktopActionKind.Toggle => "toggle",
            _ => "select",
        };
        var req = new UiaWorkerRequest("action", hwnd.ToInt64(), elementId, actionName, value);
        var resp = await RunWorkerAsync(session, req, ct).ConfigureAwait(false);
        var fp = BuildFingerprint(hwnd, session.TargetPid);
        var title = resp?.WindowTitle ?? VirtualDesktopWin32.ReadWindowTitle(hwnd);
        if (resp == null || !resp.Succeeded)
        {
            return new VdUiaActionResult(false, null, null, null, title, fp, resp?.ErrorCode ?? "uia_worker_failed", resp?.ErrorDetail);
        }

        return new VdUiaActionResult(true, resp.StateBefore, resp.StateAfter, resp.ReadbackValue, title, fp);
    }

    public VdWindowState? GetWindowState(string sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var session))
        {
            return null;
        }

        var hwnd = RefreshWindowHandle(session);
        if (hwnd == 0)
        {
            return new VdWindowState(false, session.ProcessName, string.Empty, string.Empty);
        }

        return new VdWindowState(
            true,
            session.ProcessName,
            VirtualDesktopWin32.ReadWindowTitle(hwnd),
            BuildFingerprint(hwnd, session.TargetPid));
    }

    public void CloseSession(string sessionId)
    {
        if (_sessions.TryRemove(sessionId, out var session))
        {
            session.Dispose();
        }
    }

    public void StopAll()
    {
        foreach (var kv in _sessions.ToArray())
        {
            if (_sessions.TryRemove(kv.Key, out var session))
            {
                session.Dispose();
            }
        }
    }

    private static async Task<UiaWorkerResponse?> RunWorkerAsync(DesktopSession session, UiaWorkerRequest req, CancellationToken ct)
    {
        var guardExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(guardExe))
        {
            return new UiaWorkerResponse(false, string.Empty, ErrorCode: "worker_exe_unavailable");
        }

        Directory.CreateDirectory(session.IpcDir);
        var token = Guid.NewGuid().ToString("N");
        var reqFile = Path.Combine(session.IpcDir, $"vd-req-{token}.json");
        var respFile = Path.Combine(session.IpcDir, $"vd-resp-{token}.json");
        try
        {
            File.WriteAllText(reqFile, JsonSerializer.Serialize(req));
            var cmd = $"\"{guardExe}\" vd-worker --req \"{reqFile}\" --resp \"{respFile}\"";
            if (!StartProcessOnDesktop(session.DesktopName, cmd, session.IpcDir, out var pi, out var err))
            {
                return new UiaWorkerResponse(false, string.Empty, ErrorCode: "worker_start_failed", ErrorDetail: err);
            }

            try
            {
                try
                {
                    using var proc = Process.GetProcessById(pi.dwProcessId);
                    _ = session.JobHost.TryAssign(proc);
                }
                catch
                {
                }

                var waitRes = await Task.Run(() => VirtualDesktopWin32.WaitForSingleObject(pi.hProcess, 15_000), ct).ConfigureAwait(false);
                if (waitRes != VirtualDesktopWin32.WaitObject0)
                {
                    _ = VirtualDesktopWin32.TerminateProcess(pi.hProcess, 1);
                    return new UiaWorkerResponse(false, string.Empty, ErrorCode: "worker_timeout");
                }
            }
            finally
            {
                if (pi.hThread != 0) _ = VirtualDesktopWin32.CloseHandle(pi.hThread);
                if (pi.hProcess != 0) _ = VirtualDesktopWin32.CloseHandle(pi.hProcess);
            }

            if (!File.Exists(respFile))
            {
                return new UiaWorkerResponse(false, string.Empty, ErrorCode: "worker_no_response");
            }

            return JsonSerializer.Deserialize<UiaWorkerResponse>(File.ReadAllText(respFile));
        }
        finally
        {
            try { if (File.Exists(reqFile)) File.Delete(reqFile); } catch { }
            try { if (File.Exists(respFile)) File.Delete(respFile); } catch { }
        }
    }

    private static nint RefreshWindowHandle(DesktopSession session)
    {
        if (session.TargetHwnd != 0 && VirtualDesktopWin32.IsWindow(session.TargetHwnd))
        {
            return session.TargetHwnd;
        }

        if (session.DesktopHandle == 0)
        {
            return 0;
        }

        var wins = VirtualDesktopWin32.EnumerateDesktopWindowsForPid(session.DesktopHandle, session.TargetPid);
        session.TargetHwnd = wins.Count > 0 ? wins[0] : 0;
        return session.TargetHwnd;
    }

    private static string BuildFingerprint(nint hwnd, int pid)
    {
        if (VirtualDesktopWin32.GetWindowRect(hwnd, out var rc))
        {
            return $"{hwnd.ToInt64():X}:{pid}:{rc.Width}x{rc.Height}";
        }

        return $"{hwnd.ToInt64():X}:{pid}:0x0";
    }

    private static bool StartProcessOnDesktop(
        string desktopName,
        string commandLine,
        string? workingDir,
        out VirtualDesktopWin32.ProcessInformation pi,
        out string? error)
    {
        error = null;
        var si = new VirtualDesktopWin32.StartupInfoW
        {
            cb = Marshal.SizeOf<VirtualDesktopWin32.StartupInfoW>(),
            lpDesktop = desktopName,
            dwFlags = VirtualDesktopWin32.StartfUseShowWindow,
            wShowWindow = VirtualDesktopWin32.SwShowNoActivate,
        };
        var sb = new StringBuilder(commandLine);
        var ok = VirtualDesktopWin32.CreateProcessW(
            null,
            sb,
            0,
            0,
            false,
            0,
            0,
            string.IsNullOrWhiteSpace(workingDir) ? null : workingDir,
            ref si,
            out pi);
        if (!ok)
        {
            error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
        }

        return ok;
    }
}
