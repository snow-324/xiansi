using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Spike.VirtualDesktopQ10;

/// <summary>
/// 编排 V1（隐藏桌面与零主桌面干扰）、V2（PrintWindow / BitBlt 抓图）、
/// V3（隐藏桌面 UIA 零输入注入操作）与 V4（标准控件 vs 自绘区域 + 可选记事本只读探测）。
/// </summary>
internal static class V1ToV4DesktopSuite
{
    private const string ExpectedInputValue = "hello-xiansi";

    public static async Task<(V1Report V1, V2Report? V2, V3Report? V3, V4Report? V4)> RunAsync()
    {
        Directory.CreateDirectory(SpikePaths.FramesDir);
        Directory.CreateDirectory(SpikePaths.IpcDir);

        var desktopName = $"XiansiSpikeVd_{Guid.NewGuid():N}"[..22];
        var hDesktop = NativeWin32.CreateDesktopW(
            desktopName,
            IntPtr.Zero,
            IntPtr.Zero,
            0,
            NativeWin32.DESKTOP_ALL_ACCESS,
            IntPtr.Zero);

        if (hDesktop == IntPtr.Zero)
        {
            var err = new Win32Exception(Marshal.GetLastWin32Error()).Message;
            var failV1 = new V1Report(
                Status: "FAIL",
                DesktopName: desktopName,
                DesktopCreated: false,
                TargetPid: 0,
                TargetHwnd: 0,
                WindowEnumeratedOnHiddenDesktop: false,
                ForegroundMonitor: new ForegroundMonitorReport(0, "", 0, 0, false, []),
                TargetProcessTerminated: false,
                WorkerProcessTerminated: false,
                CloseDesktopSucceeded: false,
                ResidualTargetProcesses: 0,
                Error: $"CreateDesktopW failed: {err}");
            return (failV1, null, null, null);
        }

        // 启动主桌面焦点监视器（每 50ms 采样一次 GetForegroundWindow）
        var fgBaseline = NativeWin32.GetForegroundWindow();
        var fgBaselineTitle = NativeWin32.ReadWindowTitle(fgBaseline);
        var fgChanges = new List<string>();
        var fgSamples = 0;
        var targetAppearedOnMain = false;
        using var fgCts = new CancellationTokenSource();
        var fgTask = Task.Run(async () =>
        {
            var last = fgBaseline;
            while (!fgCts.IsCancellationRequested)
            {
                fgSamples++;
                var cur = NativeWin32.GetForegroundWindow();
                if (cur != last)
                {
                    var title = NativeWin32.ReadWindowTitle(cur);
                    lock (fgChanges)
                    {
                        fgChanges.Add($"{DateTime.UtcNow:HH:mm:ss.fff} 0x{last.ToInt64():X} -> 0x{cur.ToInt64():X} ({title})");
                    }
                    if (title.Contains("Xiansi VD-0 Q10 Target", StringComparison.OrdinalIgnoreCase))
                    {
                        targetAppearedOnMain = true;
                    }
                    last = cur;
                }

                try { await Task.Delay(50, fgCts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        });

        var exePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve current executable path.");
        var readyFile = Path.Combine(SpikePaths.IpcDir, $"target-ready-{Guid.NewGuid():N}.txt");
        var workerReqFile = Path.Combine(SpikePaths.IpcDir, $"worker-req-{Guid.NewGuid():N}.json");
        var workerRespFile = Path.Combine(SpikePaths.IpcDir, $"worker-resp-{Guid.NewGuid():N}.json");

        NativeWin32.PROCESS_INFORMATION targetPi = default;
        NativeWin32.PROCESS_INFORMATION workerPi = default;
        NativeWin32.PROCESS_INFORMATION notepadPi = default;
        var targetLaunched = false;
        var workerLaunched = false;
        var notepadLaunched = false;
        var targetTerminated = false;
        var workerTerminated = false;
        var notepadTerminated = false;
        var closeDesktopOk = false;

        long targetHwndVal = 0;
        var enumeratedOnHidden = false;
        V2Report? v2 = null;
        V3Report? v3 = null;
        V4Report? v4 = null;
        string? v1Error = null;

        try
        {
            // 1. 在隐藏桌面启动内置测试窗体（SW_SHOWNOACTIVATE）
            var targetCmd = $"\"{exePath}\" --target-win --ready-file \"{readyFile}\"";
            targetLaunched = StartOnDesktop(desktopName, targetCmd, out targetPi, out var startErr);
            if (!targetLaunched)
            {
                v1Error = $"Failed to start target window on hidden desktop: {startErr}";
                throw new InvalidOperationException(v1Error);
            }

            // 等待窗体 Shown 并写出 ready 文件（最多 8 秒）
            var deadline = DateTime.UtcNow.AddSeconds(8);
            while (DateTime.UtcNow < deadline && !File.Exists(readyFile))
            {
                await Task.Delay(100).ConfigureAwait(false);
            }

            if (File.Exists(readyFile))
            {
                var parts = File.ReadAllText(readyFile).Trim().Split('|');
                if (parts.Length == 2 && long.TryParse(parts[1], out var parsedHwnd))
                {
                    targetHwndVal = parsedHwnd;
                }
            }

            // 用 EnumDesktopWindows 交叉验证窗口确实位于隐藏桌面
            var hiddenWindows = NativeWin32.EnumerateDesktopWindowsForPid(hDesktop, targetPi.dwProcessId);
            if (hiddenWindows.Count > 0)
            {
                enumeratedOnHidden = true;
                if (targetHwndVal == 0)
                {
                    targetHwndVal = hiddenWindows[0].ToInt64();
                }
            }

            if (targetHwndVal == 0)
            {
                v1Error = "Target window handle could not be obtained on hidden desktop.";
                throw new InvalidOperationException(v1Error);
            }

            // 额外留 300ms 确保首次重绘完成
            await Task.Delay(300).ConfigureAwait(false);

            // 2. V2 主桌面跨桌面 PrintWindow 抓图（变更前）
            var pwMainBefore = FrameMetrics.CaptureViaPrintWindow(
                new IntPtr(targetHwndVal),
                "PrintWindow_MainDesktop_Before",
                Path.Combine(SpikePaths.FramesDir, "v2_printwindow_main_before.png"));

            // 3. V4 可选：在隐藏桌面启动本机无害 notepad.exe 做只读探测
            long notepadHwndVal = 0;
            var notepadNote = string.Empty;
            var notepadExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            if (File.Exists(notepadExe))
            {
                notepadLaunched = StartOnDesktop(desktopName, $"\"{notepadExe}\"", out notepadPi, out var npErr);
                if (notepadLaunched)
                {
                    var npDeadline = DateTime.UtcNow.AddSeconds(3);
                    while (DateTime.UtcNow < npDeadline)
                    {
                        var npWins = NativeWin32.EnumerateDesktopWindowsForPid(hDesktop, notepadPi.dwProcessId);
                        if (npWins.Count > 0)
                        {
                            notepadHwndVal = npWins[0].ToInt64();
                            break;
                        }
                        await Task.Delay(150).ConfigureAwait(false);
                    }
                    if (notepadHwndVal == 0)
                    {
                        notepadNote = "notepad.exe 启动后 3 秒内未在隐藏桌面枚举到同 PID 可见顶层窗口（Win11 新版记事本可能由宿主进程代管或单实例复用）。";
                    }
                }
                else
                {
                    notepadNote = $"notepad.exe 启动失败：{npErr}";
                }
            }
            else
            {
                notepadNote = "未在 System32 找到 notepad.exe。";
            }

            // 4. 在隐藏桌面启动 STA Worker（CreateProcessW + lpDesktop，无需切换线程桌面）
            var workerReq = new WorkerRequest(targetHwndVal, notepadHwndVal, SpikePaths.FramesDir, ExpectedInputValue);
            File.WriteAllText(workerReqFile, JsonSerializer.Serialize(workerReq, new JsonSerializerOptions { WriteIndented = true }));

            var workerCmd = $"\"{exePath}\" --hidden-worker --req \"{workerReqFile}\" --resp \"{workerRespFile}\"";
            workerLaunched = StartOnDesktop(desktopName, workerCmd, out workerPi, out var wErr);
            if (!workerLaunched)
            {
                v1Error = $"Failed to start hidden-desktop worker: {wErr}";
                throw new InvalidOperationException(v1Error);
            }

            // 等待 worker 完成（最多 20 秒）
            var waitRes = await Task.Run(() => NativeWin32.WaitForSingleObject(workerPi.hProcess, 20000)).ConfigureAwait(false);
            if (waitRes == NativeWin32.WAIT_OBJECT_0)
            {
                workerTerminated = true;
            }
            else
            {
                _ = NativeWin32.TerminateProcess(workerPi.hProcess, 1);
                _ = NativeWin32.WaitForSingleObject(workerPi.hProcess, 3000);
                workerTerminated = true;
            }

            // 5. V2 主桌面跨桌面 PrintWindow 抓图（变更后）
            var pwMainAfter = FrameMetrics.CaptureViaPrintWindow(
                new IntPtr(targetHwndVal),
                "PrintWindow_MainDesktop_After",
                Path.Combine(SpikePaths.FramesDir, "v2_printwindow_main_after.png"));

            if (File.Exists(workerRespFile))
            {
                var wResp = JsonSerializer.Deserialize<WorkerResponse>(File.ReadAllText(workerRespFile));
                if (wResp is not null)
                {
                    var pwMainChanged = pwMainBefore.Succeeded && pwMainAfter.Succeeded
                        && !string.Equals(pwMainBefore.Sha256, pwMainAfter.Sha256, StringComparison.Ordinal);
                    var pwWorkerChanged = wResp.PrintWindowWorkerBefore.Succeeded && wResp.PrintWindowWorkerAfter.Succeeded
                        && !string.Equals(wResp.PrintWindowWorkerBefore.Sha256, wResp.PrintWindowWorkerAfter.Sha256, StringComparison.Ordinal);
                    var bltWinChanged = wResp.BitBltWindowBefore.Succeeded && wResp.BitBltWindowAfter.Succeeded
                        && !string.Equals(wResp.BitBltWindowBefore.Sha256, wResp.BitBltWindowAfter.Sha256, StringComparison.Ordinal);
                    var bltDeskChanged = wResp.BitBltDesktopBefore.Succeeded && wResp.BitBltDesktopAfter.Succeeded
                        && !string.Equals(wResp.BitBltDesktopBefore.Sha256, wResp.BitBltDesktopAfter.Sha256, StringComparison.Ordinal);

                    var v2AnyGood = (pwWorkerChanged && wResp.PrintWindowWorkerAfter.NonBlackPixelRatio > 0.05)
                        || (pwMainChanged && pwMainAfter.NonBlackPixelRatio > 0.05)
                        || (bltWinChanged && wResp.BitBltWindowAfter.NonBlackPixelRatio > 0.05);

                    v2 = new V2Report(
                        Status: v2AnyGood ? "PASS" : "OBSERVED_LIMITATION",
                        PrintWindowMainBefore: pwMainBefore,
                        PrintWindowMainAfter: pwMainAfter,
                        PrintWindowWorkerBefore: wResp.PrintWindowWorkerBefore,
                        PrintWindowWorkerAfter: wResp.PrintWindowWorkerAfter,
                        BitBltWindowBefore: wResp.BitBltWindowBefore,
                        BitBltWindowAfter: wResp.BitBltWindowAfter,
                        BitBltDesktopBefore: wResp.BitBltDesktopBefore,
                        BitBltDesktopAfter: wResp.BitBltDesktopAfter,
                        PrintWindowMainHashChanged: pwMainChanged,
                        PrintWindowWorkerHashChanged: pwWorkerChanged,
                        BitBltWindowHashChanged: bltWinChanged,
                        BitBltDesktopHashChanged: bltDeskChanged);

                    v3 = wResp.V3;

                    // 清理 notepad 进程后再组装 V4
                    if (notepadLaunched)
                    {
                        notepadTerminated = TerminateAndClose(ref notepadPi);
                    }

                    var npSummary = new NotepadProbeSummary(
                        Attempted: notepadLaunched,
                        Pid: notepadPi.dwProcessId,
                        Hwnd: notepadHwndVal,
                        WindowFoundOnHiddenDesktop: notepadHwndVal != 0,
                        UiaElementCount: wResp.NotepadUiaElementCount,
                        PrintWindowCapture: wResp.NotepadPrintWindowCapture,
                        ProcessTerminated: notepadTerminated,
                        Note: string.IsNullOrEmpty(notepadNote) ? null : notepadNote);

                    v4 = new V4Report(
                        Status: "OBSERVED",
                        StandardInteractiveControlCount: wResp.StandardInteractiveControlCount,
                        CustomCanvasUiaDescendantCount: wResp.CustomCanvasUiaDescendantCount,
                        StandardRegionCrop: wResp.StandardRegionCrop,
                        CustomCanvasRegionCrop: wResp.CustomCanvasRegionCrop,
                        NotepadProbe: npSummary,
                        Conclusion: $"标准控件区 UIA 可识别 {wResp.StandardInteractiveControlCount} 个目标控件；自绘 Canvas 内部伪控件 UIA 识别数为 {wResp.CustomCanvasUiaDescendantCount}（PrintWindow 画面非黑像素占比 {wResp.CustomCanvasRegionCrop.NonBlackPixelRatio:P1}，非纯色占比 {wResp.CustomCanvasRegionCrop.NonDominantColorRatio:P1}）。");
                }
            }
            else
            {
                v1Error = "Hidden-desktop worker exited without producing response JSON.";
            }
        }
        catch (Exception ex)
        {
            v1Error ??= $"{ex.GetType().Name}: {ex.Message}";
        }
        finally
        {
            if (notepadLaunched && !notepadTerminated)
            {
                notepadTerminated = TerminateAndClose(ref notepadPi);
            }
            if (workerLaunched)
            {
                workerTerminated = TerminateAndClose(ref workerPi) || workerTerminated;
            }
            if (targetLaunched)
            {
                targetTerminated = TerminateAndClose(ref targetPi);
            }

            // 等待子进程句柄完全释放后再关闭桌面对象
            await Task.Delay(250).ConfigureAwait(false);
            closeDesktopOk = NativeWin32.CloseDesktop(hDesktop);

            fgCts.Cancel();
            try { await fgTask.ConfigureAwait(false); } catch (OperationCanceledException) { }
        }

        var residualTarget = 0;
        if (targetPi.dwProcessId > 0)
        {
            try
            {
                using var p = Process.GetProcessById(targetPi.dwProcessId);
                if (!p.HasExited)
                {
                    residualTarget = 1;
                }
            }
            catch
            {
                residualTarget = 0;
            }
        }

        ForegroundMonitorReport fgReport;
        lock (fgChanges)
        {
            fgReport = new ForegroundMonitorReport(
                BaselineHwnd: fgBaseline.ToInt64(),
                BaselineTitle: fgBaselineTitle,
                TotalSamples: fgSamples,
                ForegroundChanges: fgChanges.Count,
                TargetAppearedOnMainDesktop: targetAppearedOnMain,
                ChangeLog: fgChanges.ToArray());
        }

        var v1Passed = targetLaunched
            && targetHwndVal != 0
            && enumeratedOnHidden
            && !targetAppearedOnMain
            && targetTerminated
            && closeDesktopOk
            && residualTarget == 0
            && v1Error is null;

        var v1 = new V1Report(
            Status: v1Passed ? "PASS" : "FAIL",
            DesktopName: desktopName,
            DesktopCreated: true,
            TargetPid: targetPi.dwProcessId,
            TargetHwnd: targetHwndVal,
            WindowEnumeratedOnHiddenDesktop: enumeratedOnHidden,
            ForegroundMonitor: fgReport,
            TargetProcessTerminated: targetTerminated,
            WorkerProcessTerminated: workerTerminated,
            CloseDesktopSucceeded: closeDesktopOk,
            ResidualTargetProcesses: residualTarget,
            Error: v1Error);

        return (v1, v2, v3, v4);
    }

    private static bool StartOnDesktop(
        string desktopName,
        string commandLine,
        out NativeWin32.PROCESS_INFORMATION pi,
        out string? error)
    {
        error = null;
        var si = new NativeWin32.STARTUPINFOW
        {
            cb = Marshal.SizeOf<NativeWin32.STARTUPINFOW>(),
            lpDesktop = desktopName,
            dwFlags = NativeWin32.STARTF_USESHOWWINDOW,
            wShowWindow = NativeWin32.SW_SHOWNOACTIVATE,
        };

        var cmd = new StringBuilder(commandLine);
        var ok = NativeWin32.CreateProcessW(
            null,
            cmd,
            IntPtr.Zero,
            IntPtr.Zero,
            false,
            0,
            IntPtr.Zero,
            SpikePaths.RootDir,
            ref si,
            out pi);

        if (!ok)
        {
            error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
        }
        return ok;
    }

    private static bool TerminateAndClose(ref NativeWin32.PROCESS_INFORMATION pi)
    {
        var terminated = false;
        if (pi.hProcess != IntPtr.Zero)
        {
            var wait0 = NativeWin32.WaitForSingleObject(pi.hProcess, 100);
            if (wait0 == NativeWin32.WAIT_OBJECT_0)
            {
                terminated = true;
            }
            else
            {
                _ = NativeWin32.TerminateProcess(pi.hProcess, 0);
                terminated = NativeWin32.WaitForSingleObject(pi.hProcess, 4000) == NativeWin32.WAIT_OBJECT_0;
            }
            _ = NativeWin32.CloseHandle(pi.hProcess);
            pi.hProcess = IntPtr.Zero;
        }

        if (pi.hThread != IntPtr.Zero)
        {
            _ = NativeWin32.CloseHandle(pi.hThread);
            pi.hThread = IntPtr.Zero;
        }

        return terminated;
    }
}
