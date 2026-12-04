using System.Diagnostics;
using System.Drawing;
using System.Text.Json;
using System.Windows.Automation;

namespace Spike.VirtualDesktopQ10;

/// <summary>
/// 通过 CreateProcessW(STARTUPINFO.lpDesktop) 直接在隐藏桌面上启动的 STA Worker。
/// 无需调用任何线程桌面切换 API，即可在隐藏桌面原生执行 BitBlt 抓图与 UIA 控件树操作。
/// </summary>
internal static class HiddenDesktopWorker
{
    public static int Run(string requestPath, string responsePath)
    {
        var reqJson = File.ReadAllText(requestPath);
        var req = JsonSerializer.Deserialize<WorkerRequest>(reqJson)
            ?? throw new InvalidOperationException("Invalid worker request JSON.");

        var targetHwnd = new IntPtr(req.TargetHwnd);
        var framesDir = req.FramesDir;
        Directory.CreateDirectory(framesDir);

        // V2: 变更前抓图（隐藏桌面进程内 PrintWindow + BitBlt WindowDC + BitBlt DesktopDC）
        var pwBefore = FrameMetrics.CaptureViaPrintWindow(
            targetHwnd, "PrintWindow_Worker_Before", Path.Combine(framesDir, "v2_printwindow_worker_before.png"));
        var bltWinBefore = FrameMetrics.CaptureViaBitBltWindowDc(
            targetHwnd, "BitBlt_WindowDC_Before", Path.Combine(framesDir, "v2_bitblt_window_before.png"));
        var bltDeskBefore = FrameMetrics.CaptureViaBitBltDesktopDc(
            targetHwnd, "BitBlt_DesktopDC_Before", Path.Combine(framesDir, "v2_bitblt_desktop_before.png"));

        // V3: 隐藏桌面 UIA 控件树枚举 + 零输入注入操作（ValuePattern + InvokePattern）
        var v3 = RunV3UiaProbe(targetHwnd, req.ExpectedInputValue, out var standardCount, out var canvasDescendants);

        // 等待窗体重绘完成
        Thread.Sleep(250);

        // V2: 变更后抓图
        var pwAfter = FrameMetrics.CaptureViaPrintWindow(
            targetHwnd, "PrintWindow_Worker_After", Path.Combine(framesDir, "v2_printwindow_worker_after.png"));
        var bltWinAfter = FrameMetrics.CaptureViaBitBltWindowDc(
            targetHwnd, "BitBlt_WindowDC_After", Path.Combine(framesDir, "v2_bitblt_window_after.png"));
        var bltDeskAfter = FrameMetrics.CaptureViaBitBltDesktopDc(
            targetHwnd, "BitBlt_DesktopDC_After", Path.Combine(framesDir, "v2_bitblt_desktop_after.png"));

        var hashChanged = pwBefore.Succeeded && pwAfter.Succeeded && !string.Equals(pwBefore.Sha256, pwAfter.Sha256, StringComparison.Ordinal);
        v3 = v3 with { FrameHashChangedAfterAction = hashChanged };

        // V4: 标准控件区 vs 自绘 Canvas 区截图裁剪对比
        var standardCrop = FrameMetrics.CropAndAnalyze(
            pwAfter.FilePath,
            new Rectangle(12, 48, 610, 110),
            "V4_StandardControls_Crop",
            Path.Combine(framesDir, "v4_standard_controls_crop.png"));
        var canvasCrop = FrameMetrics.CropAndAnalyze(
            pwAfter.FilePath,
            new Rectangle(12, 165, 610, 250),
            "V4_CustomCanvas_Crop",
            Path.Combine(framesDir, "v4_custom_canvas_crop.png"));

        // V4 可选：隐藏桌面上的无害 notepad.exe 只读 UIA + PrintWindow 探测
        var notepadUiaCount = 0;
        FrameCaptureMetric? notepadCapture = null;
        if (req.NotepadHwnd != 0)
        {
            var npHwnd = new IntPtr(req.NotepadHwnd);
            try
            {
                var npRoot = AutomationElement.FromHandle(npHwnd);
                var npAll = npRoot.FindAll(TreeScope.Descendants, System.Windows.Automation.Condition.TrueCondition);
                notepadUiaCount = npAll.Count;
            }
            catch
            {
                notepadUiaCount = -1;
            }

            notepadCapture = FrameMetrics.CaptureViaPrintWindow(
                npHwnd, "V4_Notepad_PrintWindow", Path.Combine(framesDir, "v4_notepad_printwindow.png"));
        }

        var resp = new WorkerResponse(
            Succeeded: true,
            Error: null,
            PrintWindowWorkerBefore: pwBefore,
            PrintWindowWorkerAfter: pwAfter,
            BitBltWindowBefore: bltWinBefore,
            BitBltWindowAfter: bltWinAfter,
            BitBltDesktopBefore: bltDeskBefore,
            BitBltDesktopAfter: bltDeskAfter,
            V3: v3,
            StandardInteractiveControlCount: standardCount,
            CustomCanvasUiaDescendantCount: canvasDescendants,
            StandardRegionCrop: standardCrop,
            CustomCanvasRegionCrop: canvasCrop,
            NotepadUiaElementCount: notepadUiaCount,
            NotepadPrintWindowCapture: notepadCapture);

        var respJson = JsonSerializer.Serialize(resp, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(responsePath, respJson);
        return 0;
    }

    private static V3Report RunV3UiaProbe(
        IntPtr targetHwnd,
        string expectedInputValue,
        out int standardInteractiveCount,
        out int customCanvasDescendantCount)
    {
        standardInteractiveCount = 0;
        customCanvasDescendantCount = 0;
        var sw = Stopwatch.StartNew();
        var elements = new List<UiaElementSummary>();

        try
        {
            var root = AutomationElement.FromHandle(targetHwnd);
            var all = root.FindAll(TreeScope.Descendants, System.Windows.Automation.Condition.TrueCondition);
            sw.Stop();

            AutomationElement? inputBox = null;
            AutomationElement? actionButton = null;
            AutomationElement? statusLabel = null;
            AutomationElement? customCanvas = null;

            for (var i = 0; i < all.Count; i++)
            {
                var el = all[i];
                var autoId = el.Current.AutomationId ?? string.Empty;
                var name = el.Current.Name ?? string.Empty;
                var ctrlType = el.Current.ControlType?.ProgrammaticName ?? string.Empty;
                var hasValue = el.TryGetCurrentPattern(ValuePattern.Pattern, out _);
                var hasInvoke = el.TryGetCurrentPattern(InvokePattern.Pattern, out _);

                elements.Add(new UiaElementSummary(ctrlType, autoId, name, hasValue, hasInvoke));

                if (autoId.Equals("InputBox", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("XiansiInputBox", StringComparison.OrdinalIgnoreCase))
                {
                    inputBox = el;
                }
                else if (autoId.Equals("ActionButton", StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("XiansiActionButton", StringComparison.OrdinalIgnoreCase))
                {
                    actionButton = el;
                }
                else if (autoId.Equals("StatusLabel", StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("XiansiStatusLabel", StringComparison.OrdinalIgnoreCase))
                {
                    statusLabel = el;
                }
                else if (autoId.Equals("CustomCanvas", StringComparison.OrdinalIgnoreCase) ||
                         name.Equals("XiansiCustomCanvas", StringComparison.OrdinalIgnoreCase))
                {
                    customCanvas = el;
                }
            }

            if (inputBox is not null) standardInteractiveCount++;
            if (actionButton is not null) standardInteractiveCount++;
            if (statusLabel is not null) standardInteractiveCount++;

            if (customCanvas is not null)
            {
                var canvasChildren = customCanvas.FindAll(TreeScope.Descendants, System.Windows.Automation.Condition.TrueCondition);
                customCanvasDescendantCount = canvasChildren.Count;
            }

            var statusBefore = statusLabel?.Current.Name;
            var valueSetOk = false;
            var invokeOk = false;

            if (inputBox is not null && inputBox.TryGetCurrentPattern(ValuePattern.Pattern, out var vpObj) && vpObj is ValuePattern vp)
            {
                vp.SetValue(expectedInputValue);
                valueSetOk = true;
            }

            if (actionButton is not null && actionButton.TryGetCurrentPattern(InvokePattern.Pattern, out var ipObj) && ipObj is InvokePattern ip)
            {
                ip.Invoke();
                invokeOk = true;
            }

            Thread.Sleep(200);
            var statusAfter = statusLabel?.Current.Name;
            var expectedStatus = $"APPLIED:{expectedInputValue}";
            var matched = string.Equals(statusAfter, expectedStatus, StringComparison.Ordinal);

            var passed = inputBox is not null
                && actionButton is not null
                && statusLabel is not null
                && valueSetOk
                && invokeOk
                && matched;

            return new V3Report(
                Status: passed ? "PASS" : "FAIL",
                EnumerateElapsedMs: sw.ElapsedMilliseconds,
                TotalElementsFound: all.Count,
                FoundInputBox: inputBox is not null,
                FoundActionButton: actionButton is not null,
                FoundStatusLabel: statusLabel is not null,
                FoundCustomCanvas: customCanvas is not null,
                StatusBefore: statusBefore,
                ValuePatternSetSucceeded: valueSetOk,
                InvokePatternSucceeded: invokeOk,
                StatusAfter: statusAfter,
                ReadbackMatchedExpected: matched,
                FrameHashChangedAfterAction: false,
                DiscoveredElements: elements,
                Error: passed ? null : $"UIA action incomplete (valueSet={valueSetOk}, invoke={invokeOk}, statusAfter={statusAfter ?? "<null>"})");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new V3Report(
                Status: "FAIL",
                EnumerateElapsedMs: sw.ElapsedMilliseconds,
                TotalElementsFound: elements.Count,
                FoundInputBox: false,
                FoundActionButton: false,
                FoundStatusLabel: false,
                FoundCustomCanvas: false,
                StatusBefore: null,
                ValuePatternSetSucceeded: false,
                InvokePatternSucceeded: false,
                StatusAfter: null,
                ReadbackMatchedExpected: false,
                FrameHashChangedAfterAction: false,
                DiscoveredElements: elements,
                Error: $"{ex.GetType().Name}: {ex.Message}");
        }
    }
}
