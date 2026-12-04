using System.Security.Principal;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spike.VirtualDesktopQ10;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        // 1. 隐藏桌面目标测试窗体模式
        if (args.Length > 0 && args[0].Equals("--target-win", StringComparison.OrdinalIgnoreCase))
        {
            var readyFile = GetArgValue(args, "--ready-file");
            System.Windows.Forms.Application.EnableVisualStyles();
            System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
            using var form = new TargetTestForm(readyFile);
            System.Windows.Forms.Application.Run(form);
            return 0;
        }

        // 2. 隐藏桌面原生 STA Worker 模式（通过 CreateProcessW + lpDesktop 启动）
        if (args.Length > 0 && args[0].Equals("--hidden-worker", StringComparison.OrdinalIgnoreCase))
        {
            var reqPath = GetArgValue(args, "--req") ?? throw new ArgumentException("Missing --req");
            var respPath = GetArgValue(args, "--resp") ?? throw new ArgumentException("Missing --resp");
            return HiddenDesktopWorker.Run(reqPath, respPath);
        }

        // 3. V5 MXC 会话容器内置探针模式
        if (args.Length > 0 && args[0].Equals("--probe", StringComparison.OrdinalIgnoreCase))
        {
            var shareDir = GetArgValue(args, "--share-dir");
            return V5MxcSessionProbe.RunContainerProbeMode(shareDir);
        }

        // 4. 默认全量实测编排模式（V0-V5）
        return RunAllAsync().GetAwaiter().GetResult();
    }

    private static async Task<int> RunAllAsync()
    {
        Directory.CreateDirectory(SpikePaths.RootDir);
        Directory.CreateDirectory(SpikePaths.FramesDir);
        Directory.CreateDirectory(SpikePaths.ShareDir);
        Directory.CreateDirectory(SpikePaths.IpcDir);

        var isElevated = CheckIsElevated();
        if (isElevated)
        {
            Console.Error.WriteLine("[VD-0 WARN] 当前进程处于管理员提权状态；按简报硬规则，正式实测应在普通用户权限 PowerShell 中运行。");
        }

        await using var uacMonitor = new UacMonitor(200);

        Console.WriteLine("[VD-0] Running V0: MXC Session Container reflection & probe...");
        var v0 = V0MxcReflectionProbe.Run(out var sessionContainmentType);

        Console.WriteLine("[VD-0] Running V1-V4: Hidden desktop isolation, capture, UIA & custom-canvas comparison...");
        var (v1, v2, v3, v4) = await V1ToV4DesktopSuite.RunAsync().ConfigureAwait(false);

        Console.WriteLine("[VD-0] Running V5: MXC Session Container minimal probe & file sharing...");
        var v5 = await V5MxcSessionProbe.RunAsync(v0, sessionContainmentType, uacMonitor).ConfigureAwait(false);

        var uacReport = await uacMonitor.StopAndReportAsync().ConfigureAwait(false);

        var overallPass = !uacReport.UacDetected
            && !isElevated
            && v1.Status == "PASS"
            && v3?.Status == "PASS"
            && v5.Status != "FAIL_UAC_DETECTED";

        var report = new SpikeFullReport(
            SchemaVersion: "vd0-q10-v1",
            TimestampUtc: DateTime.UtcNow.ToString("O"),
            MachineName: Environment.MachineName,
            UserName: Environment.UserName,
            IsElevatedProcess: isElevated,
            UacMonitor: uacReport,
            V0: v0,
            V1: v1,
            V2: v2,
            V3: v3,
            V4: v4,
            V5: v5,
            OverallPass: overallPass);

        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Converters = { new JsonStringEnumConverter() },
        };
        var json = JsonSerializer.Serialize(report, jsonOpts);
        File.WriteAllText(SpikePaths.ResultsJsonPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        var summaryMd = BuildSummaryMarkdown(report);
        File.WriteAllText(SpikePaths.SummaryMdPath, summaryMd, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        Console.WriteLine();
        Console.WriteLine(summaryMd);
        Console.WriteLine($"[VD-0] results.json -> {SpikePaths.ResultsJsonPath}");
        Console.WriteLine($"[VD-0] summary.md   -> {SpikePaths.SummaryMdPath}");
        Console.WriteLine($"[VD-0] frames       -> {SpikePaths.FramesDir}");

        return overallPass ? 0 : 1;
    }

    private static string BuildSummaryMarkdown(SpikeFullReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# VD-0 虚拟桌面与界面操作 Q10 实测摘要");
        sb.AppendLine();
        sb.AppendLine($"- 时间 (UTC)：`{r.TimestampUtc}`");
        sb.AppendLine($"- 主机 / 用户：`{r.MachineName}` / `{r.UserName}`");
        sb.AppendLine($"- 进程权限：{(r.IsElevatedProcess ? "管理员（不符合免管理员要求）" : "普通用户权限（合规）")}");
        sb.AppendLine($"- UAC 监控（200ms 轮询 consent.exe）：{(r.UacMonitor.UacDetected ? $"FAIL（命中 {r.UacMonitor.Hits.Count} 次）" : $"PASS（轮询 {r.UacMonitor.TotalPolls} 次，0 命中）")}");
        sb.AppendLine($"- 总判定：**{(r.OverallPass ? "PASS" : "CHECK_DETAILS")}**");
        sb.AppendLine();
        sb.AppendLine("## 逐项结果（V0–V5）");
        sb.AppendLine();
        sb.AppendLine("| 编号 | 项目 | 状态 | 关键实测数据 |");
        sb.AppendLine("| --- | --- | --- | --- |");
        sb.AppendLine($"| V0 | MXC 会话容器反射与探测 | {r.V0.Status} | SDK `{r.V0.SdkInformationalVersion ?? r.V0.SdkAssemblyVersion}`，IsolationSessionAvailable=`{r.V0.IsolationSessionAvailable}`，Containment=`{r.V0.SessionContainmentType ?? "none"}`，ProbeError=`{r.V0.ProbeSessionError ?? "none"}` |");
        sb.AppendLine($"| V1 | 隐藏桌面与主桌面零干扰 | {r.V1.Status} | Desktop=`{r.V1.DesktopName}`，前景变化={r.V1.ForegroundMonitor.ForegroundChanges}/{r.V1.ForegroundMonitor.TotalSamples}，主桌面闪现=`{r.V1.ForegroundMonitor.TargetAppearedOnMainDesktop}`，CloseDesktop=`{r.V1.CloseDesktopSucceeded}`，残留进程={r.V1.ResidualTargetProcesses} |");
        if (r.V2 is not null)
        {
            sb.AppendLine($"| V2 | 非活动桌面抓图 | {r.V2.Status} | PrintWindow(Worker) 非黑={r.V2.PrintWindowWorkerAfter.NonBlackPixelRatio:P1}/变更={r.V2.PrintWindowWorkerHashChanged}/{r.V2.PrintWindowWorkerAfter.ElapsedMs}ms；PrintWindow(Main) 非黑={r.V2.PrintWindowMainAfter.NonBlackPixelRatio:P1}/变更={r.V2.PrintWindowMainHashChanged}；BitBlt(WinDC) 非黑={r.V2.BitBltWindowAfter.NonBlackPixelRatio:P1}/变更={r.V2.BitBltWindowHashChanged} |");
        }
        else
        {
            sb.AppendLine("| V2 | 非活动桌面抓图 | SKIPPED | V1 未就绪 |");
        }
        if (r.V3 is not null)
        {
            sb.AppendLine($"| V3 | 隐藏桌面 UIA 零输入操作 | {r.V3.Status} | 枚举 {r.V3.TotalElementsFound} 节点（{r.V3.EnumerateElapsedMs}ms），ValuePattern=`{r.V3.ValuePatternSetSucceeded}`，InvokePattern=`{r.V3.InvokePatternSucceeded}`，回读=`{r.V3.StatusAfter ?? "null"}`（匹配=`{r.V3.ReadbackMatchedExpected}`），帧哈希变化=`{r.V3.FrameHashChangedAfterAction}` |");
        }
        else
        {
            sb.AppendLine("| V3 | 隐藏桌面 UIA 零输入操作 | SKIPPED | V1 未就绪 |");
        }
        if (r.V4 is not null)
        {
            sb.AppendLine($"| V4 | 标准控件 vs 自绘区域 | {r.V4.Status} | 标准目标控件={r.V4.StandardInteractiveControlCount}，自绘 Canvas 子节点={r.V4.CustomCanvasUiaDescendantCount}，Canvas PrintWindow 非黑={r.V4.CustomCanvasRegionCrop.NonBlackPixelRatio:P1}；Notepad UIA={r.V4.NotepadProbe.UiaElementCount} |");
        }
        else
        {
            sb.AppendLine("| V4 | 标准控件 vs 自绘区域 | SKIPPED | V1 未就绪 |");
        }
        sb.AppendLine($"| V5 | MXC 会话容器探活与文件互通 | {r.V5.Status} | {r.V5.Reason} |");
        sb.AppendLine();
        sb.AppendLine("## 产物路径");
        sb.AppendLine($"- 原始数据：`{SpikePaths.ResultsJsonPath}`");
        sb.AppendLine($"- 样例截图：`{SpikePaths.FramesDir}`");
        return sb.ToString();
    }

    private static bool CheckIsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }
        return null;
    }
}
