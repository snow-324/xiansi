using System.Text.Json.Serialization;

namespace Spike.VirtualDesktopQ10;

public static class SpikePaths
{
    public const string RootDir = @"D:\Xiansi\_spike\11-vd-q10";
    public static string FramesDir => Path.Combine(RootDir, "frames");
    public static string ShareDir => Path.Combine(RootDir, "share");
    public static string IpcDir => Path.Combine(RootDir, "ipc");
    public static string ResultsJsonPath => Path.Combine(RootDir, "results.json");
    public static string SummaryMdPath => Path.Combine(RootDir, "summary.md");
}

public sealed record UacMonitorReport(
    bool UacDetected,
    int PollIntervalMs,
    int TotalPolls,
    IReadOnlyList<string> Hits);

public sealed record MxcTypeSummary(
    string FullName,
    IReadOnlyList<string> Constructors,
    IReadOnlyList<string> Properties,
    IReadOnlyList<string> Methods);

public sealed record V0Report(
    string Status,
    string OsVersion,
    string? OsUbr,
    string? SdkAssemblyVersion,
    string? SdkInformationalVersion,
    string? NativeVersion,
    object? PlatformSupport,
    object? AvailableBackends,
    object? ProbeNull,
    bool IsolationSessionAvailable,
    string? SessionContainmentType,
    object? ProbeSessionRequest,
    string? ProbeSessionTier,
    IReadOnlyList<string> ProbeSessionWarnings,
    string? ProbeSessionError,
    IReadOnlyList<MxcTypeSummary> ReflectedTypes);

public sealed record ForegroundMonitorReport(
    long BaselineHwnd,
    string BaselineTitle,
    int TotalSamples,
    int ForegroundChanges,
    bool TargetAppearedOnMainDesktop,
    IReadOnlyList<string> ChangeLog);

public sealed record V1Report(
    string Status,
    string DesktopName,
    bool DesktopCreated,
    int TargetPid,
    long TargetHwnd,
    bool WindowEnumeratedOnHiddenDesktop,
    ForegroundMonitorReport ForegroundMonitor,
    bool TargetProcessTerminated,
    bool WorkerProcessTerminated,
    bool CloseDesktopSucceeded,
    int ResidualTargetProcesses,
    string? Error);

public sealed record FrameCaptureMetric(
    string Label,
    string Method,
    string FilePath,
    bool Succeeded,
    int Width,
    int Height,
    double NonBlackPixelRatio,
    double NonDominantColorRatio,
    string? Sha256,
    long ElapsedMs,
    string? Error);

public sealed record V2Report(
    string Status,
    FrameCaptureMetric PrintWindowMainBefore,
    FrameCaptureMetric PrintWindowMainAfter,
    FrameCaptureMetric PrintWindowWorkerBefore,
    FrameCaptureMetric PrintWindowWorkerAfter,
    FrameCaptureMetric BitBltWindowBefore,
    FrameCaptureMetric BitBltWindowAfter,
    FrameCaptureMetric BitBltDesktopBefore,
    FrameCaptureMetric BitBltDesktopAfter,
    bool PrintWindowMainHashChanged,
    bool PrintWindowWorkerHashChanged,
    bool BitBltWindowHashChanged,
    bool BitBltDesktopHashChanged);

public sealed record UiaElementSummary(
    string ControlType,
    string AutomationId,
    string Name,
    bool SupportsValuePattern,
    bool SupportsInvokePattern);

public sealed record V3Report(
    string Status,
    long EnumerateElapsedMs,
    int TotalElementsFound,
    bool FoundInputBox,
    bool FoundActionButton,
    bool FoundStatusLabel,
    bool FoundCustomCanvas,
    string? StatusBefore,
    bool ValuePatternSetSucceeded,
    bool InvokePatternSucceeded,
    string? StatusAfter,
    bool ReadbackMatchedExpected,
    bool FrameHashChangedAfterAction,
    IReadOnlyList<UiaElementSummary> DiscoveredElements,
    string? Error);

public sealed record NotepadProbeSummary(
    bool Attempted,
    int Pid,
    long Hwnd,
    bool WindowFoundOnHiddenDesktop,
    int UiaElementCount,
    FrameCaptureMetric? PrintWindowCapture,
    bool ProcessTerminated,
    string? Note);

public sealed record V4Report(
    string Status,
    int StandardInteractiveControlCount,
    int CustomCanvasUiaDescendantCount,
    FrameCaptureMetric StandardRegionCrop,
    FrameCaptureMetric CustomCanvasRegionCrop,
    NotepadProbeSummary NotepadProbe,
    string Conclusion);

public sealed record SessionRunMetric(
    string Phase,
    bool Succeeded,
    long ElapsedMs,
    int ExitCode,
    bool TimedOut,
    long WorkingSetBytes,
    string? StdoutPreview,
    string? StderrPreview,
    string? Error);

public sealed record V5Report(
    string Status,
    string Reason,
    SessionRunMetric? ColdStart,
    SessionRunMetric? WarmStart,
    bool HostToContainerReadOk,
    bool ContainerToHostWriteOk,
    IReadOnlyList<string> ResidualAppContainerAces,
    bool UacDetectedDuringV5);

public sealed record WorkerRequest(
    long TargetHwnd,
    long NotepadHwnd,
    string FramesDir,
    string ExpectedInputValue);

public sealed record WorkerResponse(
    bool Succeeded,
    string? Error,
    FrameCaptureMetric PrintWindowWorkerBefore,
    FrameCaptureMetric PrintWindowWorkerAfter,
    FrameCaptureMetric BitBltWindowBefore,
    FrameCaptureMetric BitBltWindowAfter,
    FrameCaptureMetric BitBltDesktopBefore,
    FrameCaptureMetric BitBltDesktopAfter,
    V3Report V3,
    int StandardInteractiveControlCount,
    int CustomCanvasUiaDescendantCount,
    FrameCaptureMetric StandardRegionCrop,
    FrameCaptureMetric CustomCanvasRegionCrop,
    int NotepadUiaElementCount,
    FrameCaptureMetric? NotepadPrintWindowCapture);

public sealed record SpikeFullReport(
    string SchemaVersion,
    string TimestampUtc,
    string MachineName,
    string UserName,
    bool IsElevatedProcess,
    UacMonitorReport UacMonitor,
    V0Report V0,
    V1Report V1,
    V2Report? V2,
    V3Report? V3,
    V4Report? V4,
    V5Report V5,
    [property: JsonPropertyName("overall_pass")] bool OverallPass);
