using Xiansi.Guard.Policy.VirtualDesktop;

namespace Xiansi.Guard.VirtualDesktop;

/// <summary>隐藏桌面启动规格。</summary>
public sealed record VdLaunchSpec(
    string SessionId,
    string AppPath,
    string? Arguments,
    string? WorkingDir,
    string IpcDir,
    int TimeoutSeconds);

/// <summary>隐藏桌面启动结果。</summary>
public sealed record VdLaunchResult(
    bool Succeeded,
    string? TargetApp,
    string? ProcessName,
    string? WindowTitle,
    string? WindowFingerprint,
    string? ErrorCode = null,
    string? ErrorDetail = null);

/// <summary>窗口实时状态（用于快照绑定核验与目标安全检查）。</summary>
public sealed record VdWindowState(
    bool IsAlive,
    string ProcessName,
    string WindowTitle,
    string WindowFingerprint);

/// <summary>隐藏桌面抓帧结果。</summary>
public sealed record VdFrameResult(
    bool Succeeded,
    string FilePath,
    int Width,
    int Height,
    long Bytes,
    string Sha256,
    string WindowTitle,
    string WindowFingerprint,
    string? ErrorCode = null,
    string? ErrorDetail = null);

/// <summary>隐藏桌面 UIA 控件树读取结果。</summary>
public sealed record VdUiaTreeResult(
    bool Succeeded,
    string ProcessName,
    string WindowTitle,
    string WindowFingerprint,
    IReadOnlyList<VirtualDesktopUiaNode> Nodes,
    string? ErrorCode = null,
    string? ErrorDetail = null);

/// <summary>隐藏桌面 UIA 零输入动作执行结果。</summary>
public sealed record VdUiaActionResult(
    bool Succeeded,
    string? StateBefore,
    string? StateAfter,
    string? ReadbackValue,
    string WindowTitle,
    string WindowFingerprint,
    string? ErrorCode = null,
    string? ErrorDetail = null);

/// <summary>
/// 虚拟桌面底层驱动抽象：生产实现基于 CreateDesktopW + CreateProcessW(lpDesktop) + Job Object + PrintWindow + 隐藏桌面原生 STA Worker；
/// 单元测试全部注入假驱动替身，确保零弹窗、零 UAC、零主桌面干扰。
/// </summary>
public interface IVirtualDesktopDriver
{
    Task<VdLaunchResult> LaunchAsync(VdLaunchSpec spec, CancellationToken ct);

    Task<VdFrameResult> CaptureFrameAsync(string sessionId, string outputFilePath, int? maxWidth, CancellationToken ct);

    Task<VdUiaTreeResult> ReadUiaTreeAsync(string sessionId, CancellationToken ct);

    Task<VdUiaActionResult> ExecuteUiaActionAsync(
        string sessionId,
        string elementId,
        VirtualDesktopActionKind action,
        string? value,
        CancellationToken ct);

    VdWindowState? GetWindowState(string sessionId);

    void CloseSession(string sessionId);

    void StopAll();
}
