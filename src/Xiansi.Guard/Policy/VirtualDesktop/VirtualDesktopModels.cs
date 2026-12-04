namespace Xiansi.Guard.Policy.VirtualDesktop;

/// <summary>第一版虚拟桌面允许的纯 UIA 控件模式动作（严禁坐标点击与键鼠模拟）。</summary>
public enum VirtualDesktopActionKind
{
    Invoke,
    SetValue,
    Toggle,
    Select,
}

/// <summary>虚拟桌面策略限额：快照有效期、抓帧最小间隔、帧环形留存上限、UIA 节点与文本硬截断。</summary>
public sealed record VirtualDesktopLimits(
    TimeSpan SnapshotTtl,
    TimeSpan MinFrameInterval,
    int MaxRetainedFrames,
    int MaxUiaNodes,
    int MaxNodeTextLength,
    int MaxActionValueLength,
    int MaxWindowTitleLength)
{
    public static VirtualDesktopLimits Default { get; } = new(
        SnapshotTtl: TimeSpan.FromSeconds(30),
        MinFrameInterval: TimeSpan.FromMilliseconds(500),
        MaxRetainedFrames: 16,
        MaxUiaNodes: 128,
        MaxNodeTextLength: 256,
        MaxActionValueLength: 2000,
        MaxWindowTitleLength: 256);
}

/// <summary>虚拟桌面策略判定结论。</summary>
public sealed record VirtualDesktopPolicyDecision(
    bool Allowed,
    string Code,
    string? NormalizedValue = null);

/// <summary>虚拟桌面抓帧限速判定结论。</summary>
public sealed record VirtualDesktopFrameRateDecision(
    bool Allowed,
    string Code,
    TimeSpan RetryAfter);

/// <summary>已签发的快照绑定状态：用于防重放、防过期与防窗口变更后错点。</summary>
public sealed record VirtualDesktopSnapshotState(
    string SnapshotId,
    string WindowFingerprint,
    DateTimeOffset IssuedAt,
    IReadOnlySet<string> ElementIds);

/// <summary>UIA 控件节点摘要（已剥离任何坐标信息，仅保留控件模式与标识）。</summary>
public sealed record VirtualDesktopUiaNode(
    string ElementId,
    string ControlType,
    string AutomationId,
    string Name,
    IReadOnlyList<string> Patterns,
    bool Enabled);

/// <summary>UIA 控件树截断结果。</summary>
public sealed record VirtualDesktopUiaTreeTruncation(
    IReadOnlyList<VirtualDesktopUiaNode> Nodes,
    bool Truncated,
    int OriginalCount);

/// <summary>文本硬截断结果。</summary>
public sealed record VirtualDesktopTextTruncation(
    string Text,
    bool Truncated,
    int OriginalChars);
