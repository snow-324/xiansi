namespace Xiansi.Guard.Sandbox;

/// <summary>MXC 自由区沙箱界面策略档位（总方案第 12.5 节）。</summary>
public enum SandboxUiProfile
{
    /// <summary>严格档：ui.disable = true（适用 Python / cmd 等纯控制台程序）。</summary>
    Strict = 0,

    /// <summary>兼容档：允许 Win32k 加载但禁用剪贴板/输入注入/桌面切换/系统设置（适用 Node / .NET）。</summary>
    Compat = 1,
}

/// <summary>MXC 自由区沙箱网络档位（第 58 条路径 A）。</summary>
public enum SandboxNetworkMode
{
    /// <summary>受控代理档：Egress.Default=Deny + RuntimeConfig.NetworkProxy + Ingress.Default=Allow + HostLoopback=Allow。</summary>
    Proxy = 0,

    /// <summary>彻底断网档：Egress.Default=Deny + Ingress.Default=Deny + HostLoopback=Deny。</summary>
    None = 1,
}

/// <summary>一次自由区沙箱执行的完整隔离请求。</summary>
public sealed record SandboxExecutionRequest
{
    public required string RunId { get; init; }
    public required string Command { get; init; }
    public required string WorkingDirectory { get; init; }
    public required string PlaygroundRoot { get; init; }
    public required string RunTempDir { get; init; }
    public IReadOnlyList<string> ReadonlyPaths { get; init; } = [];
    public IReadOnlyList<string> DeniedPaths { get; init; } = [];
    public SandboxUiProfile UiProfile { get; init; } = SandboxUiProfile.Compat;
    public SandboxNetworkMode NetworkMode { get; init; } = SandboxNetworkMode.Proxy;
    public int? GuardProxyPort { get; init; }
    public string? ProxyUrlWithAuth { get; init; }
    public uint TimeoutMs { get; init; } = 30_000;
    public IReadOnlyDictionary<string, string> Environment { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
}

/// <summary>执行前 MXC Probe 探针结论（不满足即拒绝，绝不静默降级）。</summary>
public sealed record SandboxProbeResult(
    bool Succeeded,
    string? Tier,
    IReadOnlyList<string> Warnings,
    string? Error);

/// <summary>沙箱执行结果。</summary>
public sealed record SandboxExecutionResult(
    bool Succeeded,
    int ExitCode,
    string Stdout,
    string Stderr,
    bool TimedOut,
    bool Cancelled,
    string? ErrorCode,
    string? ErrorDetail,
    IReadOnlyList<string> ResidualAces);

/// <summary>MXC 自由区沙箱运行时抽象（生产使用 MxcSandboxRuntime，单测可注入替身实现无头全路径覆盖）。</summary>
public interface ISandboxRuntime
{
    SandboxProbeResult Probe(SandboxExecutionRequest request);
    Task<SandboxExecutionResult> ExecuteAsync(SandboxExecutionRequest request, CancellationToken ct);
    IReadOnlyList<string> FindResidualAppContainerAces(string rootDir);
}
