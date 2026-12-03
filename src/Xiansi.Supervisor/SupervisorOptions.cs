using System.Text.Json;

namespace Xiansi.Supervisor;

/// <summary>Guard 的运行模式：Console（默认，开发/测试期由 Supervisor 自行拉起并守护）或 Service（生产期由 Windows 服务 XiansiGuard 独立运行）。</summary>
public enum GuardRunMode
{
    Console,
    Service,
}

/// <summary>Supervisor 的运行参数。生产默认值指向 D:\Xiansi\data；测试一律指向 D:\Xiansi\_spike\m2-*\ 下的临时目录。</summary>
public sealed record SupervisorOptions
{
    public string DataRoot { get; init; } = @"D:\Xiansi\data";
    public required string GuardExe { get; init; }
    public required string CoreExe { get; init; }
    public required string ShellExe { get; init; }
    public string GuardConfig { get; init; } = string.Empty;
    /// <summary>Guard 运行模式：默认 Console（零破坏既有开发与测试），生产传 Service。</summary>
    public GuardRunMode GuardMode { get; init; } = GuardRunMode.Console;
    /// <summary>Service 模式下只读探查的 Windows 服务名（默认 XiansiGuard）。</summary>
    public string GuardServiceName { get; init; } = "XiansiGuard";
    /// <summary>Service 模式下只读轮询 Guard 服务状态的间隔。</summary>
    public TimeSpan ServicePollInterval { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>管道名后缀（测试用，避免和真实 Guard 的管道重名）。空则用默认名。</summary>
    public string PipeSuffix { get; init; } = string.Empty;
    /// <summary>boot（登录后第一次）、recover（Shell 在 Supervisor 消失后重新拉起）、manual。</summary>
    public string StartReason { get; init; } = "boot";
    public bool ShellHeadless { get; init; }
    public IReadOnlyList<string> GuardArgs { get; init; } = [];
    public IReadOnlyList<string> CoreArgs { get; init; } = [];
    public IReadOnlyList<string> ShellArgs { get; init; } = [];
    public Restart.RestartOptions Restart { get; init; } = new();
    public TimeSpan GuardReadyTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan ControlAckTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Supervisor 自己的重启（被 Shell 重新拉起）在这个窗口内达到 <see cref="SelfCrashLimit"/> 次，也进入安全模式。</summary>
    public int SelfCrashLimit { get; init; } = 5;
    /// <summary>用于 Shell 在 Supervisor 消失时重新拉起它：Supervisor 自己的命令行（会把 start-reason 换成 recover）。</summary>
    public string? RelaunchExe { get; init; }
    public IReadOnlyList<string> RelaunchArgs { get; init; } = [];

    public string McpPipe => "xiansi.guard.mcp" + (PipeSuffix.Length == 0 ? string.Empty : "." + PipeSuffix);

    public string ApprovalPipe => "xiansi.guard.approval" + (PipeSuffix.Length == 0 ? string.Empty : "." + PipeSuffix);

    public string GuardData => Path.Combine(DataRoot, "guard");

    public string CoreData => Path.Combine(DataRoot, "core");

    public string ShellData => Path.Combine(DataRoot, "shell");

    public string SupervisorData => Path.Combine(DataRoot, "supervisor");

    public string GuardConfigPath => GuardConfig.Length > 0 ? GuardConfig : Path.Combine(GuardData, "config", "guard.json");

    /// <summary>每个登录会话只允许一个 Supervisor：互斥体名在 Local\ 命名空间（按会话隔离），再按数据根目录区分，便于测试并行。</summary>
    public string InstanceKey()
    {
        var h = Convert.ToHexStringLower(System.Security.Cryptography.SHA1.HashData(System.Text.Encoding.UTF8.GetBytes(Path.GetFullPath(DataRoot).ToLowerInvariant())))[..10];
        return h;
    }
}

/// <summary>Supervisor 的持久状态：是否处于安全模式、自己的启动时间（用来发现 Supervisor 自己的崩溃循环）。</summary>
public sealed class SupervisorState
{
    private readonly string _path;
    private readonly object _lock = new();

    public SupervisorState(string dir)
    {
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "state.json");
        if (File.Exists(_path))
        {
            try
            {
                var d = JsonSerializer.Deserialize<Data>(File.ReadAllText(_path));
                if (d != null)
                {
                    Current = d;
                }
            }
            catch (JsonException)
            {
                // 损坏的状态文件当作没有；不因此无法启动
            }
        }
    }

    public Data Current { get; private set; } = new();

    public bool SafeMode
    {
        get => Current.SafeMode;
        set
        {
            Current.SafeMode = value;
            Save();
        }
    }

    public string? SafeModeReason
    {
        get => Current.SafeModeReason;
        set
        {
            Current.SafeModeReason = value;
            Save();
        }
    }

    /// <summary>记录一次启动，并返回窗口内（含这次）的启动次数。</summary>
    public int RecordStart(DateTimeOffset now, TimeSpan window)
    {
        Current.Starts.RemoveAll(t => now - t > window);
        Current.Starts.Add(now);
        Save();
        return Current.Starts.Count;
    }

    public void ClearStarts()
    {
        Current.Starts.Clear();
        Save();
    }

    private void Save()
    {
        lock (_lock)
        {
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(Current));
            File.Move(tmp, _path, overwrite: true);
        }
    }

    public sealed class Data
    {
        public bool SafeMode { get; set; }

        public string? SafeModeReason { get; set; }

        public List<DateTimeOffset> Starts { get; set; } = [];
    }
}
