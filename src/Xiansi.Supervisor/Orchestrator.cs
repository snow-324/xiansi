using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.Supervisor.Children;
using Xiansi.Supervisor.Restart;
using Xiansi.Supervisor.Services;

namespace Xiansi.Supervisor;

/// <summary>Guard 标准输入上的控制通道（ADR-021）的 Supervisor 一侧：写控制行，等 Guard 在标准输出上回的确认行。</summary>
public sealed class GuardControl
{
    private readonly IChild _guard;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _timeout;
    private readonly ConcurrentDictionary<long, TaskCompletionSource<(bool Ok, string Code)>> _pending = new();
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long _seq;

    public GuardControl(IChild guard, TimeProvider clock, TimeSpan timeout)
    {
        _guard = guard;
        _clock = clock;
        _timeout = timeout;
    }

    public Task Ready => _ready.Task;

    /// <summary>Guard 标准输出的每一行都交给这里。</summary>
    public void OnLine(string line)
    {
        if (line == "guard ready")
        {
            _ready.TrySetResult();
            return;
        }

        if (line.StartsWith('{') && line.Contains("ctl_ack", StringComparison.Ordinal))
        {
            try
            {
                var o = JsonNode.Parse(line)!.AsObject();
                if (o["ctl_ack"] is { } s && _pending.TryRemove(s.GetValue<long>(), out var tcs))
                {
                    tcs.TrySetResult((o["ok"]?.GetValue<bool>() == true, o["code"]?.GetValue<string>() ?? "?"));
                }
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
            {
                // 不是确认行
            }
        }
    }

    public Task<(bool Ok, string Code)> RegisterAsync(string role, int pid, string token) =>
        SendAsync(seq => new JsonObject { ["v"] = 1, ["seq"] = seq, ["op"] = "register", ["role"] = role, ["pid"] = pid, ["token"] = token });

    public Task<(bool Ok, string Code)> UnregisterAsync(string role) =>
        SendAsync(seq => new JsonObject { ["v"] = 1, ["seq"] = seq, ["op"] = "unregister", ["role"] = role });

    private async Task<(bool Ok, string Code)> SendAsync(Func<long, JsonObject> build)
    {
        var seq = Interlocked.Increment(ref _seq);
        var tcs = new TaskCompletionSource<(bool, string)>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[seq] = tcs;
        _guard.WriteLine(build(seq).ToJsonString());
        using var cts = new CancellationTokenSource(_timeout, _clock);
        try
        {
            return await tcs.Task.WaitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            _pending.TryRemove(seq, out _);
            return (false, "ack_timeout");
        }
    }
}

/// <summary>
/// Supervisor 的编排核心（ADR-020 / ADR-036 / ADR-039）：
/// <list type="number">
/// <item>开发/测试模式（默认 Console）：先拉起 Core 和 Shell，再拉起 Guard，经 Guard 标准输入按 ADR-010 交出两者的 PID 和令牌；
/// 然后把 Guard 的 PID 和各自的令牌经 Core、Shell 的标准输入交给它们（供核对管道对端）。</item>
/// <item>生产服务模式（Service）：不拉起也不强杀 Guard 子进程，仅以普通权限只读查询 Windows 服务 <c>XiansiGuard</c> 的状态（QUERY_STATUS，零 UAC）；
/// 服务异常停止或未安装时向状态与告警通道上报，用户会话组件（Core、Shell）照常守护与游戏让路。</item>
/// <item>Job：Console 模式下 Guard、Core 在 Job 里（KILL_ON_JOB_CLOSE）；Shell 不在，由它监视 Supervisor。</item>
/// <item>崩溃恢复：指数退避重启；10 分钟内 Guard + Core 崩溃 5 次进入安全模式（只开 Shell，不跑 Core）。</item>
/// <item>转发：Shell 的用户指令、紧急停止经这里送到 Core；Core 的状态送到 Shell。</item>
/// </list>
/// 所有事件在一道异步串行门里处理；时间由 <see cref="TimeProvider"/> 提供，便于单元测试。
/// </summary>
public sealed class Orchestrator : IDisposable
{
    private readonly SupervisorOptions _o;
    private readonly IChildLauncher _launcher;
    private readonly TimeProvider _clock;
    private readonly SupervisorState _state;
    private readonly Action<string, string> _log;
    private readonly IGuardServiceProbe _serviceProbe;
    private readonly RestartPolicy _policy;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _busy;
    private readonly CancellationTokenSource _cts = new();
    private IChild? _guard;
    private IChild? _core;
    private IChild? _shell;
    private GuardControl? _control;
    private GuardServiceSnapshot? _lastServiceStatus;
    private string? _lastCoreStatus;
    private string _mcpToken = string.Empty;
    private string _approvalToken = string.Empty;
    private bool _stopping;
    private bool _safe;
    private int _coreLaunches;

    public Orchestrator(
        SupervisorOptions options,
        IChildLauncher launcher,
        TimeProvider clock,
        SupervisorState state,
        Action<string, string>? log = null,
        IGuardServiceProbe? serviceProbe = null)
    {
        _o = options;
        _launcher = launcher;
        _clock = clock;
        _state = state;
        _log = log ?? ((_, _) => { });
        _serviceProbe = serviceProbe ?? WindowsGuardServiceProbe.Instance;
        _policy = new RestartPolicy(options.Restart);
    }

    /// <summary>用户在托盘里选了退出：所有子进程已结束，Supervisor 应当退出。</summary>
    public event Action? Stopped;

    public bool SafeMode => _safe;

    public GuardRunMode GuardMode => _o.GuardMode;

    public GuardServiceSnapshot? LastGuardServiceStatus => _lastServiceStatus;

    public int? GuardPid => _o.GuardMode == GuardRunMode.Service ? _lastServiceStatus?.ProcessId : _guard?.Pid;

    public int? CorePid => _core?.Pid;

    public int? ShellPid => _shell?.Pid;

    public int CrashesInWindow => _policy.CrashesInWindow(_clock.GetUtcNow());

    // ------------------------------------------------------------------ 启动

    public async Task StartAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            _safe = _state.SafeMode;
            if (!_safe)
            {
                LaunchCore();
            }
            else
            {
                _coreLaunches = 1;
            }

            LaunchShell();
            if (_o.GuardMode == GuardRunMode.Service)
            {
                PollGuardService(isInitial: true);
                StartServiceMonitorLoop();
                _log("start", $"mode=service service={_o.GuardServiceName} state={_lastServiceStatus?.StateCode ?? "unknown"} guard_pid={_lastServiceStatus?.ProcessId} core={_core?.Pid} shell={_shell?.Pid} safe={_safe}");
            }
            else
            {
                await LaunchGuardAsync().ConfigureAwait(false);
                SendReadyToPeers();
                _log("start", $"guard={_guard?.Pid} core={_core?.Pid} shell={_shell?.Pid} safe={_safe}");
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private static string NewToken() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    private IChild Spawn(string name, string exe, IReadOnlyList<string> args, bool inJob, bool tune)
    {
        var c = _launcher.Start(new ChildSpec(name, exe, args, inJob, tune));
        _policy.RecordStart(name, _clock.GetUtcNow());
        c.OutputLine += OnLine;
        c.Exited += OnExited;
        c.Begin();
        return c;
    }

    private void LaunchCore()
    {
        // 只有 Supervisor 在登录时的第一次拉起才算「开机唤醒」；崩溃重启、退出安全模式都是 restart
        var reason = _coreLaunches++ == 0 && _o.StartReason == "boot" ? "boot" : "restart";
        var args = new List<string> { "--data", _o.CoreData, "--start-reason", reason };
        args.AddRange(_o.CoreArgs);
        _core = Spawn("core", _o.CoreExe, args, inJob: true, tune: true);
        _log("launch", $"core pid={_core.Pid}");
    }

    private void LaunchShell()
    {
        var args = new List<string> { "--data", _o.ShellData };
        if (_o.ShellHeadless)
        {
            args.Add("--headless");
        }

        args.AddRange(_o.ShellArgs);
        _shell = Spawn("shell", _o.ShellExe, args, inJob: false, tune: false);
        _log("launch", $"shell pid={_shell.Pid}");
        _shell.WriteLine(Wire.Line(Wire.Hello,
            ("supervisor_pid", Environment.ProcessId), ("relaunch_exe", _o.RelaunchExe), ("relaunch_args", new JsonArray(_o.RelaunchArgs.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray())),
            ("safe_mode", _safe), ("safe_mode_reason", _safe ? _state.SafeModeReason : null)));
        if (_lastCoreStatus != null)
        {
            _shell.WriteLine(_lastCoreStatus);
        }
    }

    /// <summary>拉起 Guard：按 ADR-010 经标准输入交出 Core、Shell 的 PID 和令牌。令牌每次重新生成，只在内存里。</summary>
    private async Task LaunchGuardAsync()
    {
        _mcpToken = NewToken();
        _approvalToken = NewToken();
        var args = new List<string> { "run", "--data", _o.GuardData, "--config", _o.GuardConfigPath, "--mcp-pipe", _o.McpPipe, "--approval-pipe", _o.ApprovalPipe };
        args.AddRange(_o.GuardArgs);
        var guard = Spawn("guard", _o.GuardExe, args, inJob: true, tune: false);
        _guard = guard;
        _control = new GuardControl(guard, _clock, _o.ControlAckTimeout);
        _log("launch", $"guard pid={guard.Pid}");

        // Core 不在（安全模式或正在重启）时，用 Shell（或 Supervisor 自己）的 PID 占位；Core 之后经控制通道正式登记
        var shellPid = _shell?.Pid ?? Environment.ProcessId;
        var brainPid = _core?.Pid ?? shellPid;
        guard.WriteLine(new JsonObject { ["brain_pid"] = brainPid, ["shell_pid"] = shellPid, ["mcp_token"] = _mcpToken, ["approval_token"] = _approvalToken }.ToJsonString());
        using var cts = new CancellationTokenSource(_o.GuardReadyTimeout, _clock);
        try
        {
            await _control.Ready.WaitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            _log("guard_not_ready", "timeout; killing");
            guard.Kill();
        }
    }

    private void SendReadyToPeers()
    {
        if (_guard == null)
        {
            return;
        }

        _core?.WriteLine(Wire.Line(Wire.GuardReady, ("guard_pid", _guard.Pid), ("mcp_pipe", _o.McpPipe), ("token", _mcpToken)));
        _shell?.WriteLine(Wire.Line(Wire.GuardReady, ("guard_pid", _guard.Pid), ("approval_pipe", _o.ApprovalPipe), ("token", _approvalToken)));
    }

    // ------------------------------------------------------------------ 服务模式只读巡检

    private void StartServiceMonitorLoop()
    {
        var interval = _o.ServicePollInterval > TimeSpan.Zero ? _o.ServicePollInterval : TimeSpan.FromSeconds(5);
        Fire(async () =>
        {
            while (!_stopping && !_cts.IsCancellationRequested)
            {
                try
                {
                    await IdleDelayAsync(interval).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                await _gate.WaitAsync().ConfigureAwait(false);
                try
                {
                    if (_stopping)
                    {
                        return;
                    }

                    PollGuardService(isInitial: false);
                }
                finally
                {
                    _gate.Release();
                }
            }
        });
    }

    private void PollGuardService(bool isInitial)
    {
        var prev = _lastServiceStatus;
        var current = _serviceProbe.Query(_o.GuardServiceName);
        _lastServiceStatus = current;

        var changed = isInitial
            || prev == null
            || prev.State != current.State
            || (current.IsRunning && prev.ProcessId != current.ProcessId);

        if (!changed)
        {
            return;
        }

        if (current.IsRunning)
        {
            _log(isInitial ? "guard_service_running" : "guard_service_recovered",
                $"service={_o.GuardServiceName} pid={current.ProcessId}");
            _shell?.WriteLine(Wire.Line(Wire.Status,
                ("guard_mode", "service"),
                ("guard_service_name", _o.GuardServiceName),
                ("guard_service_state", current.StateCode),
                ("guard_pid", current.ProcessId),
                ("guard_service_alert", null)));
            SendServiceReadyToPeer(_core, isCore: true, current.ProcessId ?? 0);
            SendServiceReadyToPeer(_shell, isCore: false, current.ProcessId ?? 0);
            if (!isInitial && prev is { IsRunning: false })
            {
                _shell?.WriteLine(Wire.Line(Wire.Notice, ("text", $"Guard 服务（{_o.GuardServiceName}）已恢复运行。")));
            }
        }
        else
        {
            var alert = BuildServiceAlertMessage(_o.GuardServiceName, current);
            _log("guard_service_down",
                $"service={_o.GuardServiceName} state={current.StateCode} win32={current.Win32Error} detail={current.Detail ?? "-"}");
            _core?.WriteLine(Wire.Line(Wire.GuardDown,
                ("guard_mode", "service"),
                ("guard_service_state", current.StateCode),
                ("reason", alert)));
            _shell?.WriteLine(Wire.Line(Wire.GuardDown,
                ("guard_mode", "service"),
                ("guard_service_state", current.StateCode),
                ("reason", alert)));
            _shell?.WriteLine(Wire.Line(Wire.Status,
                ("guard_mode", "service"),
                ("guard_service_name", _o.GuardServiceName),
                ("guard_service_state", current.StateCode),
                ("guard_pid", null),
                ("guard_service_alert", alert)));
            _shell?.WriteLine(Wire.Line(Wire.Notice, ("text", alert)));
        }
    }

    private void SendServiceReadyToPeer(IChild? peer, bool isCore, int guardPid)
    {
        if (peer == null)
        {
            return;
        }

        if (isCore)
        {
            peer.WriteLine(Wire.Line(Wire.GuardReady,
                ("guard_mode", "service"),
                ("guard_pid", guardPid),
                ("mcp_pipe", _o.McpPipe),
                ("token", string.Empty)));
        }
        else
        {
            peer.WriteLine(Wire.Line(Wire.GuardReady,
                ("guard_mode", "service"),
                ("guard_pid", guardPid),
                ("approval_pipe", _o.ApprovalPipe),
                ("token", string.Empty)));
        }
    }

    private static string BuildServiceAlertMessage(string serviceName, GuardServiceSnapshot snap) => snap.State switch
    {
        GuardServiceState.NotInstalled => $"Guard 服务（{serviceName}）未安装，请以管理员身份运行安装脚本（不会自动提权）。",
        GuardServiceState.AccessDenied => $"无法查询 Guard 服务（{serviceName}）状态（拒绝访问，win32={snap.Win32Error}），请检查服务 ACL。",
        GuardServiceState.Stopped => $"Guard 服务（{serviceName}）已停止运行，请以管理员身份检查并启动服务（Supervisor 不会自动触发 UAC）。",
        _ => $"Guard 服务（{serviceName}）当前不可用（状态：{snap.StateCode}），请以管理员身份检查服务状态。",
    };

    // ------------------------------------------------------------------ 子进程的输出

    private void OnLine(IChild child, string line) => Fire(async () =>
    {
        if (child.Name == "guard")
        {
            _control?.OnLine(line);
            if (!line.StartsWith('{') || line.Contains("\"ctl_ack\"", StringComparison.Ordinal))
            {
                _log("guard", line);
            }

            return;
        }

        if (line.StartsWith("!stderr", StringComparison.Ordinal))
        {
            _log(child.Name + "_stderr", line);
            return;
        }

        if (Wire.TryParse(line) is not { } msg)
        {
            // 不记录 shell 未解析行的原文，防止畸形请求携带 Key 落盘
            _log(child.Name + "_line", child.Name == "shell" ? $"unparsed len={line.Length}" : line);
            return;
        }

        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (child.Name == "core")
            {
                HandleCoreMessage(msg, line);
            }
            else if (child.Name == "shell")
            {
                await HandleShellMessageAsync(msg, line).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    });

    private void HandleCoreMessage(JsonObject msg, string raw)
    {
        switch (Wire.Type(msg))
        {
            case Wire.CoreStatus:
                _lastCoreStatus = raw;
                _shell?.WriteLine(raw);
                break;
            case Wire.CoreResponse:
            case Wire.JournalAppended:
            case Wire.CycleStream:
                _shell?.WriteLine(raw);
                break;
            default:
                _log("core", raw);
                break;
        }
    }

    private async Task HandleShellMessageAsync(JsonObject msg, string raw)
    {
        var type = Wire.Type(msg);
        switch (type)
        {
            case Wire.EmergencyStop:
                // 紧急停止：Shell 已经经审批管道让 Guard 切回沙箱；这里让 Core 立即结束当前周期并切到「暂停」
                _log("emergency_stop", $"from shell; core_running={_core != null}");
                _core?.WriteLine(raw);
                break;
            case Wire.CoreRequest:
                // 控制台发往 Core 的请求（可能含 models.set 的 Key）：严格透传，严禁写入任何日志
                if (_core == null)
                {
                    _shell?.WriteLine(Wire.Line(Wire.CoreResponse,
                        ("id", msg["id"]?.DeepClone()),
                        ("ok", false),
                        ("error", new JsonObject
                        {
                            ["code"] = "core_unavailable",
                            ["message"] = _safe ? "安全模式下 Core 未运行" : "Core 正在重启，请稍后重试",
                        })));
                }
                else
                {
                    _core.WriteLine(raw);
                }

                break;
            case Wire.UserCommand or Wire.Resume or Wire.SetMode:
                if (_core == null)
                {
                    _shell?.WriteLine(Wire.Line(Wire.Notice, ("text", _safe ? "安全模式下 Core 未运行" : "Core 正在重启，请稍后重试")));
                }
                else
                {
                    _core.WriteLine(raw);
                }

                break;
            case Wire.LeaveSafeMode:
                await LeaveSafeModeAsync().ConfigureAwait(false);
                break;
            case Wire.Quit:
                await ShutdownCoreAsync().ConfigureAwait(false);
                break;
            default:
                _log("shell", $"ignored type={type}");
                break;
        }
    }

    // ------------------------------------------------------------------ 崩溃恢复

    private void OnExited(IChild child, int? code) => Fire(async () =>
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_stopping)
            {
                return;
            }

            await HandleExitAsync(child, code).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    });

    private async Task HandleExitAsync(IChild child, int? code)
    {
        var now = _clock.GetUtcNow();
        if (ReferenceEquals(child, _core))
        {
            _core = null;
            _log("exited", $"core pid={child.Pid} code={code}");
            await UnregisterAsync("brain").ConfigureAwait(false);
            await DecideRestartAsync("core", now, counts: true, child).ConfigureAwait(false);
        }
        else if (ReferenceEquals(child, _shell))
        {
            _shell = null;
            _log("exited", $"shell pid={child.Pid} code={code}");
            await UnregisterAsync("shell").ConfigureAwait(false);
            await DecideRestartAsync("shell", now, counts: false, child).ConfigureAwait(false);
        }
        else if (ReferenceEquals(child, _guard))
        {
            _guard = null;
            _control = null;
            _log("exited", $"guard pid={child.Pid} code={code}");
            _core?.WriteLine(Wire.Line(Wire.GuardDown));
            _shell?.WriteLine(Wire.Line(Wire.GuardDown));
            await DecideRestartAsync("guard", now, counts: true, child).ConfigureAwait(false);
        }
    }

    private async Task UnregisterAsync(string role)
    {
        if (_control == null)
        {
            return;
        }

        var r = await _control.UnregisterAsync(role).ConfigureAwait(false);
        _log("unregister", $"{role}: {r.Code}");
    }

    private async Task DecideRestartAsync(string name, DateTimeOffset now, bool counts, IChild child)
    {
        var d = _policy.OnExit(name, now, counts);
        if (d.EnterSafeMode && !_safe)
        {
            await EnterSafeModeAsync($"{d.CrashesInWindow} crashes within {_o.Restart.CrashWindow.TotalMinutes:F0} minutes (last: {name})").ConfigureAwait(false);
        }

        if (name == "core" && _safe)
        {
            return;
        }

        _log("restart_scheduled", $"{name} in {d.Delay.TotalMilliseconds:F0} ms (crashes in window: {d.CrashesInWindow})");
        Fire(async () =>
        {
            try
            {
                await IdleDelayAsync(d.Delay).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_stopping)
                {
                    return;
                }

                await RestartAsync(name).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        });
    }

    private async Task RestartAsync(string name)
    {
        switch (name)
        {
            case "core" when !_safe && _core == null:
                LaunchCore();
                await RegisterPeerAsync("brain", _core!, isCore: true).ConfigureAwait(false);
                break;
            case "shell" when _shell == null:
                LaunchShell();
                await RegisterPeerAsync("shell", _shell!, isCore: false).ConfigureAwait(false);
                break;
            case "guard" when _o.GuardMode == GuardRunMode.Console && _guard == null:
                await LaunchGuardAsync().ConfigureAwait(false);
                SendReadyToPeers();
                break;
        }
    }

    /// <summary>Core 或 Shell 重启后：Console 模式下经控制通道登记新的 PID 和令牌；Service 模式下若服务在运行则直接补发 GuardReady。</summary>
    private async Task RegisterPeerAsync(string role, IChild peer, bool isCore)
    {
        if (_o.GuardMode == GuardRunMode.Service)
        {
            if (_lastServiceStatus is { IsRunning: true } running)
            {
                SendServiceReadyToPeer(peer, isCore, running.ProcessId ?? 0);
            }
            else if (!isCore && _lastServiceStatus is { } down)
            {
                var alert = BuildServiceAlertMessage(_o.GuardServiceName, down);
                peer.WriteLine(Wire.Line(Wire.Status,
                    ("guard_mode", "service"),
                    ("guard_service_name", _o.GuardServiceName),
                    ("guard_service_state", down.StateCode),
                    ("guard_pid", null),
                    ("guard_service_alert", alert)));
            }

            return;
        }

        if (_guard == null || _control == null)
        {
            // Guard 也在重启：等它起来时会用当前的 PID 重新引导并通知
            return;
        }

        var token = NewToken();
        var r = await _control.RegisterAsync(role, peer.Pid, token).ConfigureAwait(false);
        _log("register", $"{role} pid={peer.Pid}: {r.Code}");
        if (!r.Ok)
        {
            return;
        }

        if (isCore)
        {
            _mcpToken = token;
            peer.WriteLine(Wire.Line(Wire.GuardReady, ("guard_pid", _guard.Pid), ("mcp_pipe", _o.McpPipe), ("token", token)));
        }
        else
        {
            _approvalToken = token;
            peer.WriteLine(Wire.Line(Wire.GuardReady, ("guard_pid", _guard.Pid), ("approval_pipe", _o.ApprovalPipe), ("token", token)));
        }
    }

    // ------------------------------------------------------------------ 安全模式

    private async Task EnterSafeModeAsync(string reason)
    {
        _safe = true;
        _state.SafeMode = true;
        _state.SafeModeReason = reason;
        _log("safe_mode", "enter: " + reason);
        if (_core is { } c)
        {
            _core = null;
            c.Kill();
            await UnregisterAsync("brain").ConfigureAwait(false);
        }

        _shell?.WriteLine(Wire.Line(Wire.Status, ("safe_mode", true), ("reason", reason), ("safe_mode_reason", reason)));
        _shell?.WriteLine(Wire.Line(Wire.Notice, ("text", "闲思进入安全模式：" + reason)));
    }

    private async Task LeaveSafeModeAsync()
    {
        if (!_safe)
        {
            return;
        }

        _policy.Reset();
        _safe = false;
        _state.SafeMode = false;
        _state.SafeModeReason = null;
        _state.ClearStarts();
        _log("safe_mode", "leave (manual)");
        _shell?.WriteLine(Wire.Line(Wire.Status, ("safe_mode", false), ("safe_mode_reason", null)));
        if (_core == null)
        {
            LaunchCore();
            await RegisterPeerAsync("brain", _core!, isCore: true).ConfigureAwait(false);
        }
    }

    // ------------------------------------------------------------------ 退出

    /// <summary>从外部（stop 命令）请求优雅退出。</summary>
    public async Task ShutdownAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await ShutdownCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task ShutdownCoreAsync()
    {
        if (_stopping)
        {
            return;
        }

        _stopping = true;
        _log("shutdown", "requested");
        await _cts.CancelAsync().ConfigureAwait(false);
        _shell?.WriteLine(Wire.Line(Wire.Shutdown));
        _core?.WriteLine(Wire.Line(Wire.Shutdown));
        await Task.Delay(300).ConfigureAwait(false);
        foreach (var c in new[] { _core, _guard, _shell })
        {
            c?.Kill();
        }

        Stopped?.Invoke();
    }

    // ------------------------------------------------------------------ 辅助

    private void Fire(Func<Task> work)
    {
        Interlocked.Increment(ref _busy);
        _ = Task.Run(async () =>
        {
            try
            {
                await work().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _log("error", ex.GetType().Name + ": " + ex.Message);
            }
            finally
            {
                Interlocked.Decrement(ref _busy);
            }
        });
    }

    /// <summary>等待退避延迟时不算「忙」（测试里的 <see cref="DrainAsync"/> 不能被等待中的延迟卡住）。</summary>
    private async Task IdleDelayAsync(TimeSpan delay)
    {
        Interlocked.Decrement(ref _busy);
        try
        {
            await Task.Delay(delay, _clock, _cts.Token).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Increment(ref _busy);
        }
    }

    /// <summary>等所有已发起的事件处理完成（不含正在等退避延迟的重启）。测试用。</summary>
    public async Task DrainAsync()
    {
        while (true)
        {
            if (Volatile.Read(ref _busy) == 0)
            {
                await Task.Delay(15).ConfigureAwait(false);
                if (Volatile.Read(ref _busy) == 0)
                {
                    return;
                }
            }
            else
            {
                await Task.Delay(5).ConfigureAwait(false);
            }
        }
    }

    public void Dispose()
    {
        _stopping = true;
        _cts.Cancel();
        _cts.Dispose();
    }
}
