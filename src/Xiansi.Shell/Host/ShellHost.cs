using System.IO;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Pipes;
using Xiansi.Common.Protocol;

namespace Xiansi.Shell.Host;

/// <summary>托盘状态：睡觉、醒着、让路（打游戏）、暂停、安全模式；还没收到 Core 状态时是「启动中」。</summary>
public enum TrayState
{
    Starting,
    Sleeping,
    Awake,
    Yielding,
    Paused,
    SafeMode,
}

public sealed record ShellView(TrayState Tray, bool SafeMode, string? GameProcess, string? NextWake, bool GuardConnected, string? SecurityAlert);

public sealed record EmergencyResult(bool GuardOk, string GuardDetail, bool CoreNotified);

public interface IProcessRelauncher
{
    /// <summary>重新拉起 Supervisor；返回是否成功启动。</summary>
    bool Relaunch(string exe, IReadOnlyList<string> args);
}

public sealed class RealRelauncher : IProcessRelauncher
{
    public bool Relaunch(string exe, IReadOnlyList<string> args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(exe) ?? string.Empty };
            foreach (var a in args)
            {
                psi.ArgumentList.Add(a);
            }

            using var p = Process.Start(psi);
            return p != null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or FileNotFoundException)
        {
            return false;
        }
    }
}

/// <summary>
/// Shell 的非界面逻辑（托盘与控制台只是它的皮肤，所以可以在无界面模式下做混沌测试）：
/// <list type="bullet">
/// <item>经标准输入接收 Supervisor 的消息，经标准输出发给它（继承的匿名管道，令牌只在内存里）。</item>
/// <item>审批管道客户端：收到 <c>guard_ready</c> 后连接，<b>先核对管道服务端 PID 就是 Supervisor 拉起的那个 Guard</b>，再写令牌握手。
/// 对不上就断开并告警（不会把令牌交给冒充者）。</item>
/// <item>监视 Supervisor：标准输入关闭（且没有收到 shutdown）就用 hello 里给的命令行重新拉起 Supervisor，然后自己退出（新的 Supervisor 会拉起新的 Shell）。</item>
/// <item>紧急停止：Guard 切回沙箱（审批管道的现有方法 <c>emergency.stop</c>）+ 通知 Core 立即结束当前周期并暂停；两者互不依赖，全程写日志。</item>
/// </list>
/// </summary>
public sealed class ShellHost
{
    private readonly Stream _stdin;
    private readonly Stream _stdout;
    private readonly IProcessRelauncher _relauncher;
    private readonly Action<string> _log;
    private readonly object _outLock = new();
    private readonly object _viewLock = new();
    private ApprovalPipeClient? _approval;
    private string? _relaunchExe;
    private IReadOnlyList<string> _relaunchArgs = [];
    private int _supervisorPid;
    private bool _shutdownRequested;
    private bool _relaunched;
    private ShellView _view = new(TrayState.Starting, false, null, null, false, null);

    public ShellHost(Stream stdin, Stream stdout, IProcessRelauncher relauncher, Action<string> log)
    {
        _stdin = stdin;
        _stdout = stdout;
        _relauncher = relauncher;
        _log = log;
    }

    public event Action<ShellView>? ViewChanged;

    /// <summary>需要提示用户的文字（安全模式、冒充 Guard 等）。</summary>
    public event Action<string>? Notice;

    public ShellView View
    {
        get
        {
            lock (_viewLock)
            {
                return _view;
            }
        }
    }

    public bool SupervisorRelaunched => _relaunched;

    /// <summary>读 Supervisor 的消息直到标准输入关闭。返回 0（正常退出：收到 shutdown，或已经重新拉起 Supervisor）或 3（Supervisor 丢了又拉不起来）。</summary>
    public async Task<int> RunAsync(CancellationToken ct)
    {
        var reader = new BoundedLineReader(_stdin, Wire.MaxLine);
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadAsync(ct).ConfigureAwait(false);
            if (line.Kind == LineKind.Eof)
            {
                break;
            }

            if (line.Kind == LineKind.TooLong || Wire.TryParse(line.Text) is not { } msg)
            {
                _log("bad_line");
                continue;
            }

            if (await HandleAsync(msg).ConfigureAwait(false))
            {
                return 0;
            }
        }

        if (_shutdownRequested)
        {
            return 0;
        }

        // Supervisor 没有说再见就消失了：把它拉起来（Shell 不在 Job 里，所以只有它还活着）
        return RelaunchSupervisor();
    }

    private int RelaunchSupervisor()
    {
        _log($"supervisor_lost pid={_supervisorPid}");
        if (_relaunchExe == null)
        {
            _log("no relaunch info");
            return 3;
        }

        if (!_relauncher.Relaunch(_relaunchExe, _relaunchArgs))
        {
            _log("relaunch_failed");
            Raise("Supervisor 已丢失，且无法重新拉起。请手动运行闲思。");
            return 3;
        }

        _relaunched = true;
        _log("supervisor_relaunched");
        return 0;
    }

    /// <summary>返回 true 表示应当退出。</summary>
    private async Task<bool> HandleAsync(JsonObject msg)
    {
        switch (Wire.Type(msg))
        {
            case Wire.Hello:
                _supervisorPid = msg["supervisor_pid"]?.GetValue<int>() ?? 0;
                _relaunchExe = msg["relaunch_exe"]?.GetValue<string>();
                _relaunchArgs = msg["relaunch_args"] is JsonArray a ? [.. a.Select(x => x!.GetValue<string>())] : [];
                Update(v => v with { SafeMode = msg["safe_mode"]?.GetValue<bool>() == true, Tray = msg["safe_mode"]?.GetValue<bool>() == true ? TrayState.SafeMode : v.Tray });
                _log($"hello supervisor_pid={_supervisorPid}");
                break;
            case Wire.GuardReady:
                await ConnectApprovalAsync(msg).ConfigureAwait(false);
                break;
            case Wire.GuardDown:
                await DropApprovalAsync().ConfigureAwait(false);
                _log("guard_down");
                break;
            case Wire.CoreStatus:
                Update(v => v with
                {
                    Tray = v.SafeMode ? TrayState.SafeMode : msg["state"]?.GetValue<string>() switch
                    {
                        "awake" => TrayState.Awake,
                        "yielding" => TrayState.Yielding,
                        "paused" => TrayState.Paused,
                        _ => TrayState.Sleeping,
                    },
                    GameProcess = msg["game_process"]?.GetValue<string>(),
                    NextWake = msg["next_wake"]?.GetValue<string>(),
                });
                break;
            case Wire.Status when msg["safe_mode"] is { } sm:
                var safe = sm.GetValue<bool>();
                Update(v => v with { SafeMode = safe, Tray = safe ? TrayState.SafeMode : TrayState.Sleeping });
                _log("safe_mode=" + safe);
                break;
            case Wire.Notice:
                Raise(msg["text"]?.GetValue<string>() ?? string.Empty);
                break;
            case Wire.Shutdown:
                _shutdownRequested = true;
                _log("shutdown");
                await DropApprovalAsync().ConfigureAwait(false);
                return true;
        }

        return false;
    }

    private async Task ConnectApprovalAsync(JsonObject msg)
    {
        var pipe = msg["approval_pipe"]?.GetValue<string>();
        var pid = msg["guard_pid"]?.GetValue<int>() ?? 0;
        var token = msg["token"]?.GetValue<string>();
        if (pipe == null || token == null || pid <= 0)
        {
            _log("guard_ready malformed");
            return;
        }

        await DropApprovalAsync().ConfigureAwait(false);
        try
        {
            _approval = await ApprovalPipeClient.ConnectAsync(pipe, pid, token, TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
            Update(v => v with { GuardConnected = true });
            _log($"approval_connected guard_pid={pid}");
        }
        catch (PipeImpostorException ex)
        {
            // 同用户的进程抢建了同名管道实例冒充 Guard：令牌没有写出，直接告警
            Update(v => v with { GuardConnected = false, SecurityAlert = ex.Message });
            _log("SECURITY impostor: " + ex.Message);
            Raise("安全警告：审批管道的对端不是 Guard，已拒绝连接。");
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            Update(v => v with { GuardConnected = false });
            _log("approval_connect_failed " + ex.GetType().Name);
        }
    }

    private async Task DropApprovalAsync()
    {
        var a = Interlocked.Exchange(ref _approval, null);
        if (a != null)
        {
            await a.DisposeAsync().ConfigureAwait(false);
        }

        Update(v => v with { GuardConnected = false });
    }

    // ------------------------------------------------------------------ 用户动作

    /// <summary>
    /// 紧急停止：同时做到 ① Guard 切回沙箱模式（审批管道的现有方法 <c>emergency.stop</c>）；
    /// ② Core 立即结束当前周期、活动模式切到「暂停」（经 Supervisor 转发）；③ 自主唤醒停止，等你手动恢复。
    /// 两路互不依赖：Guard 连不上也要通知 Core，反之亦然。
    /// </summary>
    public async Task<EmergencyResult> EmergencyStopAsync()
    {
        _log("EMERGENCY_STOP requested by user");
        var coreNotified = TrySend(Wire.Line(Wire.EmergencyStop));
        var guardOk = false;
        string detail;
        var client = _approval;
        if (client == null)
        {
            detail = "approval pipe not connected";
        }
        else
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var r = await client.CallAsync("emergency.stop", null, cts.Token).ConfigureAwait(false);
                guardOk = r["ok"]?.GetValue<bool>() == true;
                detail = r.ToJsonString();
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
            {
                detail = ex.GetType().Name + ": " + ex.Message;
            }
        }

        _log($"EMERGENCY_STOP guard_ok={guardOk} guard={detail} core_notified={coreNotified}");
        if (!guardOk)
        {
            Raise("紧急停止：Guard 未确认切回沙箱，请检查。");
        }

        return new EmergencyResult(guardOk, detail, coreNotified);
    }

    public bool SendUserCommand(string text) => TrySend(Wire.Line(Wire.UserCommand, ("id", Guid.NewGuid().ToString("N")), ("text", text)));

    /// <summary>
    /// 手动恢复（紧急停止之后）：Core 回到全自主，Guard 经审批管道的现有方法 <c>emergency.resume</c> 解除紧急停止
    /// （Guard 仍在沙箱模式；切全权限必须另外由用户操作）。两路互不依赖。
    /// </summary>
    public async Task<EmergencyResult> ResumeAsync()
    {
        _log("RESUME requested by user");
        var coreNotified = TrySend(Wire.Line(Wire.Resume));
        var guardOk = false;
        string detail;
        var client = _approval;
        if (client == null)
        {
            detail = "approval pipe not connected";
        }
        else
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var r = await client.CallAsync("emergency.resume", null, cts.Token).ConfigureAwait(false);
                guardOk = r["ok"]?.GetValue<bool>() == true;
                detail = r.ToJsonString();
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
            {
                detail = ex.GetType().Name + ": " + ex.Message;
            }
        }

        _log($"RESUME guard_ok={guardOk} guard={detail} core_notified={coreNotified}");
        if (!guardOk)
        {
            Raise("恢复：Guard 未确认解除紧急停止，请检查。");
        }

        return new EmergencyResult(guardOk, detail, coreNotified);
    }

    public bool RequestResume() => TrySend(Wire.Line(Wire.Resume));

    public bool RequestLeaveSafeMode() => TrySend(Wire.Line(Wire.LeaveSafeMode));

    public bool RequestQuit() => TrySend(Wire.Line(Wire.Quit));

    private bool TrySend(string line)
    {
        lock (_outLock)
        {
            try
            {
                var bytes = Encoding.UTF8.GetBytes(line + "\n");
                _stdout.Write(bytes);
                _stdout.Flush();
                return true;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or NotSupportedException)
            {
                return false;
            }
        }
    }

    private void Update(Func<ShellView, ShellView> f)
    {
        ShellView v;
        lock (_viewLock)
        {
            var next = f(_view);
            if (next == _view)
            {
                return;
            }

            _view = v = next;
        }

        ViewChanged?.Invoke(v);
    }

    private void Raise(string text) => Notice?.Invoke(text);
}
