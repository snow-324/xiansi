using System.Collections.Concurrent;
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

public sealed record ShellView(TrayState Tray, bool SafeMode, string? GameProcess, string? NextWake, bool GuardConnected, string? SecurityAlert)
{
    public string? SafeModeReason { get; init; }

    public string ActivityMode { get; init; } = "full_autonomous";

    public string? NextWakeReason { get; init; }

    public string? NextWakeSetAt { get; init; }

    public string? NextWakeCycleId { get; init; }

    public bool CoreConnected { get; init; }

    public string? GuardServiceAlert { get; init; }
}

public sealed record EmergencyResult(bool GuardOk, string GuardDetail, bool CoreNotified);

public sealed record GuardPipeCallResult(bool Connected, JsonObject? Body, string? ErrorCode = null, string? ErrorMessage = null);

public sealed record CoreWireCallResult(bool Ok, JsonObject? Result, string? ErrorCode = null, string? ErrorMessage = null);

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
    private readonly ConcurrentDictionary<string, TaskCompletionSource<JsonObject>> _corePending = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _approvalConnectLock = new(1, 1);
    private long _nextCoreReqId;
    private ApprovalPipeClient? _approval;
    private string? _approvalPipeName;
    private int _approvalGuardPid;
    private string? _approvalToken;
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

    /// <summary>Core 写入思考日志（新周期或新步骤）时推送周期号。</summary>
    public event Action<string>? JournalAppended;

    /// <summary>Core 推送的实时流式增量事件（reasoning / text / tool_start / tool_end / done）。</summary>
    public event Action<JsonObject>? CycleStream;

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
                FailAllPendingCore("core_unavailable", "Shell 正在退出");
                return 0;
            }
        }

        FailAllPendingCore("core_unavailable", "Supervisor 通道已断开");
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
                var helloSafe = msg["safe_mode"]?.GetValue<bool>() == true;
                var helloSafeReason = msg["safe_mode_reason"]?.GetValue<string>() ?? msg["reason"]?.GetValue<string>();
                Update(v => v with
                {
                    SafeMode = helloSafe,
                    SafeModeReason = helloSafe ? helloSafeReason : null,
                    Tray = helloSafe ? TrayState.SafeMode : v.Tray,
                    CoreConnected = !helloSafe && v.CoreConnected,
                });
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
                var coreMode = MapActivityMode(msg["mode"]?.GetValue<string>());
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
                    NextWakeReason = msg["next_wake_reason"]?.GetValue<string>(),
                    NextWakeSetAt = msg["next_wake_set_at"]?.GetValue<string>(),
                    NextWakeCycleId = msg["next_wake_cycle_id"]?.GetValue<string>(),
                    ActivityMode = coreMode ?? v.ActivityMode,
                    CoreConnected = !v.SafeMode,
                });
                break;
            case Wire.CoreResponse:
                HandleCoreResponse(msg);
                break;
            case Wire.JournalAppended:
                if (msg["cycle_id"] is JsonValue cidVal && cidVal.TryGetValue<string>(out var cycleId))
                {
                    JournalAppended?.Invoke(cycleId);
                }

                break;
            case Wire.CycleStream:
                if (msg["payload"] is JsonObject streamPayload)
                {
                    CycleStream?.Invoke(streamPayload.DeepClone().AsObject());
                }

                break;
            case Wire.Status when msg.ContainsKey("guard_service_alert"):
                var svcAlert = msg["guard_service_alert"]?.GetValue<string>();
                Update(v => v with { GuardServiceAlert = svcAlert });
                _log("guard_service_alert=" + (svcAlert ?? "cleared"));
                break;
            case Wire.Status when msg["safe_mode"] is { } sm:
                var safe = sm.GetValue<bool>();
                var safeReason = msg["safe_mode_reason"]?.GetValue<string>() ?? msg["reason"]?.GetValue<string>();
                Update(v => v with
                {
                    SafeMode = safe,
                    SafeModeReason = safe ? safeReason : null,
                    Tray = safe ? TrayState.SafeMode : TrayState.Sleeping,
                    CoreConnected = !safe && v.CoreConnected,
                });
                if (safe)
                {
                    FailAllPendingCore("core_unavailable", "安全模式下 Core 未运行");
                }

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
        await _approvalConnectLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _approvalPipeName = pipe;
            _approvalGuardPid = pid;
            _approvalToken = token;
            _approval = await ApprovalPipeClient.ConnectAsync(pipe, pid, token, TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
            Update(v => v with { GuardConnected = true });
            _log($"approval_connected guard_pid={pid}");
        }
        catch (PipeImpostorException ex)
        {
            // 同用户的进程抢建了同名管道实例冒充 Guard：令牌没有写出，直接告警且不保留重连凭据
            _approvalPipeName = null;
            _approvalGuardPid = 0;
            _approvalToken = null;
            Update(v => v with { GuardConnected = false, SecurityAlert = ex.Message });
            _log("SECURITY impostor: " + ex.Message);
            Raise("安全警告：审批管道的对端不是 Guard，已拒绝连接。");
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            Update(v => v with { GuardConnected = false });
            _log("approval_connect_failed " + ex.GetType().Name);
        }
        finally
        {
            _approvalConnectLock.Release();
        }
    }

    private async Task DropApprovalAsync()
    {
        await _approvalConnectLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _approvalPipeName = null;
            _approvalGuardPid = 0;
            _approvalToken = null;
            var a = Interlocked.Exchange(ref _approval, null);
            if (a != null)
            {
                try { await a.DisposeAsync().ConfigureAwait(false); } catch { }
            }
        }
        finally
        {
            _approvalConnectLock.Release();
        }

        Update(v => v with { GuardConnected = false });
    }

    private async Task ResetBrokenApprovalClientAsync(ApprovalPipeClient? broken)
    {
        if (broken == null)
        {
            return;
        }

        if (ReferenceEquals(Interlocked.CompareExchange(ref _approval, null, broken), broken))
        {
            try { await broken.DisposeAsync().ConfigureAwait(false); } catch { }
        }
    }

    /// <summary>
    /// 获取可用审批管道客户端；若因单次请求超时/取消主动关闭了旧管道实例，
    /// 则基于当前存活的 GuardReady 凭据透明重建并核验 Guard PID，避免单次超时永久拖断管道。
    /// </summary>
    private async Task<ApprovalPipeClient?> EnsureApprovalClientAsync(CancellationToken ct)
    {
        var current = _approval;
        if (current is { IsConnected: true })
        {
            return current;
        }

        if (_approvalPipeName == null || _approvalToken == null || _approvalGuardPid <= 0)
        {
            return null;
        }

        await _approvalConnectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            current = _approval;
            if (current is { IsConnected: true })
            {
                return current;
            }

            if (_approvalPipeName == null || _approvalToken == null || _approvalGuardPid <= 0)
            {
                return null;
            }

            var stale = Interlocked.Exchange(ref _approval, null);
            if (stale != null)
            {
                try { await stale.DisposeAsync().ConfigureAwait(false); } catch { }
            }

            var reconnected = await ApprovalPipeClient
                .ConnectAsync(_approvalPipeName, _approvalGuardPid, _approvalToken, TimeSpan.FromSeconds(3), ct)
                .ConfigureAwait(false);
            _approval = reconnected;
            Update(v => v with { GuardConnected = true });
            _log($"approval_reconnected guard_pid={_approvalGuardPid}");
            return reconnected;
        }
        catch (PipeImpostorException ex)
        {
            _approvalPipeName = null;
            _approvalGuardPid = 0;
            _approvalToken = null;
            Update(v => v with { GuardConnected = false, SecurityAlert = ex.Message });
            _log("SECURITY impostor: " + ex.Message);
            Raise("安全警告：审批管道的对端不是 Guard，已拒绝连接。");
            return null;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            Update(v => v with { GuardConnected = false });
            _log("approval_reconnect_failed " + ex.GetType().Name);
            return null;
        }
        finally
        {
            _approvalConnectLock.Release();
        }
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
        using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        ApprovalPipeClient? client = null;
        try
        {
            client = await EnsureApprovalClientAsync(stopCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            client = null;
        }

        if (client == null)
        {
            detail = "approval pipe not connected";
        }
        else
        {
            try
            {
                var r = await client.CallAsync("emergency.stop", null, stopCts.Token).ConfigureAwait(false);
                guardOk = r["ok"]?.GetValue<bool>() == true;
                detail = r.ToJsonString();
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
            {
                await ResetBrokenApprovalClientAsync(client).ConfigureAwait(false);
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

    public bool SendUserCommand(string text) => SendUserCommandWithId(text, null).Accepted;

    public (string CommandId, bool Accepted) SendUserCommandWithId(string text, string? ticketId = null)
    {
        var id = Guid.NewGuid().ToString("N");
        var line = string.IsNullOrWhiteSpace(ticketId)
            ? Wire.Line(Wire.UserCommand, ("id", id), ("text", text))
            : Wire.Line(Wire.UserCommand, ("id", id), ("text", text), ("ticket_id", ticketId));
        return (id, TrySend(line));
    }

    public bool SetActivityMode(string coreModeName) => TrySend(Wire.Line(Wire.SetMode, ("mode", coreModeName)));

    /// <summary>调用 Guard 审批管道方法（参数原样转发，结果原样返回）。</summary>
    public async Task<GuardPipeCallResult> CallGuardAsync(string method, JsonObject? args, CancellationToken ct)
    {
        ApprovalPipeClient? client;
        try
        {
            client = await EnsureApprovalClientAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return new GuardPipeCallResult(false, null, "timeout", "Guard 请求超时");
        }

        if (client == null)
        {
            return new GuardPipeCallResult(false, null, "guard_unavailable", "Guard 未连接");
        }

        try
        {
            var body = await client.CallAsync(method, args, ct).ConfigureAwait(false);
            return new GuardPipeCallResult(true, body);
        }
        catch (OperationCanceledException)
        {
            if (client.IsDesynced)
            {
                // 仅当本次请求已真正写入/读取管道并在中途超时失步时，才释放旧管道以防滞后帧错位；
                // 若只是排队等待前一个慢请求（如 bili.status）释放锁时超时，绝不砍断正在正常运行的管道。
                await ResetBrokenApprovalClientAsync(client).ConfigureAwait(false);
                _log($"guard_call_timeout method={method}");
            }
            else
            {
                _log($"guard_call_queue_timeout method={method}");
            }

            return new GuardPipeCallResult(false, null, "timeout", "Guard 请求超时");
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            await ResetBrokenApprovalClientAsync(client).ConfigureAwait(false);
            try
            {
                using var reconCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                var recovered = await EnsureApprovalClientAsync(reconCts.Token).ConfigureAwait(false);
                if (recovered == null)
                {
                    Update(v => v with { GuardConnected = false });
                }
            }
            catch (OperationCanceledException)
            {
                Update(v => v with { GuardConnected = false });
            }

            return new GuardPipeCallResult(false, null, "guard_unavailable", "Guard 审批管道连接已断开");
        }
    }

    /// <summary>经 Supervisor 向 Core 发起带 id 的请求并等待响应。严禁将请求参数写入日志。</summary>
    public async Task<CoreWireCallResult> CallCoreAsync(string method, JsonObject? args, TimeSpan timeout, CancellationToken ct)
    {
        if (View.SafeMode)
        {
            return new CoreWireCallResult(false, null, "core_unavailable", "安全模式下 Core 未运行");
        }

        var reqId = "cr-" + Interlocked.Increment(ref _nextCoreReqId).ToString(System.Globalization.CultureInfo.InvariantCulture);
        var tcs = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
        _corePending[reqId] = tcs;

        var line = Wire.Line(Wire.CoreRequest, ("id", reqId), ("method", method), ("params", args ?? new JsonObject()));
        if (!TrySend(line))
        {
            _corePending.TryRemove(reqId, out _);
            return new CoreWireCallResult(false, null, "core_unavailable", "无法向 Supervisor 发送请求");
        }

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            var resp = await tcs.Task.WaitAsync(cts.Token).ConfigureAwait(false);
            if (resp["ok"]?.GetValue<bool>() == true)
            {
                return new CoreWireCallResult(true, resp["result"] as JsonObject ?? new JsonObject());
            }

            var errObj = resp["error"] as JsonObject;
            var code = errObj?["code"]?.GetValue<string>() ?? "internal_error";
            var message = errObj?["message"]?.GetValue<string>();
            return new CoreWireCallResult(false, null, code, message);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            _corePending.TryRemove(reqId, out _);
            return new CoreWireCallResult(false, null, "timeout", "Core 请求超时");
        }
        catch (OperationCanceledException)
        {
            _corePending.TryRemove(reqId, out _);
            throw;
        }
    }

    private void HandleCoreResponse(JsonObject msg)
    {
        var reqId = msg["id"]?.GetValue<string>();
        if (string.IsNullOrEmpty(reqId))
        {
            return;
        }

        var isUnavailable = msg["ok"]?.GetValue<bool>() != true
            && string.Equals((msg["error"] as JsonObject)?["code"]?.GetValue<string>(), "core_unavailable", StringComparison.Ordinal);
        if (isUnavailable)
        {
            Update(v => v with { CoreConnected = false });
        }
        else
        {
            Update(v => v with { CoreConnected = !v.SafeMode });
        }

        if (_corePending.TryRemove(reqId, out var tcs))
        {
            tcs.TrySetResult(msg);
        }
    }

    private void FailAllPendingCore(string code, string message)
    {
        foreach (var kv in _corePending)
        {
            if (_corePending.TryRemove(kv.Key, out var tcs))
            {
                tcs.TrySetResult(new JsonObject
                {
                    ["t"] = Wire.CoreResponse,
                    ["id"] = kv.Key,
                    ["ok"] = false,
                    ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
                });
            }
        }
    }

    private static string? MapActivityMode(string? coreMode) => coreMode switch
    {
        "FullAutonomous" => "full_autonomous",
        "StewardOnly" => "steward_only",
        "RespondOnly" => "respond_only",
        "Paused" => "paused",
        _ => null,
    };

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
        using var resumeCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        ApprovalPipeClient? client = null;
        try
        {
            client = await EnsureApprovalClientAsync(resumeCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            client = null;
        }

        if (client == null)
        {
            detail = "approval pipe not connected";
        }
        else
        {
            try
            {
                var r = await client.CallAsync("emergency.resume", null, resumeCts.Token).ConfigureAwait(false);
                guardOk = r["ok"]?.GetValue<bool>() == true;
                detail = r.ToJsonString();
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
            {
                await ResetBrokenApprovalClientAsync(client).ConfigureAwait(false);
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
