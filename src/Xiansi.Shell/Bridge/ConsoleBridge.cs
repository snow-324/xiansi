using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Bridge;

/// <summary>
/// 桥接层依赖的宿主抽象，便于脱离 WebView2 和真实进程独立做单元测试与对抗测试；
/// 生产和端到端测试使用 <see cref="ShellBridgeBackend"/> 接入真实的 <see cref="ShellHost"/>。
/// </summary>
public interface IBridgeBackend
{
    ShellView View { get; }

    event Action<ShellView>? ViewChanged;

    event Action<string>? Notice;

    event Action<string>? JournalAppended;

    event Action<JsonObject>? CycleStream;

    Task<EmergencyResult> EmergencyStopAsync();

    Task<EmergencyResult> ResumeAsync();

    (string CommandId, bool Accepted) SendUserCommand(string text, string? ticketId);

    bool SetActivityMode(string coreModeName);

    Task<GuardPipeCallResult> CallGuardAsync(string method, JsonObject? args, CancellationToken ct);

    Task<CoreWireCallResult> CallCoreAsync(string method, JsonObject? args, TimeSpan timeout, CancellationToken ct);
}

public sealed class ShellBridgeBackend : IBridgeBackend
{
    private readonly ShellHost _host;

    public ShellBridgeBackend(ShellHost host) => _host = host;

    public ShellView View => _host.View;

    public event Action<ShellView>? ViewChanged
    {
        add => _host.ViewChanged += value;
        remove => _host.ViewChanged -= value;
    }

    public event Action<string>? Notice
    {
        add => _host.Notice += value;
        remove => _host.Notice -= value;
    }

    public event Action<string>? JournalAppended
    {
        add => _host.JournalAppended += value;
        remove => _host.JournalAppended -= value;
    }

    public event Action<JsonObject>? CycleStream
    {
        add => _host.CycleStream += value;
        remove => _host.CycleStream -= value;
    }

    public Task<EmergencyResult> EmergencyStopAsync() => _host.EmergencyStopAsync();

    public Task<EmergencyResult> ResumeAsync() => _host.ResumeAsync();

    public (string CommandId, bool Accepted) SendUserCommand(string text, string? ticketId) => _host.SendUserCommandWithId(text, ticketId);

    public bool SetActivityMode(string coreModeName) => _host.SetActivityMode(coreModeName);

    public Task<GuardPipeCallResult> CallGuardAsync(string method, JsonObject? args, CancellationToken ct) => _host.CallGuardAsync(method, args, ct);

    public Task<CoreWireCallResult> CallCoreAsync(string method, JsonObject? args, TimeSpan timeout, CancellationToken ct) => _host.CallCoreAsync(method, args, timeout, ct);
}

/// <summary>
/// 闲思控制台 ↔ Shell 的桥接层核心（完全不依赖 WebView2，可独立完整测试）。
/// 负责：来源核对 → 严格白名单与参数校验 → id 防重放 → 方法分发（Guard / ShellHost / Core）→ 5 秒 Guard 轮询与事件推送。
/// </summary>
public sealed class ConsoleBridge : IDisposable
{
    private static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan BilibiliRequestTimeout = TimeSpan.FromSeconds(35);
    private static readonly TimeSpan ElevatedConfirmTimeout = TimeSpan.FromSeconds(125);

    private static readonly HashSet<string> ExtendedTimeoutGuardMethods = new(StringComparer.Ordinal)
    {
        "bili.status",
        "bili.login.start",
        "bili.video.publish",
    };

    /// <summary>返回转发到 Guard 审批管道时的单次请求超时（B 站平台浏览器相关方法给 35 秒，避免冷启动误杀）。</summary>
    internal static TimeSpan GetGuardRequestTimeout(string method) =>
        ExtendedTimeoutGuardMethods.Contains(method) ? BilibiliRequestTimeout : DefaultRequestTimeout;

    private static readonly HashSet<string> ElevatedConfirmationMethods = new(StringComparer.Ordinal)
    {
        "mode.set",
        "integrity.accept",
        "reviewer.set",
        "settings.set_pre_quarantine",
        "witness.set",
        "proxy.set",
        "net_proxy.rules.set",
        "rules.set_enabled",
        "rules.delete",
        "qq.channel.reset_circuit",
    };
    private static readonly TimeSpan DefaultPollInterval = TimeSpan.FromSeconds(5);

    private static readonly HashSet<string> CardMutationMethods = new(StringComparer.Ordinal)
    {
        "cards.confirm",
        "cards.confirm_permanent",
        "cards.cancel_permanent",
        "cards.reject",
        "cards.restore",
        "batches.confirm_all",
        "batches.reject_all",
        "bili.video.publish",
        "qq.channel.friend_request_decide",
    };

    private static readonly HashSet<string> OverviewMutationMethods = new(StringComparer.Ordinal)
    {
        "mode.set",
        "cards.confirm",
        "cards.confirm_permanent",
        "cards.cancel_permanent",
        "cards.reject",
        "cards.restore",
        "batches.confirm_all",
        "batches.reject_all",
        "bili.video.publish",
        "qq.channel.reset_circuit",
        "qq.channel.friend_request_decide",
        "alerts.ack",
        "breakers.reset",
        "witness.set",
        "proxy.set",
        "net_proxy.rules.set",
        "integrity.accept",
        "settings.set_pre_quarantine",
        "reviewer.set",
    };

    private readonly IBridgeBackend _backend;
    private readonly IElevatedConfirmLauncher _elevatedConfirmLauncher;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _pollInterval;
    private readonly Action<string> _log;
    private readonly object _idLock = new();
    private readonly HashSet<long> _seenIds = [];
    private readonly SemaphoreSlim _pollGate = new(1, 1);

    private ITimer? _pollTimer;
    private string? _lastGuardStatusFingerprint;
    private HashSet<string>? _knownPendingCardIds;
    private HashSet<long>? _knownAlertIds;
    private bool _disposed;

    public ConsoleBridge(
        IBridgeBackend backend,
        TimeProvider? clock = null,
        TimeSpan? pollInterval = null,
        Action<string>? log = null,
        IElevatedConfirmLauncher? elevatedConfirmLauncher = null)

    {
        _backend = backend;
        _elevatedConfirmLauncher = elevatedConfirmLauncher ?? new ShellExecuteElevatedConfirmLauncher();
        _clock = clock ?? TimeProvider.System;
        _pollInterval = pollInterval ?? DefaultPollInterval;
        _log = log ?? (_ => { });

        _backend.ViewChanged += OnViewChanged;
        _backend.Notice += OnNotice;
        _backend.JournalAppended += OnJournalAppended;
        _backend.CycleStream += OnCycleStream;
    }

    /// <summary>向前端推送序列化后的 <c>BridgeEvent</c> JSON（供 WebView2 调用 <c>PostWebMessageAsJson</c>）。</summary>
    public event Action<string>? EventEmitted;

    /// <summary>启动每 5 秒轮询一次 Guard 状态与卡片/告警的定时器。</summary>
    public void StartPolling()
    {
        if (_disposed || _pollTimer != null)
        {
            return;
        }

        _pollTimer = _clock.CreateTimer(_ => _ = PollOnceAsync(CancellationToken.None), null, _pollInterval, _pollInterval);
    }

    /// <summary>页面重载时重置已见请求 id 集合。</summary>
    public void ResetSession()
    {
        lock (_idLock)
        {
            _seenIds.Clear();
        }
    }

    /// <summary>
    /// 控制台消息唯一入口：
    /// 1) 核对 <paramref name="source"/> 必须是 <c>https://console.xiansi.example/</c> 下的页面，否则直接丢弃并返回 <c>null</c>；
    /// 2) 校验大小上限、JSON 语法、无重复键、信封结构、33 个白名单方法、严格参数（无多余字段）与 <c>id</c> 唯一性；
    /// 3) 分发到 Guard 审批管道、<see cref="ShellHost"/> 或 Core，并序列化为 <c>BridgeResponse</c> JSON。
    /// </summary>
    public async Task<string?> HandleMessageAsync(string? source, string rawJson, CancellationToken ct = default)
    {
        if (!BridgeValidator.IsAllowedOrigin(source))
        {
            _log("bridge_drop_origin");
            return null;
        }

        if (!BridgeValidator.TryValidate(rawJson, out var req, out var valErr))
        {
            return FormatError(valErr!.Id ?? 0, valErr.Code, valErr.Message);
        }

        if (!TryClaimRequestId(req!.Id))
        {
            return FormatError(req.Id, "invalid_params", "重复的请求 id");
        }

        try
        {
            return await DispatchAsync(req, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return FormatError(req.Id, "timeout", "请求超时");
        }
        catch (Exception)
        {
            // 不把可能带输入细节的异常文本原样暴露出去
            return FormatError(req.Id, "internal_error", "Shell 桥接处理失败");
        }
    }

    private bool TryClaimRequestId(long id)
    {
        lock (_idLock)
        {
            if (!_seenIds.Add(id))
            {
                return false;
            }

            // 防止超长会话内存无限增长，仅在极大基数时修剪旧 id，正常会话全部保留
            if (_seenIds.Count > 200_000)
            {
                var cutoff = id - 100_000;
                _seenIds.RemoveWhere(x => x < cutoff);
            }

            return true;
        }
    }

    private async Task<string> DispatchAsync(ValidatedBridgeRequest req, CancellationToken ct)
    {
        var method = req.Method;

        // 1) 直接转发给 Guard 审批管道的 21 个方法（参数与结果均原样透传）
        if (BridgeValidator.GuardMethods.Contains(method))
        {
            return await ForwardToGuardAsync(req, ct).ConfigureAwait(false);
        }

        // 2) ShellHost 实现的方法
        switch (method)
        {
            case "overview.get":
                var overview = await BuildOverviewAsync(ct).ConfigureAwait(false);
                return FormatOk(req.Id, overview);

            case "emergency.stop":
                var stopRes = await _backend.EmergencyStopAsync().ConfigureAwait(false);
                await EmitOverviewChangedSafeAsync(ct).ConfigureAwait(false);
                return FormatOk(req.Id, new JsonObject
                {
                    ["guard_ok"] = stopRes.GuardOk,
                    ["core_notified"] = stopRes.CoreNotified,
                });

            case "emergency.resume":
                var resumeRes = await _backend.ResumeAsync().ConfigureAwait(false);
                await EmitOverviewChangedSafeAsync(ct).ConfigureAwait(false);
                return FormatOk(req.Id, new JsonObject
                {
                    ["guard_ok"] = resumeRes.GuardOk,
                    ["core_notified"] = resumeRes.CoreNotified,
                });

            case "command.send":
                return HandleCommandSend(req);

            // 4) 经 Supervisor 转发给 Core 的方法
            case "activity.set":
                return await HandleActivitySetAsync(req, ct).ConfigureAwait(false);

            case "journal.list":
            case "spend.get":
            case "spend.set_limits":
            case "spend.grant_override":
            case "spend.revoke_override":
            case "models.get":
            case "models.set":
            case "models.fetch":
            case "models.balance":
            case "skills.list":
            case "skills.get":
            case "skills.approve":
            case "skills.reject":
            case "skills.archive":
            case "skills.ledger":
            case "deliverables.list":
            case "deliverables.get":
            case "deliverables.approve":
            case "deliverables.reject":
            case "memory.list":
            case "memory.history":
            case "memory.rollback":
            case "memory.staged.list":
            case "memory.staged.approve":
            case "memory.staged.reject":
            case "persona.public.get":
            case "persona.public.set":
            case "games.list":
            case "games.set":
            case "translate.text":
                return await ForwardToCoreAsync(req, ct).ConfigureAwait(false);

            default:
                return FormatError(req.Id, "unknown_method", "未知方法");
        }
    }

    private async Task<string> ForwardToGuardAsync(ValidatedBridgeRequest req, CancellationToken ct)
    {
        var requestTimeout = GetGuardRequestTimeout(req.Method);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(requestTimeout);
        GuardPipeCallResult call;
        try
        {
            call = await _backend.CallGuardAsync(req.Method, req.Params.Count > 0 ? req.Params : null, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return FormatError(req.Id, "timeout", "Guard 请求超时");
        }

        if (!call.Connected || call.Body == null)
        {
            return FormatError(req.Id, call.ErrorCode ?? "guard_unavailable", call.ErrorMessage);
        }

        var body = call.Body;
        if (body["ok"]?.GetValue<bool>() != true)
        {
            var code = body["code"]?.GetValue<string>() ?? "internal_error";
            var msg = body["message"]?.GetValue<string>();
            if (code is ("requires_elevation" or "elevation_required")
                && ElevatedConfirmationMethods.Contains(req.Method)
                && !req.Params.ContainsKey("action_id")
                && body["action_id"]?.GetValue<string>() is { } actionId
                && BridgeValidator.IsValidActionId(actionId))
            {
                var confirmRes = await _elevatedConfirmLauncher.LaunchAndWaitAsync(actionId, ElevatedConfirmTimeout, ct).ConfigureAwait(false);
                switch (confirmRes.Status)
                {
                    case ElevatedConfirmStatus.Completed:
                    {
                        var retryParams = (JsonObject)req.Params.DeepClone();
                        retryParams["action_id"] = actionId;
                        using var retryCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        retryCts.CancelAfter(requestTimeout);
                        GuardPipeCallResult retryCall;
                        try
                        {
                            retryCall = await _backend.CallGuardAsync(req.Method, retryParams, retryCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                        {
                            return FormatError(req.Id, "timeout", "Guard 请求超时");
                        }

                        if (!retryCall.Connected || retryCall.Body == null)
                        {
                            return FormatError(req.Id, retryCall.ErrorCode ?? "guard_unavailable", retryCall.ErrorMessage);
                        }

                        body = retryCall.Body;
                        if (body["ok"]?.GetValue<bool>() != true)
                        {
                            var retryCode = body["code"]?.GetValue<string>() ?? "internal_error";
                            var retryMsg = body["message"]?.GetValue<string>();
                            return FormatError(req.Id, retryCode, retryMsg);
                        }

                        break;
                    }

                    case ElevatedConfirmStatus.Cancelled:
                        return FormatError(req.Id, "elevation_cancelled", "你已取消 Windows 提权确认，操作未执行");

                    case ElevatedConfirmStatus.TimedOut:
                        return FormatError(req.Id, "elevation_timeout", "提权确认已超时，请重新发起操作");

                    default:
                        return FormatError(req.Id, "elevation_failed", "无法拉起提权确认窗口（Xiansi.Confirm），请检查安装完整性");
                }
            }
            else
            {
                return FormatError(req.Id, code, msg);
            }
        }

        // 原样返回 Guard 结果，不做任何卡片文字净化或改写
        var resultNode = SanitizeGuardResultIfNeeded(req.Method, body);
        if (CardMutationMethods.Contains(req.Method))
        {
            EmitCardsChangedAfterMutation(req.Method, req.Params, body);
        }

        if (OverviewMutationMethods.Contains(req.Method))
        {
            await EmitOverviewChangedSafeAsync(ct).ConfigureAwait(false);
        }

        return FormatOk(req.Id, resultNode);
    }

    private string HandleCommandSend(ValidatedBridgeRequest req)
    {
        var view = _backend.View;
        if (view.SafeMode)
        {
            return FormatError(req.Id, "core_unavailable", "安全模式下大脑（Core）未运行");
        }

        var text = req.Params["text"]!.GetValue<string>();
        var ticketId = req.Params["ticket_id"]?.GetValue<string>();
        var (cmdId, accepted) = _backend.SendUserCommand(text, ticketId);
        if (!accepted)
        {
            return FormatError(req.Id, "core_unavailable", "无法把指令发送给大脑（Core）");
        }

        return FormatOk(req.Id, new JsonObject
        {
            ["command_id"] = cmdId,
            ["accepted"] = true,
        });
    }

    private async Task<string> HandleActivitySetAsync(ValidatedBridgeRequest req, CancellationToken ct)
    {
        var view = _backend.View;
        if (view.SafeMode)
        {
            return FormatError(req.Id, "core_unavailable", "安全模式下大脑（Core）未运行");
        }

        var mode = req.Params["mode"]!.GetValue<string>();
        var coreEnumName = mode switch
        {
            "full_autonomous" => "FullAutonomous",
            "steward_only" => "StewardOnly",
            "respond_only" => "RespondOnly",
            "paused" => "Paused",
            _ => null,
        };
        if (coreEnumName == null)
        {
            return FormatError(req.Id, "invalid_params", "不支持的活动模式");
        }

        if (!_backend.SetActivityMode(coreEnumName))
        {
            return FormatError(req.Id, "core_unavailable", "无法把活动模式发送给大脑（Core）");
        }

        await EmitOverviewChangedSafeAsync(ct).ConfigureAwait(false);
        return FormatOk(req.Id, new JsonObject { ["mode"] = mode });
    }

    private async Task<string> ForwardToCoreAsync(ValidatedBridgeRequest req, CancellationToken ct)
    {
        // 严禁在任何日志里打印 req.Params（models.set 可能携带明文 Key）
        var call = await _backend.CallCoreAsync(req.Method, req.Params, DefaultRequestTimeout, ct).ConfigureAwait(false);
        if (!call.Ok || call.Result == null)
        {
            return FormatError(req.Id, call.ErrorCode ?? "core_unavailable", call.ErrorMessage);
        }

        var result = SanitizeModelResultIfNeeded(req.Method, call.Result);
        if (req.Method is "spend.set_limits" or "spend.grant_override" or "spend.revoke_override")
        {
            await EmitOverviewChangedSafeAsync(ct).ConfigureAwait(false);
        }

        return FormatOk(req.Id, result);
    }

    /// <summary>防御性二次剥离：确保机外见证与审计/规则接口返回中绝不出现完整推送 URL、路径或密钥字段。</summary>
    private static JsonNode SanitizeGuardResultIfNeeded(string method, JsonObject body)
    {
        var copy = (JsonObject)body.DeepClone();
        if (method is "witness.get" or "witness.set" or "witness.test")
        {
            copy.Remove("url");
            copy.Remove("push_url");
            copy.Remove("secret");
            copy.Remove("encrypted_url");
        }

        if (method is "audit.list" or "rules.list" or "rules.set_enabled" or "rules.delete")
        {
            StripSecretFieldsRecursive(copy);
        }

        return copy;
    }

    /// <summary>防御性二次剥离：确保任何模型与 M8 Core 接口返回里绝对不可能出现 Key 或密文字段。</summary>
    private static JsonObject SanitizeModelResultIfNeeded(string method, JsonObject result)
    {
        var copy = (JsonObject)result.DeepClone();
        if (method is "memory.list" or "memory.history" or "memory.rollback" or "games.list" or "games.set")
        {
            StripSecretFieldsRecursive(copy);
            return copy;
        }

        if (method is not ("models.get" or "models.set"))
        {
            return copy;
        }

        if (copy["tiers"] is JsonObject tiers)
        {
            foreach (var kv in tiers)
            {
                if (kv.Value is JsonObject tierObj)
                {
                    tierObj.Remove("encrypted_api_key");
                    tierObj.Remove("api_key");
                    tierObj.Remove("key");
                    tierObj.Remove("value");
                }
            }
        }

        return copy;
    }

    private static void StripSecretFieldsRecursive(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            obj.Remove("api_key");
            obj.Remove("encrypted_api_key");
            obj.Remove("secret");
            obj.Remove("password");
            obj.Remove("token");
            foreach (var kv in obj)
            {
                StripSecretFieldsRecursive(kv.Value);
            }
        }
        else if (node is JsonArray arr)
        {
            foreach (var item in arr)
            {
                StripSecretFieldsRecursive(item);
            }
        }
    }

    // ------------------------------------------------------------------ overview.get 聚合

    public async Task<JsonObject> BuildOverviewAsync(CancellationToken ct)
    {
        var view = _backend.View;

        JsonObject? guardStatus = null;
        JsonObject? permission = null;
        var alerts = new JsonArray();
        var pendingDelete = 0;
        var pendingEscalation = 0;

        if (view.GuardConnected)
        {
            using var gCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            gCts.CancelAfter(TimeSpan.FromSeconds(5));

            var stCall = await _backend.CallGuardAsync("status", null, gCts.Token).ConfigureAwait(false);
            if (stCall.Connected && stCall.Body?["ok"]?.GetValue<bool>() == true)
            {
                guardStatus = stCall.Body;
            }

            var modeCall = await _backend.CallGuardAsync("mode.get", null, gCts.Token).ConfigureAwait(false);
            if (modeCall.Connected && modeCall.Body?["ok"]?.GetValue<bool>() == true)
            {
                permission = new JsonObject
                {
                    ["mode"] = modeCall.Body["mode"]?.GetValue<string>() ?? "Sandbox",
                    ["expires_at"] = modeCall.Body["expires_at"]?.DeepClone(),
                    ["emergency_stopped"] = modeCall.Body["emergency_stopped"]?.GetValue<bool>() == true,
                    ["integrity_locked"] = modeCall.Body["integrity_locked"]?.GetValue<bool>() == true,
                    ["lock_reason"] = modeCall.Body["lock_reason"]?.DeepClone(),
                };
            }

            var cardsCall = await _backend.CallGuardAsync("cards.list", new JsonObject { ["limit"] = 500 }, gCts.Token).ConfigureAwait(false);
            if (cardsCall.Connected && cardsCall.Body?["ok"]?.GetValue<bool>() == true && cardsCall.Body["cards"] is JsonArray cardsArr)
            {
                foreach (var c in cardsArr.OfType<JsonObject>())
                {
                    var kind = c["kind"]?.GetValue<string>();
                    var state = c["state"]?.GetValue<string>();
                    if (kind == "delete" && state is ("Pending" or "AwaitingPermanentConfirm"))
                    {
                        pendingDelete++;
                    }
                    else if (kind == "escalation" && state == "Pending")
                    {
                        pendingEscalation++;
                    }
                }
            }

            var alertsCall = await _backend.CallGuardAsync("alerts.list", null, gCts.Token).ConfigureAwait(false);
            if (alertsCall.Connected && alertsCall.Body?["ok"]?.GetValue<bool>() == true && alertsCall.Body["alerts"] is JsonArray alertsArr)
            {
                alerts = (JsonArray)alertsArr.DeepClone();
            }
        }

        permission ??= new JsonObject
        {
            ["mode"] = "Sandbox",
            ["expires_at"] = null,
            ["emergency_stopped"] = false,
            ["integrity_locked"] = false,
            ["lock_reason"] = null,
        };

        var breakers = BuildBreakers(guardStatus);

        JsonObject spend;
        if (!view.SafeMode && view.CoreConnected)
        {
            var spendCall = await _backend.CallCoreAsync("spend.get", new JsonObject(), TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            spend = spendCall.Ok && spendCall.Result != null ? (JsonObject)spendCall.Result.DeepClone() : DefaultSpendStatus();
        }
        else
        {
            spend = DefaultSpendStatus();
        }

        JsonObject? nextAlarm = null;
        if (!string.IsNullOrWhiteSpace(view.NextWake))
        {
            nextAlarm = new JsonObject
            {
                ["at"] = view.NextWake,
                ["reason"] = view.NextWakeReason ?? string.Empty,
                ["set_at"] = view.NextWakeSetAt,
                ["cycle_id"] = view.NextWakeCycleId,
            };
        }

        return new JsonObject
        {
            ["generated_at"] = _clock.GetUtcNow().ToString("O"),
            ["life"] = new JsonObject
            {
                ["state"] = MapLifeState(view.Tray),
                ["game_process"] = view.GameProcess,
                ["safe_mode_reason"] = view.SafeMode ? view.SafeModeReason : null,
            },
            ["activity_mode"] = view.ActivityMode,
            ["next_alarm"] = nextAlarm,
            ["permission"] = permission,
            ["breakers"] = breakers,
            ["spend"] = spend,
            ["pending"] = new JsonObject
            {
                ["delete"] = pendingDelete,
                ["escalation"] = pendingEscalation,
            },
            ["alerts"] = alerts,
            ["connections"] = new JsonObject
            {
                ["guard"] = view.GuardConnected,
                ["core"] = !view.SafeMode && view.CoreConnected,
                ["security_alert"] = view.SecurityAlert,
            },
            ["reviewer_configured"] = guardStatus?["reviewer_configured"]?.GetValue<bool>() == true,
            ["pre_quarantine"] = guardStatus?["pre_quarantine"]?.GetValue<bool>() == true,
            ["audit_head"] = guardStatus?["audit_head"]?.DeepClone(),
            ["witness"] = guardStatus?["witness"]?.DeepClone(),
            ["full_access_witness_gap"] = guardStatus?["full_access_witness_gap"]?.GetValue<bool>() == true,
            ["uac_baseline"] = guardStatus?["uac_baseline"]?.DeepClone(),
            ["outbound_proxy"] = guardStatus?["outbound_proxy"]?.DeepClone(),
            ["guard_service_alert"] = view.GuardServiceAlert,
        };
    }

    private static JsonArray BuildBreakers(JsonObject? guardStatus)
    {
        if (guardStatus?["breakers"] is JsonArray existing)
        {
            return (JsonArray)existing.DeepClone();
        }

        return new JsonArray();
    }

    private static JsonObject DefaultSpendStatus() => new()
    {
        ["limits"] = new JsonObject
        {
            ["daily"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 8m },
            ["monthly"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 60m },
            ["hourly"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 5m },
        },
        ["used"] = new JsonObject
        {
            ["today_cny"] = 0m,
            ["month_cny"] = 0m,
            ["last_hour_cny"] = 0m,
        },
        ["guard_review_month_cny"] = 0m,
        ["capped"] = new JsonArray(),
        ["autonomous_paused"] = false,
        ["override"] = null,
    };

    private static string MapLifeState(TrayState tray) => tray switch
    {
        TrayState.Sleeping => "sleeping",
        TrayState.Awake => "awake",
        TrayState.Yielding => "yielding",
        TrayState.Paused => "paused",
        TrayState.SafeMode => "safe_mode",
        _ => "starting",
    };

    // ------------------------------------------------------------------ 轮询与推送事件

    /// <summary>执行一次 Guard 状态、待确认卡片和告警轮询；状态变化时推送对应事件。</summary>
    public async Task PollOnceAsync(CancellationToken ct = default)
    {
        if (_disposed || !_backend.View.GuardConnected)
        {
            return;
        }

        if (!await _pollGate.WaitAsync(0, ct).ConfigureAwait(false))
        {
            return;
        }

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(4));

            var stCall = await _backend.CallGuardAsync("status", null, cts.Token).ConfigureAwait(false);
            if (!stCall.Connected || stCall.Body?["ok"]?.GetValue<bool>() != true)
            {
                return;
            }

            var st = stCall.Body;
            var fingerprint = string.Join('|',
                st["mode"]?.GetValue<string>(),
                st["mode_expires_at"]?.GetValue<string>(),
                st["emergency_stopped"]?.GetValue<bool>(),
                st["integrity_locked"]?.GetValue<bool>(),
                st["breakers"]?.ToJsonString(),
                st["pre_quarantine"]?.GetValue<bool>(),
                st["pending_cards"]?.GetValue<int>(),
                st["open_alerts"]?.GetValue<int>(),
                st["reviewer_configured"]?.GetValue<bool>(),
                st["audit_head"]?.ToJsonString(),
                st["witness"]?.ToJsonString(),
                st["full_access_witness_gap"]?.GetValue<bool>(),
                st["uac_baseline"]?.ToJsonString(),
                st["outbound_proxy"]?.ToJsonString());

            var statusChanged = _lastGuardStatusFingerprint != null && _lastGuardStatusFingerprint != fingerprint;
            var firstPoll = _lastGuardStatusFingerprint == null;
            _lastGuardStatusFingerprint = fingerprint;

            // 检查待确认卡片变化
            var cardsCall = await _backend.CallGuardAsync("cards.list", new JsonObject { ["limit"] = 500 }, cts.Token).ConfigureAwait(false);
            if (cardsCall.Connected && cardsCall.Body?["ok"]?.GetValue<bool>() == true && cardsCall.Body["cards"] is JsonArray cardsArr)
            {
                var currentPending = new Dictionary<string, string?>(StringComparer.Ordinal);
                foreach (var c in cardsArr.OfType<JsonObject>())
                {
                    var state = c["state"]?.GetValue<string>();
                    if (state is ("Pending" or "AwaitingPermanentConfirm") && c["card_id"]?.GetValue<string>() is { } cid)
                    {
                        currentPending[cid] = c["batch_id"]?.GetValue<string>();
                    }
                }

                if (_knownPendingCardIds == null)
                {
                    _knownPendingCardIds = [.. currentPending.Keys];
                }
                else
                {
                    var added = currentPending.Keys.Where(id => !_knownPendingCardIds.Contains(id)).ToList();
                    var removed = _knownPendingCardIds.Where(id => !currentPending.ContainsKey(id)).ToList();
                    _knownPendingCardIds = [.. currentPending.Keys];

                    if (added.Count > 0)
                    {
                        var batchId = currentPending[added[0]];
                        EmitEvent("cards.changed", new JsonObject
                        {
                            ["reason"] = "new",
                            ["card_ids"] = new JsonArray([.. added.Select(x => (JsonNode)x)]),
                            ["batch_id"] = batchId,
                        });
                        statusChanged = true;
                    }
                    else if (removed.Count > 0)
                    {
                        EmitEvent("cards.changed", new JsonObject
                        {
                            ["reason"] = "updated",
                            ["card_ids"] = new JsonArray([.. removed.Select(x => (JsonNode)x)]),
                            ["batch_id"] = null,
                        });
                        statusChanged = true;
                    }
                }
            }

            // 检查新告警
            var alertsCall = await _backend.CallGuardAsync("alerts.list", null, cts.Token).ConfigureAwait(false);
            if (alertsCall.Connected && alertsCall.Body?["ok"]?.GetValue<bool>() == true && alertsCall.Body["alerts"] is JsonArray alertsArr)
            {
                var currentIds = new HashSet<long>();
                var newAlerts = new List<JsonObject>();
                foreach (var a in alertsArr.OfType<JsonObject>())
                {
                    if (a["id"] is JsonValue idv && idv.TryGetValue<long>(out var aid))
                    {
                        currentIds.Add(aid);
                        if (_knownAlertIds != null && !_knownAlertIds.Contains(aid))
                        {
                            newAlerts.Add((JsonObject)a.DeepClone());
                        }
                    }
                }

                _knownAlertIds = currentIds;
                foreach (var alert in newAlerts)
                {
                    EmitEvent("alert.raised", alert);
                    statusChanged = true;
                }
            }

            if (statusChanged && !firstPoll)
            {
                await EmitOverviewChangedSafeAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
        finally
        {
            _pollGate.Release();
        }
    }

    private void EmitCardsChangedAfterMutation(string method, JsonObject reqParams, JsonObject guardResult)
    {
        var ids = new List<string>();
        string? batchId = null;

        if (method is "batches.confirm_all" or "batches.reject_all")
        {
            batchId = reqParams["batch_id"]?.GetValue<string>();
            if (guardResult["results"] is JsonArray resArr)
            {
                foreach (var item in resArr.OfType<JsonObject>())
                {
                    if (item["card_id"]?.GetValue<string>() is { } cid)
                    {
                        ids.Add(cid);
                    }
                }
            }
        }
        else if ((reqParams["card_id"]?.GetValue<string>() ?? guardResult["card_id"]?.GetValue<string>()) is { } cid)
        {
            ids.Add(cid);
            batchId = guardResult["batch_id"]?.GetValue<string>();
        }

        EmitEvent("cards.changed", new JsonObject
        {
            ["reason"] = "updated",
            ["card_ids"] = new JsonArray([.. ids.Select(x => (JsonNode)x)]),
            ["batch_id"] = batchId,
        });
    }

    private void OnViewChanged(ShellView view)
    {
        _ = view;
        _ = EmitOverviewChangedSafeAsync(CancellationToken.None);
    }

    private void OnNotice(string text)
    {
        var level = text.Contains("安全警告", StringComparison.Ordinal) || text.Contains("无法", StringComparison.Ordinal) ? "error"
            : text.Contains("安全模式", StringComparison.Ordinal) || text.Contains("未确认", StringComparison.Ordinal) || text.Contains("紧急", StringComparison.Ordinal) ? "warning"
            : "info";
        EmitEvent("notice", new JsonObject
        {
            ["text"] = text,
            ["level"] = level,
        });
    }

    private void OnJournalAppended(string cycleId) =>
        EmitEvent("journal.appended", new JsonObject { ["cycle_id"] = cycleId });

    private void OnCycleStream(JsonObject payload) =>
        EmitEvent("cycle.stream", payload);

    private async Task EmitOverviewChangedSafeAsync(CancellationToken ct)
    {
        if (_disposed || EventEmitted == null)
        {
            return;
        }

        try
        {
            var ov = await BuildOverviewAsync(ct).ConfigureAwait(false);
            EmitEvent("overview.changed", ov);
        }
        catch (Exception)
        {
        }
    }

    private void EmitEvent(string eventName, JsonNode data)
    {
        if (_disposed)
        {
            return;
        }

        var env = new JsonObject
        {
            ["v"] = BridgeValidator.ContractVersion,
            ["kind"] = "event",
            ["event"] = eventName,
            ["data"] = data.DeepClone(),
        };
        EventEmitted?.Invoke(env.ToJsonString(Wire.RelaxedJsonOptions));
    }

    private static string FormatOk(long id, JsonNode result) => new JsonObject
    {
        ["v"] = BridgeValidator.ContractVersion,
        ["kind"] = "response",
        ["id"] = id,
        ["ok"] = true,
        ["result"] = result,
    }.ToJsonString(Wire.RelaxedJsonOptions);

    private static string FormatError(long id, string code, string? message)
    {
        var err = new JsonObject { ["code"] = code };
        if (!string.IsNullOrEmpty(message))
        {
            err["message"] = message;
        }

        return new JsonObject
        {
            ["v"] = BridgeValidator.ContractVersion,
            ["kind"] = "response",
            ["id"] = id,
            ["ok"] = false,
            ["error"] = err,
        }.ToJsonString(Wire.RelaxedJsonOptions);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _backend.ViewChanged -= OnViewChanged;
        _backend.Notice -= OnNotice;
        _backend.JournalAppended -= OnJournalAppended;
        _backend.CycleStream -= OnCycleStream;
        _pollTimer?.Dispose();
        _pollGate.Dispose();
    }
}
