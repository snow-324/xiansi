using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

/// <summary>一个审批方法（只经审批管道，只接受 Shell）。</summary>
public sealed record ApprovalDef(string Method, ArgSchema Schema, Func<GuardEngine, ToolArgs, ToolOutcome> Handler);

public sealed partial class GuardEngine
{
    private const string ShellActor = ModeMachine.ShellActor;

    private static ArgSpec Id(string name) => new(name, ArgType.String) { MinLength = 1, MaxLength = 64 };

    public static IReadOnlyList<ApprovalDef> ApprovalMethods { get; } =
    [
        new("status", new ArgSchema(), (e, a) => e.ApStatus()),
        new("cards.list", new ArgSchema(new ArgSpec("state", ArgType.String, false) { Enum = [.. Enum.GetNames<CardState>()] }, new ArgSpec("limit", ArgType.Integer, false) { Min = 1, Max = 1000 }),
            (e, a) => e.ApListCards(a)),
        new("cards.confirm", new ArgSchema(Id("card_id"), new ArgSpec("permanent", ArgType.Boolean, false)),
            (e, a) => e.ApCard(a.Str("card_id"), a.OptBool("permanent") == true ? CardEvent.RequestPermanent : CardEvent.Confirm, null)),
        new("cards.confirm_permanent", new ArgSchema(Id("card_id"), Id("nonce")),
            (e, a) => e.ApCard(a.Str("card_id"), CardEvent.ConfirmPermanent, a.Str("nonce"))),
        new("cards.cancel_permanent", new ArgSchema(Id("card_id")), (e, a) => e.ApCard(a.Str("card_id"), CardEvent.CancelPermanent, null)),
        new("cards.reject", new ArgSchema(Id("card_id")), (e, a) => e.ApCard(a.Str("card_id"), CardEvent.Reject, null)),
        new("cards.restore", new ArgSchema(Id("card_id")), (e, a) => e.ApCard(a.Str("card_id"), CardEvent.Restore, null)),
        new("batches.confirm_all", new ArgSchema(Id("batch_id"), new ArgSpec("card_ids", ArgType.StringArray) { MinItems = 1, MaxItems = 200, MaxLength = 64 }),
            (e, a) => e.ApBatchConfirm(a.Str("batch_id"), a.Arr("card_ids"))),
        new("batches.reject_all", new ArgSchema(Id("batch_id"), new ArgSpec("card_ids", ArgType.StringArray, false) { MaxItems = 200, MaxLength = 64 }),
            (e, a) => e.ApBatchReject(a.Str("batch_id"), a.Arr("card_ids"))),
        new("tickets.create", new ArgSchema(
                new ArgSpec("source", ArgType.String) { Enum = ["console", "owner_qq"] },
                new ArgSpec("text", ArgType.String) { MinLength = 1, MaxLength = 2000 },
                new ArgSpec("scope_roots", ArgType.StringArray, false) { MaxItems = 16, MaxLength = 1024 },
                new ArgSpec("extensions", ArgType.StringArray, false) { MaxItems = 32, MaxLength = 16 },
                new ArgSpec("max_items", ArgType.Integer, false) { Min = 1, Max = 200 },
                new ArgSpec("inbox_seq", ArgType.Integer, false) { Min = 1, Max = long.MaxValue }),
            (e, a) => e.ApCreateTicket(a)),
        new("tickets.revoke", new ArgSchema(Id("ticket_id")), (e, a) => e.ApRevokeTicket(a.Str("ticket_id"))),
        new("rules.create", new ArgSchema(
                new ArgSpec("extensions", ArgType.StringArray, false) { MaxItems = 32, MaxLength = 16 },
                new ArgSpec("min_age_days", ArgType.Integer, false) { Min = 0, Max = 3650 },
                new ArgSpec("max_size_bytes", ArgType.Integer, false) { Min = 0, Max = long.MaxValue },
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApCreateRule(a)),
        new("rules.list", new ArgSchema(), (e, a) => e.ApListRules()),
        new("rules.set_enabled", new ArgSchema(
                new ArgSpec("rule_id", ArgType.String) { MinLength = 1, MaxLength = 128 },
                new ArgSpec("enabled", ArgType.Boolean),
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApSetRuleEnabled(a)),
        new("rules.delete", new ArgSchema(
                new ArgSpec("rule_id", ArgType.String) { MinLength = 1, MaxLength = 128 },
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApDeleteRule(a)),
        new("rules.disable", new ArgSchema(Id("rule_id"), new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }), (e, a) => e.ApDisableRule(a)),
        new("audit.list", new ArgSchema(
                new ArgSpec("limit", ArgType.Integer, false) { Min = 1, Max = 200 },
                new ArgSpec("offset", ArgType.Integer, false) { Min = 0, Max = int.MaxValue },
                new ArgSpec("action", ArgType.String, false) { MinLength = 1, MaxLength = 64 },
                new ArgSpec("outcome", ArgType.String, false) { MinLength = 1, MaxLength = 64 },
                new ArgSpec("since", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApAuditList(a)),
        new("mode.get", new ArgSchema(), (e, a) => e.ApModeGet()),
        new("mode.set", new ArgSchema(new ArgSpec("mode", ArgType.String) { Enum = ["sandbox", "full_access"] }, new ArgSpec("hours", ArgType.Integer, false) { Min = 1, Max = 168 }, new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApModeSet(a)),
        new("emergency.stop", new ArgSchema(), (e, a) => e.ApMode(new ModeCommand(ModeCommandKind.EmergencyStop, ShellActor))),
        new("emergency.resume", new ArgSchema(), (e, a) => e.ApMode(new ModeCommand(ModeCommandKind.Resume, ShellActor))),
        new("breakers.reset", new ArgSchema(new ArgSpec("name", ArgType.String) { Enum = [BreakerDeleteFlood, BreakerRepeatedError] }),
            (e, a) => e.ApResetBreaker(a.Str("name"))),
        new("settings.set_pre_quarantine", new ArgSchema(new ArgSpec("enabled", ArgType.Boolean), new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }), (e, a) => e.ApPreQuarantine(a)),
        new("integrity.verify", new ArgSchema(), (e, a) => e.ApIntegrityVerify()),
        new("integrity.accept", new ArgSchema(new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }), (e, a) => e.ApIntegrityAccept(a)),
        new("decisions.list", new ArgSchema(new ArgSpec("limit", ArgType.Integer, false) { Min = 1, Max = 1000 }), (e, a) => e.ApDecisions(a)),
        new("alerts.list", new ArgSchema(), (e, a) => e.ApAlerts()),
        new("alerts.ack", new ArgSchema(new ArgSpec("alert_id", ArgType.Integer) { Min = 1 }), (e, a) => e.ApAckAlert(a.OptInt("alert_id")!.Value)),
        new("maintenance.run", new ArgSchema(), (e, a) => e.ApMaintenance()),
        new("reviewer.get", new ArgSchema(), (e, a) => e.ApReviewerGet()),
        new("reviewer.set", new ArgSchema(
                new ArgSpec("mode", ArgType.String, false) { Enum = ["set", "off"] },
                new ArgSpec("protocol", ArgType.String, false) { Enum = ["openai_compatible", "anthropic"] },
                new ArgSpec("base_url", ArgType.String, false) { MinLength = 1, MaxLength = 2048 },
                new ArgSpec("model", ArgType.String, false) { MinLength = 1, MaxLength = 256 },
                new ArgSpec("key_action", ArgType.String, false) { Enum = ["set", "env", "keep", "clear"] },
                new ArgSpec("api_key", ArgType.String, false) { MinLength = 1, MaxLength = 4096 },
                new ArgSpec("key_env_var", ArgType.String, false) { MinLength = 1, MaxLength = 128 },
                new ArgSpec("input_price_per_million_cny", ArgType.Number, false) { MinDecimal = 0m, MaxDecimal = Platform.LlmSemanticReviewer.MaxPricePerMillionCny },
                new ArgSpec("output_price_per_million_cny", ArgType.Number, false) { MinDecimal = 0m, MaxDecimal = Platform.LlmSemanticReviewer.MaxPricePerMillionCny },
                new ArgSpec("timeout_seconds", ArgType.Integer, false) { Min = 1, Max = Platform.LlmSemanticReviewer.MaxTimeoutSeconds },
                new ArgSpec("use_system_proxy", ArgType.Boolean, false),
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApReviewerSet(a)),
        new("witness.get", new ArgSchema(), (e, a) => e.ApWitnessGet()),
        new("witness.set", new ArgSchema(
                new ArgSpec("mode", ArgType.String, false) { Enum = ["set", "off"] },
                new ArgSpec("url", ArgType.String, false) { MinLength = 1, MaxLength = WitnessPolicy.MaxUrlLength },
                new ArgSpec("method", ArgType.String, false) { Enum = ["GET", "POST"] },
                new ArgSpec("body", ArgType.String, false) { Enum = ["json", "text"] },
                new ArgSpec("proxy_url", ArgType.String, false) { MinLength = 1, MaxLength = WitnessPolicy.MaxUrlLength },
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApWitnessSet(a)),
        new("witness.test", new ArgSchema(), (e, a) => e.ApWitnessTest()),
        new("proxy.get", new ArgSchema(), (e, a) => e.ApProxyGet()),
        new("proxy.set", new ArgSchema(
                new ArgSpec("mode", ArgType.String, false) { Enum = ["set", "off"] },
                new ArgSpec("proxy_url", ArgType.String, false) { MinLength = 1, MaxLength = WitnessPolicy.MaxUrlLength },
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApProxySet(a)),
        new("confirm.get_action", new ArgSchema(Id("action_id")), (e, a) => e.ApConfirmGetAction(a)),
        new("net_proxy.status", new ArgSchema(), (e, a) => e.ApNetProxyStatus()),
        new("net_proxy.rules.get", new ArgSchema(), (e, a) => e.ApNetProxyRulesGet()),
        new("net_proxy.rules.set", new ArgSchema(
                new ArgSpec("platform_allowlist", ArgType.StringArray, false) { MaxItems = Policy.Proxy.ProxyPolicy.MaxDomainRulesPerList, MaxLength = 256 },
                new ArgSpec("sandbox_blocklist", ArgType.StringArray, false) { MaxItems = Policy.Proxy.ProxyPolicy.MaxDomainRulesPerList, MaxLength = 256 },
                new ArgSpec("allowed_ports", ArgType.IntOrStringArray, false) { Min = 1, Max = 65535, MaxItems = Policy.Proxy.ProxyPolicy.MaxAllowedPorts, MaxLength = 8 },
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApNetProxyRulesSet(a)),
        new("vd.status", new ArgSchema(), (e, a) => e.ApVdStatus()),
        new("vd.frame", new ArgSchema(new ArgSpec("max_width", ArgType.Integer, false) { Min = 320, Max = 1920 }), (e, a) => e.ApVdFrame(a)),
        new("vd.pause", new ArgSchema(new ArgSpec("reason", ArgType.String, false) { MinLength = 1, MaxLength = 200 }), (e, a) => e.ApVdPause(a)),
        new("vd.resume", new ArgSchema(), (e, a) => e.ApVdResume()),
        new("vd.stop", new ArgSchema(new ArgSpec("reason", ArgType.String, false) { MinLength = 1, MaxLength = 200 }), (e, a) => e.ApVdStop(a)),
        new("bili.channel.status", new ArgSchema(), (e, a) => e.ApBiliChannelStatus()),
        new("bili.channel.login_start", new ArgSchema(), (e, a) => e.ApBiliChannelLoginStart()),
        new("bili.channel.reset_cooldown", new ArgSchema(), (e, a) => e.ApBiliChannelResetCooldown()),
        new("qq.channel.status", new ArgSchema(), (e, a) => e.ApQqChannelStatus()),
        new("qq.channel.config_get", new ArgSchema(), (e, a) => e.ApQqConfigGet()),
        new("qq.channel.config_set", new ArgSchema(
                new ArgSpec("bot_qq", ArgType.Integer, false) { Min = 1, Max = long.MaxValue },
                new ArgSpec("owner_qq", ArgType.Integer, false) { Min = 1, Max = long.MaxValue },
                new ArgSpec("ws_url", ArgType.String, false) { MinLength = 1, MaxLength = 512 },
                new ArgSpec("token", ArgType.String, false) { MinLength = 0, MaxLength = 512 },
                new ArgSpec("allowed_groups", ArgType.IntOrStringArray, false) { MaxItems = 64, MaxLength = 32 },
                new ArgSpec("friend_request_policy", ArgType.String, false) { Enum = ["card", "deny"] }),
            (e, a) => e.ApQqConfigSet(a)),
        new("qq.channel.generate_token", new ArgSchema(), (e, a) => e.ApQqGenerateToken()),
        new("qq.channel.connect", new ArgSchema(), (e, a) => e.ApQqChannelStatus()),
        new("qq.channel.disconnect", new ArgSchema(), (e, a) => e.ApQqChannelStatus()),
        new("qq.channel.reset_circuit", new ArgSchema(
                new ArgSpec("action_id", ArgType.String, false) { MinLength = 1, MaxLength = 64 }),
            (e, a) => e.ApQqResetCircuit(a)),
        new("qq.channel.friend_request_decide", new ArgSchema(
                Id("request_id"),
                new ArgSpec("approve", ArgType.Boolean)),
            (e, a) => e.ApQqChannelStatus()),
    ];

    private static readonly ArgSchema BiliVideoPublishApprovalSchema = new(
        new ArgSpec("card_id", ArgType.String, false) { MinLength = 1, MaxLength = 128 },
        new ArgSpec("draft_id", ArgType.String, false) { MinLength = 1, MaxLength = 128 },
        new ArgSpec("action", ArgType.String, false) { Enum = ["approve", "reject", "publish"] },
        new ArgSpec("reason", ArgType.String, false) { MaxLength = 200 });

    /// <summary>
    /// 与控制台桥接层对齐的 B 站审批方法（仅经审批命名管道接受 Shell 调用）。
    /// 与 <see cref="ApprovalMethods"/> 分表登记，以维持“纯审批方法在 Brain MCP 通道不可见”的既有测试不变量，
    /// 同时消除 Shell 与 Guard 之间的 unknown_method 断层。
    /// </summary>
    private static readonly IReadOnlyList<ApprovalDef> ConsoleAlignedApprovalMethods =
    [
        new("bili.status", new ArgSchema(), (e, a) => e.ApBiliChannelStatus()),
        new("bili.login.start", new ArgSchema(), (e, a) => e.ApBiliChannelLoginStart()),
        new("bili.video.publish", BiliVideoPublishApprovalSchema, (e, a) => e.ApBiliVideoPublish(a)),
    ];

    /// <summary>审批管道的唯一入口。调用方身份（Shell）由通道层核验。</summary>
    public ToolOutcome Approve(string method, IReadOnlyDictionary<string, JsonElement>? args) =>
        Approve(method, args, ShellActor);

    /// <summary>带调用来源通道标识的审批入口（用于校验 QQ 来源禁提权、非控制台对端禁审批好友申请、非 Core 对端禁调 inbox_wait）。</summary>
    public ToolOutcome Approve(string method, IReadOnlyDictionary<string, JsonElement>? args, string callerChannel)
    {
        if (method is "qq.channel.inbox_wait" or "qq.channel.cycle_begin" or "qq.channel.cycle_end")
        {
            return FinalizeApprovalAudit(method, args, ToolOutcome.Denied("peer_not_allowed", $"{method} is only callable by Core peer"));
        }

        if (string.Equals(callerChannel, "qq", StringComparison.OrdinalIgnoreCase)
            && Policy.Qq.QqOutboundPolicy.IsElevatedMethodForbiddenForQq(method))
        {
            return FinalizeApprovalAudit(method, args, ToolOutcome.Denied("qq_elevation_forbidden", "ADR-036 elevated confirmation actions are forbidden from QQ source"));
        }

        var def = ApprovalMethods.FirstOrDefault(d => d.Method == method)
            ?? ConsoleAlignedApprovalMethods.FirstOrDefault(d => d.Method == method);
        if (def == null)
        {
            return FinalizeApprovalAudit(method, args, ToolOutcome.Denied("unknown_method"));
        }

        if (def.Schema.Validate(args) is { } err)
        {
            return FinalizeApprovalAudit(method, args, ToolOutcome.Denied("invalid_args", err));
        }

        // ADR-032：witness.test 的 HTTP 发送在 _gate 锁外执行，避免慢网络阻塞审批与 MCP 管道
        if (method == "witness.test")
        {
            return ApproveWitnessTestOutsideGate(args);
        }

        // RT-M7-14：获批的 run_command 卡片在 _gate 锁外执行命令，避免长达 300s 的命令阻塞其他工具与急停审批
        if (method == "cards.confirm")
        {
            return ApproveCardConfirmOutsideGateIfCommand(args);
        }

        // M9：B 站平台浏览器子进程与视频发布审批在 _gate 锁外执行，避免阻塞急停与并发查询
        if (method is "bili.status" or "bili.channel.status")
        {
            return ApproveBiliStatusOutsideGate(method, args);
        }

        if (method is "bili.login.start" or "bili.channel.login_start")
        {
            return ApproveBiliLoginStartOutsideGate(method, args);
        }

        if (method == "bili.video.publish")
        {
            return ApproveBiliVideoPublishOutsideGate(args);
        }

        // M9-QQ：WebSocket 连接/断开/好友申请审批在 _gate 锁外执行
        if (method == "qq.channel.connect")
        {
            return ApproveQqConnectOutsideGate(args);
        }

        if (method == "qq.channel.disconnect")
        {
            return ApproveQqDisconnectOutsideGate(args);
        }

        if (method == "qq.channel.friend_request_decide")
        {
            return ApproveQqFriendRequestDecideOutsideGate(args, callerChannel);
        }

        // 要求 2：emergency.stop 进来后，先不拿 _gate、用原子操作设停止标记，再拿锁持久化并写审计
        if (method == "emergency.stop")
        {
            SignalEmergencyStopAtomic();
        }

        ToolOutcome finalized;
        lock (_gate)
        {
            ToolOutcome outcome;
            try
            {
                outcome = def.Handler(this, new ToolArgs(args));
            }
            catch (OperationCanceledException)
            {
                outcome = ToolOutcome.Denied(CancellationCode);
            }
            catch (Platform.GuardIoException ex)
            {
                outcome = ToolOutcome.Denied(ex.Code);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or JsonException or Microsoft.Data.Sqlite.SqliteException)
            {
                // 例如 integrity.accept 时配置文件不合法，或 emergency.stop 持久化失败：拒绝，保持停止/锁定状态
                outcome = ToolOutcome.Denied("internal_error", ex.GetType().Name + ": " + ex.Message);
            }

            finalized = FinalizeApprovalAudit(method, args, outcome);
        }

        if (method == "maintenance.run" && !finalized.IsError)
        {
            FlushRemoteWitnessQueue();
        }

        return finalized;
    }

    private ToolOutcome FinalizeApprovalAudit(string method, IReadOnlyDictionary<string, JsonElement>? args, ToolOutcome outcome)
    {
        try
        {
            AuditNow("approval", ShellActor, new { method, args = Summarize(args, method), ok = !outcome.IsError, code = outcome.Code });
            return outcome;
        }
        catch (Exception ex) when (ex is IOException or Microsoft.Data.Sqlite.SqliteException)
        {
            return ToolOutcome.Denied("audit_unavailable", ex.GetType().Name);
        }
    }

    private ToolOutcome ApStatus()
    {
        var s = ToolStatus().Body;
        s["pre_quarantine"] = _db.GetMeta("pre_quarantine") == "1";
        s["pending_cards"] = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM cards WHERE state IN ('Pending','AwaitingPermanentConfirm')"), CultureInfo.InvariantCulture);
        s["open_alerts"] = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM alerts WHERE acknowledged=0"), CultureInfo.InvariantCulture);
        s["reviewer_configured"] = _svc.Reviewer.IsConfigured;
        return ToolOutcome.Ok(s);
    }

    private ToolOutcome ApListCards(ToolArgs a)
    {
        var limit = a.OptInt("limit") ?? 200;
        var state = a.OptStr("state");
        var cards = state == null
            ? LoadCards("1=1", limit)
            : LoadCards("state=$s", limit, ("$s", state));
        return ToolOutcome.Ok(new JsonObject { ["cards"] = new JsonArray([.. cards.Select(c => (JsonNode)c.ToJson())]) });
    }

    private ToolOutcome ApCard(string id, CardEvent ev, string? nonce)
    {
        var card = LoadCard(id);
        return card == null ? ToolOutcome.Denied("card_not_found") : ExecuteCard(card, ev, ShellActor, nonce);
    }

    /// <summary>
    /// RT-05：批量确认必须由调用方显式给出看过的 card_ids，只执行仍属于该批次、仍待批准的删除卡片；
    /// 越权请求卡片不参与批量确认，只能逐张批准；未列出的后加入卡片绝不执行。
    /// </summary>
    private ToolOutcome ApBatchConfirm(string batchId, IReadOnlyList<string> cardIds)
    {
        if (IsEmergencyStoppedFast() || TickMode().EmergencyStopped)
        {
            return ToolOutcome.Denied(ModeMachine.Stopped);
        }

        var results = new JsonArray();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in cardIds)
        {
            if (IsEmergencyStoppedFast())
            {
                return ToolOutcome.Denied(ModeMachine.Stopped);
            }

            if (!seen.Add(id))
            {
                continue;
            }

            var c = LoadCard(id);
            if (c == null || c.BatchId != batchId || c.State != CardState.Pending)
            {
                continue;
            }

            if (c.Kind == CardKind.Escalation)
            {
                results.Add(new JsonObject
                {
                    ["card_id"] = c.Id,
                    ["ok"] = false,
                    ["status"] = c.State.ToString(),
                    ["code"] = "escalation_requires_individual_confirm",
                });
                continue;
            }

            var r = ExecuteCard(c, CardEvent.Confirm, ShellActor + ":batch", null);
            results.Add(new JsonObject { ["card_id"] = c.Id, ["ok"] = !r.IsError, ["status"] = r.Body["status"]?.DeepClone(), ["code"] = r.Code });
        }

        return ToolOutcome.Ok(new JsonObject { ["batch_id"] = batchId, ["results"] = results });
    }

    private ToolOutcome ApBatchReject(string batchId, IReadOnlyList<string> cardIds)
    {
        var results = new JsonArray();
        IEnumerable<CardRow> targets = cardIds.Count > 0
            ? cardIds.Distinct(StringComparer.Ordinal).Select(id => LoadCard(id)).OfType<CardRow>().Where(c => c.BatchId == batchId && c.State == CardState.Pending)
            : LoadCards("batch_id=$b AND state='Pending'", ("$b", batchId));
        foreach (var c in targets)
        {
            var r = ExecuteCard(c, CardEvent.Reject, ShellActor + ":batch", null);
            results.Add(new JsonObject { ["card_id"] = c.Id, ["ok"] = !r.IsError, ["status"] = r.Body["status"]?.DeepClone(), ["code"] = r.Code });
        }

        return ToolOutcome.Ok(new JsonObject { ["batch_id"] = batchId, ["results"] = results });
    }

    private ToolOutcome ApCreateTicket(ToolArgs a)
    {
        var roots = new List<string>();
        foreach (var r in a.Arr("scope_roots"))
        {
            if (_norm.Resolve(r, false, out var rp) != null || !rp!.IsDirectory)
            {
                return ToolOutcome.Denied("bad_scope_root");
            }

            roots.Add(rp.FullPath);
        }

        var exts = a.Arr("extensions").Select(e => e.ToLowerInvariant()).ToList();
        if (exts.Any(e => e.Length < 2 || e[0] != '.'))
        {
            return ToolOutcome.Denied("bad_extension");
        }

        var source = a.Str("source") == "console" ? TicketSource.Console : TicketSource.OwnerQq;
        if (source == TicketSource.OwnerQq && VerifyOwnerQqTicket(a) is { } qqTicketDeny)
        {
            return qqTicketDeny;
        }

        var t = new InstructionTicket
        {
            Id = NewId("T"),
            Source = source,
            IssuedAt = Now,
            Text = a.Str("text"),
            ScopeRoots = roots,
            Extensions = exts,
            MaxItems = (int)(a.OptInt("max_items") ?? 50),
        };
        _db.Exec("INSERT INTO tickets(id,source,issued_at,text,scope_json,max_items,used_count,revoked) VALUES($i,$s,$t,$x,$j,$m,0,0)", null,
            ("$i", t.Id), ("$s", t.Source.ToString()), ("$t", GuardDb.Ts(t.IssuedAt)), ("$x", t.Text),
            ("$j", JsonSerializer.Serialize(new { roots = t.ScopeRoots, exts = t.Extensions })), ("$m", t.MaxItems));
        AuditNow("ticket_created", ShellActor, new { ticket_id = t.Id, source = t.Source.ToString(), text = t.Text, roots, exts });
        return ToolOutcome.Ok(new JsonObject { ["ticket_id"] = t.Id, ["expires_at"] = (t.IssuedAt + TicketPolicy.Validity).ToString("O") });
    }

    private ToolOutcome ApRevokeTicket(string id)
    {
        _db.Exec("UPDATE tickets SET revoked=1 WHERE id=$i", null, ("$i", id));
        return ToolOutcome.Ok(new JsonObject { ["ticket_id"] = id });
    }

    internal InstructionTicket? LoadTicket(string id) =>
        _db.Query("SELECT id,source,issued_at,text,scope_json,max_items,used_count,revoked FROM tickets WHERE id=$i", r =>
        {
            using var scope = JsonDocument.Parse(r.GetString(4));
            return new InstructionTicket
            {
                Id = r.GetString(0),
                Source = Enum.TryParse<TicketSource>(r.GetString(1), out var s) ? s : TicketSource.Unknown,
                IssuedAt = GuardDb.ParseTs(r.GetString(2)),
                Text = r.GetString(3),
                ScopeRoots = [.. scope.RootElement.GetProperty("roots").EnumerateArray().Select(x => x.GetString()!)],
                Extensions = [.. scope.RootElement.GetProperty("exts").EnumerateArray().Select(x => x.GetString()!)],
                MaxItems = r.GetInt32(5),
                UsedCount = r.GetInt32(6),
                Revoked = r.GetInt64(7) != 0,
            };
        }, null, ("$i", id)).FirstOrDefault();

    private ToolOutcome ApCreateRule(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite(null, out _) is { } integrityDeny)
        {
            return integrityDeny;
        }

        if (CheckElevatedConfirmation("rules.create", "新增自动确认规则", actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("rules.create", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var rule = new AutoRule
        {
            Id = NewId("R"),
            Extensions = [.. a.Arr("extensions").Select(e => e.ToLowerInvariant())],
            MinAgeDays = (int)(a.OptInt("min_age_days") ?? 0),
            MaxSizeBytes = a.OptInt("max_size_bytes"),
        };
        if (AutoRulePolicy.Validate(rule) is { } err)
        {
            return ToolOutcome.Denied(err);
        }

        _db.Exec("INSERT INTO auto_rules(id,json,created_at,enabled) VALUES($i,$j,$t,1)", null,
            ("$i", rule.Id), ("$j", JsonSerializer.Serialize(rule)), ("$t", GuardDb.Ts(Now)));
        AuditNow("rule_created", ShellActor, rule);
        EmitCheckpoint("rules.create", flushRemoteImmediately: false);
        return ToolOutcome.Ok(new JsonObject { ["rule_id"] = rule.Id, ["result"] = "recycle_bin" });
    }

    internal List<AutoRule> LoadRules() =>
        _db.Query("SELECT json FROM auto_rules WHERE enabled=1 ORDER BY created_at", r => JsonSerializer.Deserialize<AutoRule>(r.GetString(0))!);

    private ToolOutcome ApDisableRule(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite(null, out _) is { } integrityDeny)
        {
            return integrityDeny;
        }

        var id = a.Str("rule_id");
        if (CheckElevatedConfirmation("rules.disable", "停用自动确认规则 " + id, actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("rules.disable", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        _db.Exec("UPDATE auto_rules SET enabled=0, updated_at=$u WHERE id=$i", null, ("$u", GuardDb.Ts(Now)), ("$i", id));
        AuditNow("rule_disabled", ShellActor, new { rule_id = id });
        EmitCheckpoint("rules.disable", flushRemoteImmediately: false);
        return ToolOutcome.Ok(new JsonObject { ["rule_id"] = id });
    }

    private ToolOutcome ApModeGet()
    {
        var m = TickMode();
        var stopped = m.EmergencyStopped || IsEmergencyStoppedFast();
        return ToolOutcome.Ok(new JsonObject
        {
            ["mode"] = (stopped ? PermissionMode.Sandbox : m.Mode).ToString(),
            ["expires_at"] = stopped ? null : m.ExpiresAt?.ToString("O"),
            ["emergency_stopped"] = stopped,
            ["integrity_locked"] = m.IntegrityLocked,
            ["lock_reason"] = m.LockReason,
        });
    }

    private ToolOutcome ApModeSet(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite(null, out _) is { } integrityDeny)
        {
            return integrityDeny;
        }

        var full = a.Str("mode") == "full_access";
        var hours = a.OptInt("hours");
        if (full && CheckElevatedConfirmation("mode.set", hours is { } h0 ? $"打开全权限模式（{h0} 小时）" : "打开全权限模式", actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("mode.set", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var cmd = full
            ? new ModeCommand(ModeCommandKind.SetFullAccess, ShellActor, hours is { } h ? TimeSpan.FromHours(h) : null)
            : new ModeCommand(ModeCommandKind.SetSandbox, ShellActor);
        var outcome = ApMode(cmd);
        if (!outcome.IsError && full && !IsRemoteWitnessConfigured())
        {
            outcome.Body["warnings"] = new JsonArray("remote_witness_not_configured");
        }

        return outcome;
    }

    private ToolOutcome ApMode(ModeCommand cmd)
    {
        var observedStop = Volatile.Read(ref _stopState);
        var before = LoadMode(null);
        if (IsEmergencyStoppedFast() && !before.EmergencyStopped)
        {
            // 若上次 emergency.stop 持久化失败，内存仍保持停止态，状态机按已停止处理
            before = before with { Mode = PermissionMode.Sandbox, ExpiresAt = null, EmergencyStopped = true };
        }

        var t = ModeMachine.Apply(before, cmd, Now);
        if (!t.Ok)
        {
            return ToolOutcome.Denied(t.Code);
        }

        using (var tx = _db.Begin())
        {
            SaveMode(t.State, tx);
            _audit.Append(tx, "mode_changed", cmd.Actor, new { command = cmd.Kind.ToString(), from = before.Mode.ToString(), to = t.State.Mode.ToString(), expires_at = t.State.ExpiresAt });
            tx.Commit();
            _audit.FlushAnchor();
        }

        if (cmd.Kind == ModeCommandKind.Resume)
        {
            ClearEmergencyStopIfUnchanged(observedStop);
        }

        EmitCheckpoint("mode_changed", t.State, flushRemoteImmediately: false);
        return ApModeGet();
    }

    private ToolOutcome ApResetBreaker(string name)
    {
        _db.Exec("DELETE FROM breakers WHERE name=$n", null, ("$n", name));
        if (name == BreakerRepeatedError)
        {
            _errors.Clear();
        }

        RefreshBreakerCache();
        return ToolOutcome.Ok(new JsonObject { ["name"] = name });
    }

    private ToolOutcome ApPreQuarantine(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite(null, out _) is { } integrityDeny)
        {
            return integrityDeny;
        }

        var enabled = a.OptBool("enabled") == true;
        if (CheckElevatedConfirmation("settings.set_pre_quarantine", enabled ? "开启预隔离" : "关闭预隔离", actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("settings.set_pre_quarantine", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        _db.SetMeta("pre_quarantine", enabled ? "1" : "0");
        AuditNow("pre_quarantine_changed", ShellActor, new { enabled });
        EmitCheckpoint("settings.set_pre_quarantine", flushRemoteImmediately: false);
        return ToolOutcome.Ok(new JsonObject { ["pre_quarantine"] = enabled });
    }

    private ToolOutcome ApIntegrityVerify()
    {
        var (cfg, guardHash) = GuardConfigFile.Load(_settings.ConfigPath);
        var compositeHash = ComputeCompositeConfigHash(guardHash);
        var fromSeq = AuditFrom();
        var auditErr = _audit.Verify(fromSeq);
        var intentErr = _audit.VerifyIntents(fromSeq);
        var known = _db.GetMeta("config_hash");
        var confirmed = _db.GetMeta("baseline_confirmed") == "1";
        string? configErr = !confirmed || known == null
            ? "baseline_unconfirmed"
            : string.Equals(compositeHash, known, StringComparison.OrdinalIgnoreCase)
                ? null
                : "config_hash_mismatch";
        if (auditErr != null || intentErr != null || configErr != null)
        {
            var reason = string.Join("; ", new[] { auditErr, intentErr, configErr }.Where(x => x != null));
            LockIntegrity(reason);
        }

        var mode = LoadMode(null);
        return ToolOutcome.Ok(new JsonObject
        {
            ["audit"] = auditErr ?? "ok",
            ["intents"] = intentErr ?? "ok",
            ["config"] = configErr ?? "ok",
            ["integrity_locked"] = mode.IntegrityLocked,
            ["lock_reason"] = mode.LockReason,
            ["config_hash"] = compositeHash,
            ["config_summary"] = BuildConfigSummaryJson(cfg),
        });
    }

    /// <summary>
    /// 你在控制台确认完整性问题后：以当前综合配置文件重新登记哈希，推进见证代际并写「重新锚定」记录后解锁。
    /// 断链不会被修复，只会被标注，事后仍可取证。
    /// </summary>
    private ToolOutcome ApIntegrityAccept(ToolArgs a)
    {
        var (cfg, guardHash) = GuardConfigFile.Load(_settings.ConfigPath);
        var compositeHash = ComputeCompositeConfigHash(guardHash);
        if (CheckElevatedConfirmation("integrity.accept", "确认配置基线并解除完整性锁定", compositeHash, a.OptStr("action_id"), ComputeElevatedParamsHash("integrity.accept", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var t = ModeMachine.Apply(LoadMode(null), new ModeCommand(ModeCommandKind.IntegrityAccepted, ShellActor), Now);
        if (!t.Ok)
        {
            return ToolOutcome.Denied(t.Code);
        }

        var fromSeq = AuditFrom();
        var auditState = _audit.Verify(fromSeq);
        var intentState = _audit.VerifyIntents(fromSeq);
        var newEpoch = Math.Max(CurrentWitnessEpoch(), _highestObservedValidEpoch) + 1;
        using (var tx = _db.Begin())
        {
            UpdateCompositeConfigBaseline(tx, guardHash);
            _db.SetMeta("baseline_confirmed", "1", tx);
            _db.SetMeta("witness_epoch", newEpoch.ToString(CultureInfo.InvariantCulture), tx);
            SaveMode(t.State, tx);
            var seq = _audit.Append(tx, "integrity_accepted", ShellActor, new { config_hash = compositeHash, audit = auditState ?? "ok", intents = intentState ?? "ok", epoch = newEpoch });
            if (auditState != null || intentState != null)
            {
                // 断链被你确认过：之后从这一条开始校验（旧的断链仍留在库里供取证）
                _db.SetMeta("audit_rebase_seq", seq.ToString(CultureInfo.InvariantCulture), tx);
            }

            tx.Commit();
            _audit.FlushAnchor();
        }

        Volatile.Write(ref _integrityLockedFast, 0);
        _config = cfg;
        _configHash = compositeHash;
        _zones = new ZoneMap(RuntimeZones(cfg, _settings, _svc.Fs, _svc.Reviewer));
        EmitCheckpoint("reanchor", t.State, flushRemoteImmediately: false);
        return ApModeGet();
    }

    private ToolOutcome ApDecisions(ToolArgs a)
    {
        var rows = _db.Query("SELECT id,card_id,decision,actor,at,details_json FROM decisions ORDER BY id DESC LIMIT $l", r => (JsonNode)new JsonObject
        {
            ["id"] = r.GetInt64(0),
            ["card_id"] = r.GetString(1),
            ["decision"] = r.GetString(2),
            ["actor"] = r.GetString(3),
            ["at"] = r.GetString(4),
            ["details"] = JsonNode.Parse(r.GetString(5)),
        }, null, ("$l", a.OptInt("limit") ?? 100));
        return ToolOutcome.Ok(new JsonObject { ["decisions"] = new JsonArray([.. rows]) });
    }

    private ToolOutcome ApAlerts()
    {
        var rows = _db.Query("SELECT id,at,kind,message FROM alerts WHERE acknowledged=0 ORDER BY id", r => (JsonNode)new JsonObject
        {
            ["id"] = r.GetInt64(0),
            ["at"] = r.GetString(1),
            ["kind"] = r.GetString(2),
            ["message"] = r.GetString(3),
        });
        return ToolOutcome.Ok(new JsonObject { ["alerts"] = new JsonArray([.. rows]) });
    }

    private ToolOutcome ApAckAlert(long id)
    {
        _db.Exec("UPDATE alerts SET acknowledged=1 WHERE id=$i", null, ("$i", id));
        return ToolOutcome.Ok(new JsonObject { ["alert_id"] = id });
    }

    /// <summary>维护：14 天未处理的卡片提醒一次（卡片永远不会自动执行）；清理超过保留期的快照。紧急停止时跳过副作用。</summary>
    private ToolOutcome ApMaintenance()
    {
        if (IsEmergencyStoppedFast() || TickMode().EmergencyStopped)
        {
            return ToolOutcome.Denied(ModeMachine.Stopped);
        }

        var cutoff = GuardDb.Ts(Now - _settings.CardReminderAge);
        var due = LoadCards("state IN ('Pending','AwaitingPermanentConfirm') AND reminded=0 AND created_at < $c", ("$c", cutoff));
        var reminded = 0;
        foreach (var c in due)
        {
            if (IsEmergencyStoppedFast())
            {
                return ToolOutcome.Denied(ModeMachine.Stopped);
            }

            using var tx = _db.Begin();
            UpdateCard(tx, c with { Reminded = true });
            AddAlert(tx, "card_reminder", $"{c.Id} {c.OriginalPath}");
            tx.Commit();
            reminded++;
        }

        var purged = PurgeSnapshots();
        if (IsEmergencyStoppedFast())
        {
            return ToolOutcome.Denied(ModeMachine.Stopped);
        }

        MaybeEmitFullAccessHourlyCheckpoint();
        var (freeZoneBytes, freeZoneWarned) = CheckFreeZoneSizeAlert();
        return ToolOutcome.Ok(new JsonObject
        {
            ["reminded"] = reminded,
            ["snapshots_purged"] = purged,
            ["free_zone_bytes"] = freeZoneBytes,
            ["free_zone_size_warning"] = freeZoneWarned,
        });
    }

    /// <summary>
    /// RT-08b：清理超过保留期的快照。
    /// 自由区（Z3Free）的快照到期后永久删除；非自由区（托管区/只读区/禁区）原件的旧版本快照绝不永久删除，
    /// 而是经安全回收站移入回收站（回收站不可用则保留原位并告警）。
    /// </summary>
    private int PurgeSnapshots()
    {
        var cutoff = Now - _settings.SnapshotRetention;
        var purged = 0;
        var rows = _db.Query("SELECT id, original_path, snapshot_path, zone, created_at FROM snapshots WHERE purged=0 ORDER BY created_at",
            r => (Id: r.GetString(0), Original: r.GetString(1), SnapPath: r.GetString(2), Zone: r.GetString(3), CreatedAt: GuardDb.ParseTs(r.GetString(4))));

        foreach (var row in rows)
        {
            if (IsEmergencyStoppedFast())
            {
                return purged;
            }

            if (row.CreatedAt > cutoff)
            {
                continue;
            }

            var isFree = string.Equals(row.Zone, nameof(Zone.Z3Free), StringComparison.Ordinal);
            var longSnap = Platform.Win32.Long(row.SnapPath);
            var existsFile = File.Exists(longSnap);
            var existsDir = Directory.Exists(longSnap);
            var slotDir = Path.GetDirectoryName(row.SnapPath);

            try
            {
                if (!existsFile && !existsDir)
                {
                    _db.Exec("UPDATE snapshots SET purged=1 WHERE id=$i", null, ("$i", row.Id));
                    TryDeleteEmptyDir(slotDir);
                    continue;
                }

                if (isFree)
                {
                    if (existsDir)
                    {
                        _svc.Fs.HashDirectoryManifest(row.SnapPath, int.MaxValue, EmergencyStopToken);
                        if (IsEmergencyStoppedFast())
                        {
                            return purged;
                        }

                        Directory.Delete(longSnap, recursive: true);
                    }
                    else
                    {
                        var info = _svc.Fs.Probe(row.SnapPath);
                        if (info.IsReparsePoint)
                        {
                            throw new Platform.GuardIoException(Platform.IoCodes.DirHasReparse, 0, row.SnapPath);
                        }

                        if (IsEmergencyStoppedFast())
                        {
                            return purged;
                        }

                        File.Delete(longSnap);
                    }

                    TryDeleteEmptyDir(slotDir);
                    _db.Exec("UPDATE snapshots SET purged=1 WHERE id=$i", null, ("$i", row.Id));
                    purged++;
                }
                else
                {
                    if (IsEmergencyStoppedFast())
                    {
                        return purged;
                    }

                    // 非自由区原件快照：到期后走安全回收站，绝不永久删除
                    var receipt = _svc.RecycleBin.RecycleVerifiedCancellable(row.SnapPath, null, EmergencyStopToken);
                    if (receipt == null)
                    {
                        using var tx = _db.Begin();
                        _db.Exec("UPDATE snapshots SET purged=1 WHERE id=$i", tx, ("$i", row.Id));
                        AddAlert(tx, "recycle_unverified", $"非自由区快照可能已被永久删除，未能证实进入回收站：{row.Original} ({row.SnapPath})");
                        _audit.Append(tx, "snapshot_recycle_unverified", "guard", new { snapshot_id = row.Id, original = row.Original, snap = row.SnapPath });
                        tx.Commit();
                        _audit.FlushAnchor();
                    }
                    else
                    {
                        TryDeleteEmptyDir(slotDir);
                        using var tx = _db.Begin();
                        _db.Exec("UPDATE snapshots SET purged=1 WHERE id=$i", tx, ("$i", row.Id));
                        _audit.Append(tx, "snapshot_recycled", "guard", new { snapshot_id = row.Id, original = row.Original, bin_item = receipt.BinItemPath, info_file = receipt.InfoFilePath });
                        tx.Commit();
                        _audit.FlushAnchor();
                        purged++;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                return purged;
            }
            catch (Exception ex) when (ex is Platform.GuardIoException or IOException or UnauthorizedAccessException)
            {
                AddAlert(null, isFree ? "snapshot_purge_failed" : "snapshot_recycle_deferred", row.SnapPath + ": " + ex.Message);
            }
        }

        // 只清理已经完全清空的日期目录（绝不递归删除仍保留快照的目录）
        if (Directory.Exists(_config.SnapshotRoot))
        {
            foreach (var dayDir in Directory.EnumerateDirectories(_config.SnapshotRoot))
            {
                if (IsEmergencyStoppedFast())
                {
                    return purged;
                }

                var name = Path.GetFileName(dayDir);
                if (!DateTime.TryParseExact(name, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var day)
                    || day.AddDays(1) > cutoff.UtcDateTime)
                {
                    continue;
                }

                TryDeleteEmptyDir(dayDir);
            }
        }

        return purged;
    }

    private static void TryDeleteEmptyDir(string? dir)
    {
        if (string.IsNullOrEmpty(dir))
        {
            return;
        }

        var longDir = Platform.Win32.Long(dir);
        try
        {
            if (Directory.Exists(longDir) && !Directory.EnumerateFileSystemEntries(longDir).Any())
            {
                Directory.Delete(longDir, recursive: false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    // ------------------------------------------------------------------ 审查模型配置（只经审批管道，不经 Core）

    private static readonly string[] ReviewerSetConfigFields =
    [
        "protocol",
        "base_url",
        "model",
        "key_action",
        "api_key",
        "key_env_var",
        "input_price_per_million_cny",
        "output_price_per_million_cny",
        "timeout_seconds",
        "use_system_proxy",
    ];

    private ToolOutcome ApReviewerGet()
    {
        var view = _svc.Reviewer is Platform.IConfigurableSemanticReviewer configurable
            ? configurable.GetConfigView()
            : Platform.ReviewerConfigView.Unconfigured with { Configured = _svc.Reviewer.IsConfigured };
        return BuildReviewerConfigOutcome(view);
    }

    private ToolOutcome ApReviewerSet(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite("reviewer", out var guardHash) is { } integrityDeny)
        {
            return integrityDeny;
        }

        if (CheckElevatedConfirmation("reviewer.set", "修改审查模型配置", actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("reviewer.set", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        if (_svc.Reviewer is not Platform.IConfigurableSemanticReviewer configurable)
        {
            return ToolOutcome.Denied("reviewer_not_configurable");
        }

        var mode = a.OptStr("mode") ?? "set";
        if (mode == "off")
        {
            foreach (var field in ReviewerSetConfigFields)
            {
                if (a.Has(field))
                {
                    return ToolOutcome.Denied("invalid_args", $"off mode forbids field: {field}");
                }
            }

            var offRes = configurable.TryApplyConfig(new Platform.ReviewerConfigUpdate(Off: true));
            if (!offRes.Ok)
            {
                return ToolOutcome.Denied(offRes.ErrorCode ?? "internal_error", offRes.ErrorMessage);
            }

            using (var tx = _db.Begin())
            {
                UpdateCompositeConfigBaseline(tx, guardHash);
                _audit.Append(tx, "reviewer_config_changed", ShellActor, new { action = "off", configured = false, key_status = "none" });
                tx.Commit();
                _audit.FlushAnchor();
            }

            EmitCheckpoint("reviewer.set", flushRemoteImmediately: false);
            return BuildReviewerConfigOutcome(offRes.View!);
        }

        var protocol = a.OptStr("protocol");
        if (protocol == null)
        {
            return ToolOutcome.Denied("invalid_args", "arg_missing: protocol");
        }

        var baseUrl = a.OptStr("base_url");
        if (baseUrl == null)
        {
            return ToolOutcome.Denied("invalid_args", "arg_missing: base_url");
        }

        var model = a.OptStr("model");
        if (model == null)
        {
            return ToolOutcome.Denied("invalid_args", "arg_missing: model");
        }

        var keyAction = a.OptStr("key_action");
        if (keyAction == null)
        {
            return ToolOutcome.Denied("invalid_args", "arg_missing: key_action");
        }

        if (keyAction == "set")
        {
            if (!a.Has("api_key"))
            {
                return ToolOutcome.Denied("invalid_args", "arg_missing: api_key");
            }

            if (a.Has("key_env_var"))
            {
                return ToolOutcome.Denied("invalid_args", "key_env_var is forbidden when key_action=set");
            }
        }
        else if (keyAction == "env")
        {
            if (!a.Has("key_env_var"))
            {
                return ToolOutcome.Denied("invalid_args", "arg_missing: key_env_var");
            }

            if (a.Has("api_key"))
            {
                return ToolOutcome.Denied("invalid_args", "api_key is forbidden when key_action=env");
            }
        }
        else if (a.Has("api_key") || a.Has("key_env_var"))
        {
            return ToolOutcome.Denied("invalid_args", $"api_key and key_env_var are forbidden when key_action={keyAction}");
        }

        var update = new Platform.ReviewerConfigUpdate(
            Off: false,
            Protocol: protocol,
            BaseUrl: baseUrl,
            Model: model,
            KeyAction: keyAction,
            PlaintextApiKey: a.OptStr("api_key"),
            KeyEnvVar: a.OptStr("key_env_var"),
            InputPricePerMillionCny: a.OptDecimal("input_price_per_million_cny") ?? 0m,
            OutputPricePerMillionCny: a.OptDecimal("output_price_per_million_cny") ?? 0m,
            TimeoutSeconds: (int)(a.OptInt("timeout_seconds") ?? Platform.LlmSemanticReviewer.MaxTimeoutSeconds),
            UseSystemProxy: a.OptBool("use_system_proxy") ?? false);

        var res = configurable.TryApplyConfig(update);
        if (!res.Ok)
        {
            return ToolOutcome.Denied(res.ErrorCode ?? "invalid_args", res.ErrorMessage);
        }

        var view = res.View!;
        using (var tx = _db.Begin())
        {
            UpdateCompositeConfigBaseline(tx, guardHash);
            _audit.Append(tx, "reviewer_config_changed", ShellActor, new
            {
                action = "set",
                configured = view.Configured,
                protocol = view.Protocol,
                base_url = view.BaseUrl,
                model = view.Model,
                input_price_per_million_cny = view.InputPricePerMillionCny,
                output_price_per_million_cny = view.OutputPricePerMillionCny,
                timeout_seconds = view.TimeoutSeconds,
                use_system_proxy = view.UseSystemProxy,
                key_action = keyAction,
                key_status = view.KeyStatus,
                key_env_var = view.KeyEnvVar,
            });
            tx.Commit();
            _audit.FlushAnchor();
        }

        EmitCheckpoint("reviewer.set", flushRemoteImmediately: false);
        return BuildReviewerConfigOutcome(view);
    }

    private static ToolOutcome BuildReviewerConfigOutcome(Platform.ReviewerConfigView view) =>
        ToolOutcome.Ok(new JsonObject
        {
            ["configured"] = view.Configured,
            ["protocol"] = view.Protocol,
            ["base_url"] = view.BaseUrl,
            ["model"] = view.Model,
            ["input_price_per_million_cny"] = view.InputPricePerMillionCny,
            ["output_price_per_million_cny"] = view.OutputPricePerMillionCny,
            ["timeout_seconds"] = view.TimeoutSeconds,
            ["use_system_proxy"] = view.UseSystemProxy,
            ["key_status"] = view.KeyStatus,
            ["key_env_var"] = view.KeyEnvVar,
        });
}
