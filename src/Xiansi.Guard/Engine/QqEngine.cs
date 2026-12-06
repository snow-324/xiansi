using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Bilibili;
using Xiansi.Guard.Policy.Qq;
using Xiansi.Guard.Qq;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    public const string QqOriginFriendRequest = "qq:friend_request";

    private QqConfigStore _qqConfig = null!;
    private QqInbox _qqInbox = null!;
    private QqConnection _qqConnection = null!;
    private QqHistoryCatchup _qqCatchup = null!;
    private QqFriendRequestStore _qqFriendRequests = null!;
    private QqSender _qqSender = null!;

    public QqConfigStore QqConfig => _qqConfig;
    public QqInbox QqInboxStore => _qqInbox;
    public QqConnection QqConn => _qqConnection;
    public QqHistoryCatchup QqCatchup => _qqCatchup;
    public QqFriendRequestStore QqFriendRequests => _qqFriendRequests;
    public QqSender QqOutboundSender => _qqSender;

    private void InitQqComponents()
    {
        var configDir = Path.GetDirectoryName(Path.GetFullPath(_settings.ConfigPath))!;
        var qqConfigPath = Path.Combine(configDir, QqConfigStore.DefaultFileName);
        _qqConfig = new QqConfigStore(qqConfigPath, _svc.Dpapi);
        _qqInbox = new QqInbox(_db, _svc.Clock);
        _qqFriendRequests = new QqFriendRequestStore(_db, _svc.Clock);
        _qqConnection = new QqConnection(_qqConfig, _svc.Clock);
        _qqCatchup = new QqHistoryCatchup(_qqConnection, _qqInbox);
        _qqSender = new QqSender(_qqConnection, _svc.Clock);

        _qqConnection.FrameReceived += OnQqInboundFrame;
        _qqConnection.IdentityMismatch += (expected, actual) =>
        {
            AuditNow("qq_identity_mismatch", "guard", new { expected_bot_qq = expected, actual_user_id = actual, severity = "high" });
        };
        _qqConnection.Disconnected += reason =>
        {
            if (!_disposed)
            {
                AuditNow("qq_disconnected", "guard", new { reason = _qqConfig.RedactToken(reason) });
            }
        };
        _qqSender.CircuitTripped += reason =>
        {
            if (!_disposed)
            {
                AuditNow("qq_circuit_tripped", "guard", new { reason });
            }
        };
    }

    private void OnQqEmergencyStop()
    {
        try { _qqSender?.EmergencyStop(); } catch { }
        try { _qqConnection?.EmergencyDisconnect(); } catch { }
    }

    private void DisposeQqComponents()
    {
        try { _qqSender?.Dispose(); } catch { }
        try { _qqConnection?.Dispose(); } catch { }
    }

    internal ToolOutcome ToolQqStub() => ToolOutcome.Denied(ActionMatrix.NotImplemented);

    // ------------------------------------------------------------------ 入站帧处理

    private void OnQqInboundFrame(byte[] frameBytes)
    {
        if (IsEmergencyStoppedFast() || _disposed)
        {
            return;
        }

        var cfg = _qqConfig.GetSnapshot();
        var decision = QqInboundPolicy.EvaluateFrame(frameBytes, cfg.BotQq, cfg.OwnerQq, cfg.AllowedGroupSet, _qqInbox.IsDuplicate);

        switch (decision.Kind)
        {
            case QqInboundKind.Message when decision.Message != null:
                _qqInbox.Append(decision.Message, offline: false);
                break;

            case QqInboundKind.FriendRequest when decision.FriendRequest != null:
                HandleQqFriendRequest(decision.FriendRequest, cfg);
                break;

            case QqInboundKind.OfflineSignal:
                _qqSender.TripCircuit(decision.Code);
                break;

            case QqInboundKind.Drop:
                if (decision.Code is "self_id_mismatch" or "frame_too_large")
                {
                    AuditNow("qq_inbound_dropped", "guard", new { code = decision.Code });
                }

                break;
        }
    }

    private void HandleQqFriendRequest(QqInboundFriendRequest req, QqConfigSnapshot cfg)
    {
        var reqId = NewId("QFR");
        if (string.Equals(cfg.FriendRequestPolicy, "deny", StringComparison.Ordinal))
        {
            _qqFriendRequests.Add(reqId, req, cardId: null, initialState: "auto_denied");
            AuditNow("qq_friend_request", "guard", new { request_id = reqId, user_id = req.UserId, policy = "deny", decision = "auto_denied" });
            _ = Task.Run(async () =>
            {
                try
                {
                    await _qqConnection.CallActionAsync("set_friend_add_request", new JsonObject
                    {
                        ["flag"] = req.Flag,
                        ["approve"] = false,
                    }).ConfigureAwait(false);
                }
                catch
                {
                }
            });
            return;
        }

        // 默认 policy="card"：生成主人审批卡片（验证消息打污点，只作展示，不执行任何指令）
        var cardId = NewId("C");
        var now = Now;
        var payload = new JsonObject
        {
            ["request_id"] = reqId,
            ["user_id"] = req.UserId,
            ["nickname"] = req.Nickname,
            ["comment"] = req.Comment,
            ["comment_tainted"] = true,
            ["summary"] = new JsonObject
            {
                ["tool"] = "qq_friend_request",
                ["user_id"] = req.UserId,
                ["nickname"] = req.Nickname,
                ["comment"] = req.Comment,
                ["tainted"] = true,
            },
        };

        var card = new CardRow
        {
            Id = cardId,
            Kind = CardKind.Escalation,
            Payload = payload.ToJsonString(RelaxedJsonOptions),
            State = CardState.Pending,
            Action = CardAction.None,
            OriginalPath = $"qq://friend_request/{req.UserId}",
            CurrentPath = $"qq://friend_request/{req.UserId}",
            Location = CardLocation.InPlace,
            IsDir = false,
            Reason = $"QQ 好友申请（{req.UserId} / {req.Nickname}）：{req.Comment}",
            Zone = Zone.Z0Forbidden,
            Ext = string.Empty,
            Fp = new Fingerprint(0, "0", 0, 0, string.Empty),
            CreatedAt = now,
            Origin = QqOriginFriendRequest,
        };

        lock (_gate)
        {
            using var tx = _db.Begin();
            InsertCardRow(tx, card);
            _audit.Append(tx, "qq_friend_request_card_created", "guard", new { request_id = reqId, card_id = cardId, user_id = req.UserId });
            tx.Commit();
            _audit.FlushAnchor();
        }

        _qqFriendRequests.Add(reqId, req, cardId, initialState: "pending");
    }

    /// <summary>扫描并自动拒绝超过 72 小时未处理的好友申请。</summary>
    public async Task<int> ProcessExpiredQqFriendRequestsAsync(CancellationToken ct = default)
    {
        var expired = _qqFriendRequests.ListExpiredPending(Now);
        var count = 0;
        foreach (var req in expired)
        {
            if (IsEmergencyStoppedFast() || ct.IsCancellationRequested)
            {
                break;
            }

            if (_qqConnection.State == QqConnectionState.Connected)
            {
                await _qqConnection.CallActionAsync("set_friend_add_request", new JsonObject
                {
                    ["flag"] = req.Flag,
                    ["approve"] = false,
                }, ct).ConfigureAwait(false);
            }

            _qqFriendRequests.MarkDecided(req.RequestId, "expired_rejected");
            UpdateQqFriendCardState(req.CardId, CardState.Rejected, "expired_72h");
            AuditNow("qq_friend_request_expired", "guard", new { request_id = req.RequestId, user_id = req.UserId, decision = "rejected_timeout_72h" });
            count++;
        }

        return count;
    }

    private void UpdateQqFriendCardState(string? cardId, CardState targetState, string note)
    {
        if (string.IsNullOrEmpty(cardId))
        {
            return;
        }

        lock (_gate)
        {
            var card = LoadCard(cardId);
            if (card == null || card.State != CardState.Pending)
            {
                return;
            }

            using var tx = _db.Begin();
            UpdateCard(tx, card with { State = targetState, Note = note });
            tx.Commit();
        }
    }

    // ------------------------------------------------------------------ 大脑 / Core 工具（两段式，不因打游戏拦截）

    private ToolOutcome CallQqToolTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? rawArgs, CallerContext ctx)
    {
        var a = new ToolArgs(rawArgs);

        // 1. qq.channel.inbox_wait 仅允许 Core 对端（ADR-022 MCP 通道）调用，非 Core 对端一律拒绝
        if (def.Name == "qq.channel.inbox_wait")
        {
            if (ctx.Channel is not ("mcp" or "core" or "test"))
            {
                return FinalizeEarlyDenial(def.Name, rawArgs, ctx, ToolOutcome.Denied("peer_not_allowed", "qq.channel.inbox_wait is only callable by Core peer"));
            }

            CancellationToken stopToken;
            lock (_gate)
            {
                var mode = TickMode();
                var block = IsEmergencyStoppedFast() ? ModeMachine.Stopped : ModeMachine.BlockReason(mode);
                if (block != null)
                {
                    return FinalizeToolUnderGate(def.Name, rawArgs, ctx, ToolOutcome.Denied(block));
                }

                stopToken = EmergencyStopToken;
            }

            var afterSeq = a.OptInt("after_seq") ?? 0;
            var timeoutMs = (int)(a.OptInt("timeout_ms") ?? 25_000);
            try
            {
                var (items, nextSeq) = _qqInbox.WaitAsync(afterSeq, timeoutMs, stopToken).GetAwaiter().GetResult();
                var arr = new JsonArray([.. items.Select(i => (JsonNode)i.ToJson())]);
                var outcome = ToolOutcome.Ok(new JsonObject
                {
                    ["items"] = arr,
                    ["next_seq"] = nextSeq,
                });
                return FinalizeToolAuditOnly(def.Name, rawArgs, ctx, outcome);
            }
            catch (OperationCanceledException)
            {
                return FinalizeToolAuditOnly(def.Name, rawArgs, ctx, ToolOutcome.Denied(CancellationCode));
            }
        }

        // 2. qq_recent_messages / qq_send_private / qq_send_group：持锁检查急停与完整性锁（不拦截打游戏）
        CancellationToken toolStopToken;
        lock (_gate)
        {
            var mode = TickMode();
            var block = IsEmergencyStoppedFast() ? ModeMachine.Stopped : ModeMachine.BlockReason(mode);
            if (block != null)
            {
                return FinalizeToolUnderGate(def.Name, rawArgs, ctx, ToolOutcome.Denied(block));
            }

            toolStopToken = EmergencyStopToken;
        }

        ToolOutcome result = def.Name switch
        {
            "qq_recent_messages" => ExecuteQqRecentMessages(a),
            "qq_send_private" => ExecuteQqSend(isGroup: false, a, toolStopToken),
            "qq_send_group" => ExecuteQqSend(isGroup: true, a, toolStopToken),
            _ => ToolOutcome.Denied("unknown_tool"),
        };

        lock (_gate)
        {
            return FinalizeToolUnderGate(def.Name, rawArgs, ctx, result);
        }
    }

    private ToolOutcome ExecuteQqRecentMessages(ToolArgs a)
    {
        var sessionKey = a.Str("session_key");
        var limit = (int)(a.OptInt("limit") ?? 30);
        var items = _qqInbox.GetRecentBySession(sessionKey, limit);
        var arr = new JsonArray([.. items.Select(i => (JsonNode)i.ToJson())]);
        return ToolOutcome.Ok(new JsonObject
        {
            ["session_key"] = sessionKey,
            ["tainted"] = true,
            ["items"] = arr,
        });
    }

    private ToolOutcome ExecuteQqSend(bool isGroup, ToolArgs a, CancellationToken ct)
    {
        var cfg = _qqConfig.GetSnapshot();
        var targetId = isGroup ? a.OptInt("group_id")!.Value : a.OptInt("user_id")!.Value;
        var targetLabel = (isGroup ? "group:" : "private:") + targetId.ToString(CultureInfo.InvariantCulture);

        // 1. 熔断快速检查
        if (_qqSender.CircuitOpen)
        {
            AuditQqOutbound(targetLabel, 0, 0, "denied", "circuit_open");
            return ToolOutcome.Denied("circuit_open", _qqSender.CircuitReason);
        }

        // 2. 目标权限核对（用 Guard 收件箱核对唤醒批次，不轻信 Core 的声明）
        var wakeBatchId = a.OptStr("wake_batch_id");
        var (hasTargetPrivate, hasOwnerPrivate) = VerifyWakeBatchFromInbox(wakeBatchId, targetId);
        var perm = QqOutboundPolicy.EvaluateTargetPermission(
            isGroup ? "group" : "private",
            targetId,
            cfg.OwnerQq,
            cfg.AllowedGroupSet,
            hasTargetPrivate,
            hasOwnerPrivate);
        if (!perm.Allowed)
        {
            AuditQqOutbound(targetLabel, 0, 0, "denied", perm.Code);
            return ToolOutcome.Denied(perm.Code);
        }

        // 3. 消息内容与段构造（禁 @全体、只 @ 群内出现过的成员、3段×500字、内部标签清洗、CQ码不解析）
        var rawAt = isGroup ? ExtractStringOrIntList(a, "at_user_ids") : null;
        var seenMembers = isGroup ? _qqInbox.GetSeenGroupMembers(targetId) : null;
        var plan = QqOutboundPolicy.BuildOutboundPlan(
            a.Str("text"),
            a.OptStr("segments_mode") ?? "single",
            a.OptStr("reply_to"),
            rawAt,
            seenMembers,
            isGroup);
        if (!plan.Allowed)
        {
            AuditQqOutbound(targetLabel, 0, 0, "denied", plan.Code);
            return ToolOutcome.Denied(plan.Code);
        }

        // 4. 隐私防火墙（复用 OutboundPrivacyPolicy / IOutboundPrivacyFirewall，主人 QQ 号必入 L1）
        if (cfg.OwnerQq > 0)
        {
            var ownerL1 = OutboundPrivacyPolicy.EvaluateL1(
                plan.CombinedCleanedText,
                [cfg.OwnerQq.ToString(CultureInfo.InvariantCulture)]);
            if (!ownerL1.Allowed)
            {
                AuditQqOutbound(targetLabel, plan.Chunks.Count, plan.CombinedCleanedText.Length, "denied", ownerL1.Code);
                var denied = ToolOutcome.Denied(ownerL1.Code, "L1 blocked outbound QQ content");
                denied.Body["matched_rules"] = new JsonArray([.. ownerL1.MatchedRules.Select(r => (JsonNode)r)]);
                return denied;
            }
        }

        var actionName = isGroup ? "qq.send.group" : "qq.send.private";
        var privacy = _outboundPrivacy.CheckOutbound(actionName, targetLabel, plan.CombinedCleanedText, requireL2: _svc.Reviewer.IsConfigured);
        if (!privacy.Allowed)
        {
            AuditQqOutbound(targetLabel, plan.Chunks.Count, plan.CombinedCleanedText.Length, "denied", privacy.Code);
            var denied = ToolOutcome.Denied(privacy.Code, privacy.Detail);
            denied.Body["privacy_layer"] = privacy.Layer;
            denied.Body["matched_rules"] = new JsonArray([.. privacy.MatchedRules.Select(r => (JsonNode)r)]);
            return denied;
        }

        // 5. 串行队列发送
        var sendOutcome = _qqSender.EnqueueAsync(new QqSendRequest(isGroup, targetId, plan.Chunks), ct).GetAwaiter().GetResult();
        AuditQqOutbound(targetLabel, sendOutcome.SegmentsSent, sendOutcome.TotalChars, sendOutcome.Ok ? "sent" : "denied", sendOutcome.Code);
        if (!sendOutcome.Ok)
        {
            return ToolOutcome.Denied(sendOutcome.Code, _qqConfig.RedactToken(sendOutcome.Detail));
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["target"] = targetLabel,
            ["segments_sent"] = sendOutcome.SegmentsSent,
            ["char_count"] = sendOutcome.TotalChars,
            ["message_id"] = sendOutcome.LastMessageId,
        });
    }

    private (bool HasTargetPrivate, bool HasOwnerPrivate) VerifyWakeBatchFromInbox(string? wakeBatchId, long targetUserId)
    {
        if (string.IsNullOrWhiteSpace(wakeBatchId) || !wakeBatchId.StartsWith("seq:", StringComparison.Ordinal))
        {
            return (false, false);
        }

        var span = wakeBatchId.AsSpan("seq:".Length);
        var dash = span.IndexOf('-');
        long fromSeq;
        long toSeq;
        if (dash < 0)
        {
            if (!long.TryParse(span, NumberStyles.Integer, CultureInfo.InvariantCulture, out fromSeq) || fromSeq <= 0)
            {
                return (false, false);
            }

            toSeq = fromSeq;
        }
        else
        {
            if (!long.TryParse(span[..dash], NumberStyles.Integer, CultureInfo.InvariantCulture, out fromSeq)
                || !long.TryParse(span[(dash + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out toSeq)
                || fromSeq <= 0
                || toSeq < fromSeq)
            {
                return (false, false);
            }
        }

        var entries = _qqInbox.GetRange(fromSeq, toSeq);
        if (entries.Count == 0)
        {
            return (false, false);
        }

        var hasOwnerPrivate = entries.Any(e => e.Trust == QqInboundPolicy.TrustOwner && e.SessionKey.StartsWith("private:", StringComparison.Ordinal));
        var targetKey = "private:" + targetUserId.ToString(CultureInfo.InvariantCulture);
        var hasTargetPrivate = entries.Any(e => e.SessionKey == targetKey);
        return (hasTargetPrivate, hasOwnerPrivate);
    }

    private static List<string>? ExtractStringOrIntList(ToolArgs a, string key)
    {
        if (!a.Raw.TryGetValue(key, out var el) || el.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<string>();
        foreach (var item in el.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                list.Add(item.GetString()!);
            }
            else if (item.ValueKind == JsonValueKind.Number && item.TryGetInt64(out var n))
            {
                list.Add(n.ToString(CultureInfo.InvariantCulture));
            }
        }

        return list;
    }

    private void AuditQqOutbound(string target, int segments, int chars, string verdict, string code)
    {
        // 严格遵守简报第 8 项：不记正文！
        AuditNow("qq_outbound", "guard", new
        {
            target,
            segments,
            chars,
            verdict,
            code,
        });
    }

    // ------------------------------------------------------------------ 主人 QQ 票据收件箱强核对

    internal ToolOutcome? VerifyOwnerQqTicket(ToolArgs a)
    {
        var seq = a.OptInt("inbox_seq");
        if (seq is null or <= 0)
        {
            return ToolOutcome.Denied("qq_ticket_seq_required", "owner_qq ticket requires inbox_seq");
        }

        var entry = _qqInbox.GetBySeq(seq.Value);
        var check = QqOutboundPolicy.ValidateOwnerQqTicket(
            messageExists: entry != null,
            messageTrust: entry?.Trust,
            messagePlainText: entry?.PlainText,
            ticketText: a.Str("text"));
        if (!check.Allowed)
        {
            AuditNow("qq_ticket_rejected", "guard", new { inbox_seq = seq.Value, code = check.Code });
            return ToolOutcome.Denied(check.Code);
        }

        return null;
    }

    // ------------------------------------------------------------------ 控制面方法（审批管道）

    private ToolOutcome ApQqChannelStatus()
    {
        var pending = _qqFriendRequests.ListPending();
        return ToolOutcome.Ok(new JsonObject
        {
            ["state"] = _qqConnection.State.ToString().ToLowerInvariant(),
            ["connected"] = _qqConnection.State == QqConnectionState.Connected,
            ["self_id_verified"] = _qqConnection.SelfIdVerified,
            ["circuit_open"] = _qqSender.CircuitOpen,
            ["circuit_reason"] = _qqSender.CircuitReason,
            ["history_api_supported"] = _qqCatchup.HistoryApiSupported,
            ["pending_friend_requests"] = new JsonArray([.. pending.Select(r => (JsonNode)r.ToJson())]),
            ["messages_sent_today"] = _qqSender.MessagesSentToday,
            ["dropped_oversized_frames"] = _qqConnection.DroppedOversizedFrames,
            ["last_error"] = _qqConfig.RedactToken(_qqConnection.LastError),
            ["emergency_stopped"] = IsEmergencyStoppedFast(),
        });
    }

    private ToolOutcome ApQqConfigGet() => ToolOutcome.Ok(_qqConfig.GetSnapshot().ToSafeJson());

    private ToolOutcome ApQqConfigSet(ToolArgs a)
    {
        long? botQq = a.OptInt("bot_qq");
        long? ownerQq = a.OptInt("owner_qq");
        string? wsUrl = a.OptStr("ws_url");
        string? token = a.OptStr("token");
        string? policy = a.OptStr("friend_request_policy");
        List<long>? allowedGroups = null;
        if (a.Raw.TryGetValue("allowed_groups", out var gEl) && gEl.ValueKind == JsonValueKind.Array)
        {
            allowedGroups = [];
            foreach (var item in gEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Number && item.TryGetInt64(out var g))
                {
                    allowedGroups.Add(g);
                }
                else if (item.ValueKind == JsonValueKind.String && long.TryParse(item.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var gs))
                {
                    allowedGroups.Add(gs);
                }
                else
                {
                    return ToolOutcome.Denied("invalid_args", "invalid allowed_groups element");
                }
            }
        }

        var (ok, code, snap) = _qqConfig.Update(botQq, ownerQq, wsUrl, token, allowedGroups, policy);
        if (!ok || snap == null)
        {
            AuditNow("qq_config_rejected", ShellActor, new { code });
            return ToolOutcome.Denied(code);
        }

        AuditNow("qq_config_updated", ShellActor, new
        {
            bot_qq = snap.BotQq,
            owner_qq = snap.OwnerQq,
            ws_url = snap.WsUrl,
            token_configured = snap.TokenConfigured,
            allowed_groups_count = snap.AllowedGroups.Count,
            friend_request_policy = snap.FriendRequestPolicy,
        });
        return ToolOutcome.Ok(snap.ToSafeJson());
    }

    private ToolOutcome ApQqGenerateToken()
    {
        var token = _qqConfig.GenerateAndSaveToken();
        AuditNow("qq_token_generated", ShellActor, new { token_configured = true });
        return ToolOutcome.Ok(new JsonObject
        {
            ["token"] = token,
            ["token_configured"] = true,
            ["note"] = "此 Token 仅显示一次，请立即复制到协议端配置。",
        });
    }

    private ToolOutcome ApQqResetCircuit(ToolArgs a)
    {
        if (CheckElevatedConfirmation(
            "qq.channel.reset_circuit",
            "手动解除 QQ 渠道防失控熔断",
            actionId: a.OptStr("action_id"),
            paramsHash: ComputeElevatedParamsHash("qq.channel.reset_circuit", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var prevReason = _qqSender.CircuitReason;
        _qqSender.ResetCircuit();
        AuditNow("qq_circuit_reset", ShellActor, new { previous_reason = prevReason });
        return ApQqChannelStatus();
    }

    private ToolOutcome ApproveQqConnectOutsideGate(IReadOnlyDictionary<string, JsonElement>? rawArgs)
    {
        if (IsEmergencyStoppedFast())
        {
            return FinalizeApprovalAudit("qq.channel.connect", rawArgs, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        var (ok, code, detail) = _qqConnection.ConnectAsync(EmergencyStopToken).GetAwaiter().GetResult();
        if (!ok)
        {
            var safeDetail = _qqConfig.RedactToken(detail);
            AuditNow("qq_connect_failed", ShellActor, new { code, detail = safeDetail });
            return FinalizeApprovalAudit("qq.channel.connect", rawArgs, ToolOutcome.Denied(code, safeDetail));
        }

        var catchup = _qqCatchup.RunCatchupAsync(_qqConfig.GetSnapshot(), EmergencyStopToken).GetAwaiter().GetResult();
        AuditNow("qq_connected", ShellActor, new
        {
            self_id_verified = _qqConnection.SelfIdVerified,
            history_api_supported = catchup.HistoryApiSupported,
            offline_imported = catchup.ImportedCount,
        });

        var status = ApQqChannelStatus();
        status.Body["offline_imported"] = catchup.ImportedCount;
        return FinalizeApprovalAudit("qq.channel.connect", rawArgs, status);
    }

    private ToolOutcome ApproveQqDisconnectOutsideGate(IReadOnlyDictionary<string, JsonElement>? rawArgs)
    {
        _qqConnection.DisconnectAsync("manual").GetAwaiter().GetResult();
        return FinalizeApprovalAudit("qq.channel.disconnect", rawArgs, ApQqChannelStatus());
    }

    private ToolOutcome ApproveQqFriendRequestDecideOutsideGate(IReadOnlyDictionary<string, JsonElement>? rawArgs, string callerChannel)
    {
        if (callerChannel is not ("shell" or "console" or "tray"))
        {
            return FinalizeApprovalAudit("qq.channel.friend_request_decide", rawArgs, ToolOutcome.Denied("peer_not_allowed", "only console or tray peer may decide friend requests"));
        }

        var a = new ToolArgs(rawArgs);
        var reqId = a.Str("request_id");
        var approve = a.OptBool("approve") == true;
        var rec = _qqFriendRequests.Get(reqId);
        if (rec == null)
        {
            return FinalizeApprovalAudit("qq.channel.friend_request_decide", rawArgs, ToolOutcome.Denied("friend_request_not_found"));
        }

        if (rec.State != "pending")
        {
            return FinalizeApprovalAudit("qq.channel.friend_request_decide", rawArgs, ToolOutcome.Denied("friend_request_already_decided", rec.State));
        }

        if (_qqConnection.State == QqConnectionState.Connected)
        {
            var resp = _qqConnection.CallActionAsync("set_friend_add_request", new JsonObject
            {
                ["flag"] = rec.Flag,
                ["approve"] = approve,
            }, EmergencyStopToken).GetAwaiter().GetResult();
            if (!resp.Ok)
            {
                return FinalizeApprovalAudit("qq.channel.friend_request_decide", rawArgs, ToolOutcome.Denied("friend_request_action_failed", _qqConfig.RedactToken(resp.Wording)));
            }
        }

        var newState = approve ? "approved" : "rejected";
        _qqFriendRequests.MarkDecided(reqId, newState);
        UpdateQqFriendCardState(rec.CardId, approve ? CardState.Executed : CardState.Rejected, newState);
        AuditNow("qq_friend_request_decided", callerChannel, new { request_id = reqId, user_id = rec.UserId, approve, state = newState });

        return FinalizeApprovalAudit("qq.channel.friend_request_decide", rawArgs, ToolOutcome.Ok(new JsonObject
        {
            ["request_id"] = reqId,
            ["user_id"] = rec.UserId,
            ["approve"] = approve,
            ["state"] = newState,
        }));
    }
}
