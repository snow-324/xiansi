using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Bilibili;
using Xiansi.Guard.Policy.Qq;
using Xiansi.Guard.Qq;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    public const string QqOriginFriendRequest = "qq:friend_request";

    private sealed class QqSessionCycleState
    {
        public bool TaintedByNonOwnerQq { get; set; }
        public bool ReadOwnerPrivate { get; set; }
        public List<string> OwnerPrivateTexts { get; } = [];
    }

    private QqConfigStore _qqConfig = null!;
    private QqInbox _qqInbox = null!;
    private QqConnection _qqConnection = null!;
    private QqHistoryCatchup _qqCatchup = null!;
    private QqFriendRequestStore _qqFriendRequests = null!;
    private QqSender _qqSender = null!;
    private readonly object _qqSessionLock = new();
    private readonly Dictionary<string, QqSessionCycleState> _qqSessions = new(StringComparer.Ordinal);
    private volatile bool _qqEnabled = true;

    public QqConfigStore QqConfig => _qqConfig;
    public QqInbox QqInboxStore => _qqInbox;
    public QqConnection QqConn => _qqConnection;
    public QqHistoryCatchup QqCatchup => _qqCatchup;
    public QqFriendRequestStore QqFriendRequests => _qqFriendRequests;
    public QqSender QqOutboundSender => _qqSender;
    public bool QqEnabled => _qqEnabled;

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
        if (IsEmergencyStoppedFast() || _disposed || !_qqEnabled)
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

        // 1. Core 专用方法（inbox_wait / cycle_begin / cycle_end）仅允许 Core 对端（ADR-022 MCP 通道）调用
        if (def.Name is "qq.channel.inbox_wait" or "qq.channel.cycle_begin" or "qq.channel.cycle_end")
        {
            if (ctx.Channel is not ("mcp" or "core" or "test"))
            {
                return FinalizeEarlyDenial(def.Name, rawArgs, ctx, ToolOutcome.Denied("peer_not_allowed", $"{def.Name} is only callable by Core peer"));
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

            if (def.Name == "qq.channel.cycle_begin")
            {
                var batchId = a.Str("wake_batch_id");
                var (tainted, readOwnerPrivate) = BeginQqCycle(ctx.SessionId, batchId);
                return FinalizeToolAuditOnly(def.Name, rawArgs, ctx, ToolOutcome.Ok(new JsonObject
                {
                    ["session_id"] = ctx.SessionId,
                    ["wake_batch_id"] = batchId,
                    ["tainted_qq_cycle"] = tainted,
                    ["read_owner_private"] = readOwnerPrivate,
                }));
            }

            if (def.Name == "qq.channel.cycle_end")
            {
                EndQqCycle(ctx.SessionId);
                return FinalizeToolAuditOnly(def.Name, rawArgs, ctx, ToolOutcome.Ok(new JsonObject
                {
                    ["session_id"] = ctx.SessionId,
                    ["ended"] = true,
                }));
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

        // 2. qq_recent_messages / qq_send_private / qq_send_group / qq_toggle：持锁检查急停与完整性锁（不拦截打游戏）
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
            "qq_recent_messages" => ExecuteQqRecentMessages(a, ctx),
            "qq_send_private" => ExecuteQqSend(isGroup: false, a, ctx, toolStopToken),
            "qq_send_group" => ExecuteQqSend(isGroup: true, a, ctx, toolStopToken),
            "qq_toggle" => ExecuteQqToggle(a, ctx),
            _ => ToolOutcome.Denied("unknown_tool"),
        };

        lock (_gate)
        {
            return FinalizeToolUnderGate(def.Name, rawArgs, ctx, result);
        }
    }

    /// <summary>
    /// 根据收件箱核验唤醒批次并登记当前会话的 QQ 周期上下文（Guard 不轻信 Core 声明）：
    /// - 批次无效或包含任一非主人消息 -> 标记受污染 QQ 周期（工具管线层硬收紧）；
    /// - 批次包含主人私聊 -> 标记本周期读过主人私聊并缓存原文供单向隐私墙检查。
    /// </summary>
    public (bool TaintedByNonOwnerQq, bool ReadOwnerPrivate) BeginQqCycle(string sessionId, string wakeBatchId)
    {
        var entries = LoadWakeBatchEntries(wakeBatchId);
        var hasOwnerPrivate = false;
        var hasNonOwner = false;
        var ownerTexts = new List<string>();

        if (entries.Count == 0)
        {
            // 失败即关闭：找不到对应收件箱批次时按受污染处理
            hasNonOwner = true;
        }
        else
        {
            foreach (var e in entries)
            {
                var isOwnerPriv = e.Trust == QqInboundPolicy.TrustOwner
                    && e.SessionKey.StartsWith("private:", StringComparison.Ordinal);
                if (isOwnerPriv)
                {
                    hasOwnerPrivate = true;
                    if (!string.IsNullOrWhiteSpace(e.PlainText))
                    {
                        ownerTexts.Add(e.PlainText);
                    }
                }
                else
                {
                    hasNonOwner = true;
                }
            }
        }

        lock (_qqSessionLock)
        {
            var state = new QqSessionCycleState
            {
                TaintedByNonOwnerQq = hasNonOwner,
                ReadOwnerPrivate = hasOwnerPrivate,
            };
            state.OwnerPrivateTexts.AddRange(ownerTexts);
            _qqSessions[sessionId] = state;
        }

        return (hasNonOwner, hasOwnerPrivate);
    }

    public void EndQqCycle(string sessionId)
    {
        lock (_qqSessionLock)
        {
            _qqSessions.Remove(sessionId);
        }
    }

    private bool IsSessionTaintedQqCycle(string sessionId)
    {
        lock (_qqSessionLock)
        {
            return _qqSessions.TryGetValue(sessionId, out var s) && s.TaintedByNonOwnerQq;
        }
    }

    private void RecordSessionOwnerPrivateRead(string sessionId, IEnumerable<string> plainTexts)
    {
        lock (_qqSessionLock)
        {
            if (!_qqSessions.TryGetValue(sessionId, out var s))
            {
                s = new QqSessionCycleState();
                _qqSessions[sessionId] = s;
            }

            s.ReadOwnerPrivate = true;
            foreach (var text in plainTexts)
            {
                if (!string.IsNullOrWhiteSpace(text))
                {
                    s.OwnerPrivateTexts.Add(text);
                }
            }
        }
    }

    private (bool ReadOwnerPrivate, List<string> Texts) GetSessionOwnerPrivateSnapshot(string sessionId)
    {
        lock (_qqSessionLock)
        {
            if (_qqSessions.TryGetValue(sessionId, out var s) && s.ReadOwnerPrivate)
            {
                return (true, [.. s.OwnerPrivateTexts]);
            }

            return (false, []);
        }
    }

    private ToolOutcome ExecuteQqRecentMessages(ToolArgs a, CallerContext ctx)
    {
        var sessionKey = a.Str("session_key");
        var limit = (int)(a.OptInt("limit") ?? 30);
        var items = _qqInbox.GetRecentBySession(sessionKey, limit);
        var cfg = _qqConfig.GetSnapshot();
        var ownerPrivateKey = cfg.OwnerQq > 0
            ? "private:" + cfg.OwnerQq.ToString(CultureInfo.InvariantCulture)
            : string.Empty;

        var ownerTexts = items
            .Where(i => i.Trust == QqInboundPolicy.TrustOwner && i.SessionKey.StartsWith("private:", StringComparison.Ordinal))
            .Select(i => i.PlainText)
            .ToList();
        if (ownerTexts.Count > 0 || (!string.IsNullOrEmpty(ownerPrivateKey) && string.Equals(sessionKey, ownerPrivateKey, StringComparison.Ordinal)))
        {
            RecordSessionOwnerPrivateRead(ctx.SessionId, ownerTexts);
        }

        var arr = new JsonArray([.. items.Select(i => (JsonNode)i.ToJson())]);
        return ToolOutcome.Ok(new JsonObject
        {
            ["session_key"] = sessionKey,
            ["tainted"] = true,
            ["items"] = arr,
        });
    }

    private ToolOutcome ExecuteQqToggle(ToolArgs a, CallerContext ctx)
    {
        var enabled = a.OptBool("enabled") == true;
        var reason = a.Str("reason");
        var decision = QqP2Policy.EvaluateToggle(enabled, IsEmergencyStoppedFast(), reason);
        if (!decision.Allowed)
        {
            AuditNow("qq_toggle_denied", "brain:" + ctx.Pid, new { enabled, code = decision.Code });
            return ToolOutcome.Denied(decision.Code);
        }

        // 只切换运行期开关，绝不修改 qq.json 安全配置或群白名单
        _qqEnabled = enabled;
        AuditNow("qq_toggled", "brain:" + ctx.Pid, new { enabled, reason });
        return ToolOutcome.Ok(new JsonObject
        {
            ["enabled"] = enabled,
            ["reason"] = reason,
        });
    }

    private ToolOutcome ExecuteQqSend(bool isGroup, ToolArgs a, CallerContext ctx, CancellationToken ct)
    {
        var cfg = _qqConfig.GetSnapshot();
        var targetId = isGroup ? a.OptInt("group_id")!.Value : a.OptInt("user_id")!.Value;
        var targetLabel = (isGroup ? "group:" : "private:") + targetId.ToString(CultureInfo.InvariantCulture);

        // 0. 模型自主暂停开关检查
        if (!_qqEnabled)
        {
            AuditQqOutbound(targetLabel, 0, 0, "denied", "qq_paused_by_toggle");
            return ToolOutcome.Denied("qq_paused_by_toggle", "QQ channel is paused by qq_toggle");
        }

        // 1. 熔断快速检查
        if (_qqSender.CircuitOpen)
        {
            AuditQqOutbound(targetLabel, 0, 0, "denied", "circuit_open");
            return ToolOutcome.Denied("circuit_open", _qqSender.CircuitReason);
        }

        // 2. 目标权限核对（用 Guard 收件箱核对唤醒批次，不轻信 Core 的声明）
        var wakeBatchId = a.OptStr("wake_batch_id");
        var (hasTargetPrivate, hasOwnerPrivate, batchOwnerTexts) = VerifyWakeBatchFromInbox(wakeBatchId, targetId);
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

        // 3.5 主人私聊单向隐私墙（ADR-048 第 5.4 节）：
        // 若本周期读过主人私聊内容且发往非主人目标，强制检查连续 ≥12 字归一化重合，并启用 L2 传话模式复核
        var isNonOwnerTarget = isGroup || targetId != cfg.OwnerQq;
        var (sessionReadOwner, sessionOwnerTexts) = GetSessionOwnerPrivateSnapshot(ctx.SessionId);
        var isRelayFromOwnerPrivate = isNonOwnerTarget && (sessionReadOwner || hasOwnerPrivate);
        if (isRelayFromOwnerPrivate)
        {
            var allOwnerTexts = new List<string>(sessionOwnerTexts.Count + batchOwnerTexts.Count);
            allOwnerTexts.AddRange(sessionOwnerTexts);
            allOwnerTexts.AddRange(batchOwnerTexts);

            var overlap = QqP2Policy.CheckOwnerPrivateOverlap(plan.CombinedCleanedText, allOwnerTexts);
            if (!overlap.Allowed)
            {
                AuditNow("qq_privacy_wall_blocked", "guard", new
                {
                    target = targetLabel,
                    code = overlap.Code,
                    chars = plan.CombinedCleanedText.Length,
                });
                AuditQqOutbound(targetLabel, plan.Chunks.Count, plan.CombinedCleanedText.Length, "denied", overlap.Code);
                return ToolOutcome.Denied(overlap.Code, "outbound QQ text overlaps >=12 normalized chars with owner private chat");
            }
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

        var actionName = isRelayFromOwnerPrivate
            ? (isGroup ? "qq.relay.group" : "qq.relay.private")
            : (isGroup ? "qq.send.group" : "qq.send.private");
        var privacy = _outboundPrivacy.CheckOutbound(actionName, targetLabel, plan.CombinedCleanedText, requireL2: _svc.Reviewer.IsConfigured);
        if (!privacy.Allowed)
        {
            AuditQqOutbound(targetLabel, plan.Chunks.Count, plan.CombinedCleanedText.Length, "denied", privacy.Code);
            var denied = ToolOutcome.Denied(privacy.Code, privacy.Detail);
            denied.Body["privacy_layer"] = privacy.Layer;
            denied.Body["matched_rules"] = new JsonArray([.. privacy.MatchedRules.Select(r => (JsonNode)r)]);
            return denied;
        }

        // 传话场景：走 L2 语义复核“传话模式”（仅允许传达主人明确交代要转告的意思）
        if (isRelayFromOwnerPrivate && _svc.Reviewer.IsConfigured)
        {
            var relayDeny = CheckQqRelayModeL2(targetLabel, plan.CombinedCleanedText, plan.Chunks.Count);
            if (relayDeny != null)
            {
                return relayDeny;
            }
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

    private ToolOutcome? CheckQqRelayModeL2(string targetLabel, string cleanedText, int chunkCount)
    {
        SemanticVerdict verdict;
        try
        {
            var req = new SemanticReviewRequest(
                Kind: "outbound_privacy:qq.relay",
                Path: targetLabel,
                Reason: cleanedText,
                InstructionText: QqP2Policy.RelayL2InstructionPrompt);
            verdict = _svc.Reviewer is IBudgetedSemanticReviewer budgeted
                ? budgeted.ReviewWithBudget(req, TimeSpan.FromSeconds(8))
                : _svc.Reviewer.Review(req);
        }
        catch (Exception ex)
        {
            AuditQqOutbound(targetLabel, chunkCount, cleanedText.Length, "denied", "privacy_l2_relay_error");
            return ToolOutcome.Denied("privacy_l2_relay_error", $"L2 relay check failed (fail-closed): {ex.GetType().Name}");
        }

        var l2 = OutboundPrivacyPolicy.EvaluateL2Verdict(verdict);
        if (!l2.Allowed)
        {
            AuditNow("qq_relay_l2_blocked", "guard", new { target = targetLabel, code = l2.Code, verdict = verdict.ToString() });
            AuditQqOutbound(targetLabel, chunkCount, cleanedText.Length, "denied", l2.Code);
            var denied = ToolOutcome.Denied(l2.Code, $"L2 relay mode rejected outbound QQ content: {verdict}");
            denied.Body["privacy_layer"] = "L2_relay";
            return denied;
        }

        return null;
    }

    private IReadOnlyList<QqInboxEntry> LoadWakeBatchEntries(string? wakeBatchId)
    {
        if (string.IsNullOrWhiteSpace(wakeBatchId) || !wakeBatchId.StartsWith("seq:", StringComparison.Ordinal))
        {
            return [];
        }

        var span = wakeBatchId.AsSpan("seq:".Length);
        var dash = span.IndexOf('-');
        long fromSeq;
        long toSeq;
        if (dash < 0)
        {
            if (!long.TryParse(span, NumberStyles.Integer, CultureInfo.InvariantCulture, out fromSeq) || fromSeq <= 0)
            {
                return [];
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
                return [];
            }
        }

        return _qqInbox.GetRange(fromSeq, toSeq);
    }

    private (bool HasTargetPrivate, bool HasOwnerPrivate, List<string> OwnerPrivateTexts) VerifyWakeBatchFromInbox(string? wakeBatchId, long targetUserId)
    {
        var entries = LoadWakeBatchEntries(wakeBatchId);
        if (entries.Count == 0)
        {
            return (false, false, []);
        }

        var ownerTexts = new List<string>();
        var hasOwnerPrivate = false;
        var targetKey = "private:" + targetUserId.ToString(CultureInfo.InvariantCulture);
        var hasTargetPrivate = false;
        foreach (var e in entries)
        {
            if (e.Trust == QqInboundPolicy.TrustOwner && e.SessionKey.StartsWith("private:", StringComparison.Ordinal))
            {
                hasOwnerPrivate = true;
                if (!string.IsNullOrWhiteSpace(e.PlainText))
                {
                    ownerTexts.Add(e.PlainText);
                }
            }

            if (e.SessionKey == targetKey)
            {
                hasTargetPrivate = true;
            }
        }

        return (hasTargetPrivate, hasOwnerPrivate, ownerTexts);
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
            ["enabled"] = _qqEnabled,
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
