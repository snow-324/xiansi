using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    /// <summary>MCP 通道的唯一入口。审批类能力不在这里：它们只走 <see cref="Approve"/>（审批管道）。</summary>
    public ToolOutcome CallTool(string name, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var def = GuardTools.Find(name);
        if (def == null)
        {
            return FinalizeEarlyDenial(name, args, ctx, ToolOutcome.Denied("unknown_tool"));
        }

        // 1. 严格校验参数（无状态，不依赖 SDK，不需持锁）
        if (args != null && JsonSerializer.SerializeToUtf8Bytes(args).Length > ArgSchema.MaxTotalBytes)
        {
            return FinalizeEarlyDenial(name, args, ctx, ToolOutcome.Denied("invalid_args", "arguments too large"));
        }

        var err = def.Schema.Validate(args);
        if (err != null)
        {
            return FinalizeEarlyDenial(name, args, ctx, ToolOutcome.Denied("invalid_args", err));
        }

        // 2. guard_status：若原子紧急停止已触发（或在等待 _gate 期间触发），不等待 _gate 直接返回已停止状态
        if (def.Name == "guard_status")
        {
            if (TryEnterGateOrStopped())
            {
                try
                {
                    var outcome = CallToolCore(def, args, ctx);
                    return FinalizeToolUnderGate(name, args, ctx, outcome);
                }
                finally
                {
                    Monitor.Exit(_gate);
                }
            }

            var acquired = false;
            try
            {
                Monitor.TryEnter(_gate, 0, ref acquired);
                var statusOutcome = acquired ? ToolStatus() : ToolStatusFastStopped();
                return FinalizeToolAuditOnly(name, args, ctx, statusOutcome);
            }
            finally
            {
                if (acquired)
                {
                    Monitor.Exit(_gate);
                }
            }
        }

        // 3. 无锁原子紧急停止快速路径：无需等待 _gate，立即拒绝后续工具调用
        if (IsEmergencyStoppedFast())
        {
            // emergency_stopped 不计入 repeated_error 熔断，经独立审计锁落盘后立即拒绝
            return FinalizeToolAuditOnly(name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        // 3.5 受污染 QQ 周期工具硬收紧（ADR-048 第 6.5 节，Guard 工具管线层强制执行，绝不只靠提示词）
        if (IsSessionTaintedQqCycle(ctx.SessionId) && !Policy.Qq.QqP2Policy.IsToolAllowedInTaintedQqCycle(def.Name))
        {
            return FinalizeEarlyDenial(
                name,
                args,
                ctx,
                ToolOutcome.Denied("tainted_qq_cycle_tool_forbidden", $"tool '{def.Name}' is forbidden in a tainted QQ cycle"));
        }

        // 4. 申请删除走两段式：第一段持锁检查并快照 → 锁外语义审查 → 第二段重新持锁核对并执行
        if (def.Name == "run_command")
        {
            return CallRunCommandTwoPhase(def, args, ctx);
        }

        if (def.Name == "run_sandbox")
        {
            return CallRunSandboxTwoPhase(def, args, ctx);
        }

        if (def.Name is "browser_navigate" or "browser_extract")
        {
            return CallBrowserNavigateTwoPhase(def, args, ctx);
        }

        if (def.Name == "browser_screenshot")
        {
            return CallBrowserScreenshotTwoPhase(def, args, ctx);
        }

        if (def.Name == "vd_launch")
        {
            return CallVdLaunchTwoPhase(def, args, ctx);
        }

        if (def.Name == "vd_snapshot")
        {
            return CallVdSnapshotTwoPhase(def, args, ctx);
        }

        if (def.Name == "vd_uia_tree")
        {
            return CallVdUiaTreeTwoPhase(def, args, ctx);
        }

        if (def.Name == "vd_uia_action")
        {
            return CallVdUiaActionTwoPhase(def, args, ctx);
        }

        if (def.Name == "request_delete_file")
        {
            return CallRequestDeleteTwoPhase(def, args, ctx);
        }

        if (def.Name.StartsWith("bili.", StringComparison.Ordinal))
        {
            return CallBilibiliToolTwoPhase(def, args, ctx);
        }

        if (def.Name.StartsWith("qq_", StringComparison.Ordinal)
            || def.Name is "qq.channel.inbox_wait" or "qq.channel.cycle_begin" or "qq.channel.cycle_end")
        {
            return CallQqToolTwoPhase(def, args, ctx);
        }

        // 5. 其他工具：获取 _gate（等待期间若突发紧急停止，≤20ms 立即中止并拒绝）
        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var outcome = CallToolCore(def, args, ctx);
            return FinalizeToolUnderGate(name, args, ctx, outcome);
        }
        finally
        {
            Monitor.Exit(_gate);
        }
    }

    /// <summary>尝试获取 _gate；正常无争用时立即返回 true；若争用期间触发紧急停止则在 ≤20ms 内返回 false（不持锁）。</summary>
    private bool TryEnterGateOrStopped()
    {
        var acquired = false;
        while (!IsEmergencyStoppedFast())
        {
            Monitor.TryEnter(_gate, 20, ref acquired);
            if (acquired)
            {
                return true;
            }
        }

        return false;
    }

    private ToolOutcome FinalizeEarlyDenial(string name, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx, ToolOutcome outcome)
    {
        if (IsEmergencyStoppedFast())
        {
            return FinalizeToolAuditOnly(name, args, ctx, outcome);
        }

        lock (_gate)
        {
            return FinalizeToolUnderGate(name, args, ctx, outcome);
        }
    }

    private ToolOutcome FinalizeToolAuditOnly(string name, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx, ToolOutcome outcome)
    {
        try
        {
            AuditNow("tool", "brain:" + ctx.Pid, new
            {
                tool = name,
                session = ctx.SessionId,
                args = Summarize(args),
                ok = !outcome.IsError,
                code = outcome.Code,
            });
        }
        catch (Exception ex) when (ex is IOException or Microsoft.Data.Sqlite.SqliteException)
        {
            // 审计写不进去：本次结果作废，按失败返回（失败即关闭）
            return ToolOutcome.Denied("audit_unavailable");
        }

        return outcome;
    }

    private ToolOutcome FinalizeToolUnderGate(string name, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx, ToolOutcome outcome)
    {
        var audited = FinalizeToolAuditOnly(name, args, ctx, outcome);
        if (audited.IsError)
        {
            NoteError(name, audited.Code);
        }

        return audited;
    }

    private ToolOutcome CallToolCore(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        // 模式：到期自动回到沙箱；紧急停止、完整性锁定时除只读 guard_status 外一律拒绝
        var mode = TickMode();
        var block = IsEmergencyStoppedFast() ? ModeMachine.Stopped : ModeMachine.BlockReason(mode);
        if (block != null)
        {
            return def.Name == "guard_status" ? ToolStatus() : ToolOutcome.Denied(block);
        }

        // 6. 配额与熔断（全局部分；删除洪水在 request_delete_file 里单独判定）
        if (def.Name != "guard_status")
        {
            if (AnyTripped() is { } tripped)
            {
                return ToolOutcome.Denied("breaker_tripped", tripped);
            }

            var now = Now;
            if (QuotaPolicy.CheckCall(_calls.Count(now), _settings.Limits) == QuotaOutcome.RateLimited)
            {
                return ToolOutcome.Denied("rate_limited");
            }

            _calls.Add(now);

            // 7. 游戏检查（打游戏时让路，并立即吊销活跃出站代理与沙箱）
            if (EnforceGameYieldIfActive())
            {
                return ToolOutcome.Denied("user_gaming");
            }
        }

        try
        {
            return def.Handler(this, new ToolArgs(args), ctx);
        }
        catch (EscalationRequired er)
        {
            // 超出分区权限：不直接拒绝，出越权请求卡片（不阻塞）
            return CreateEscalationCard(def, args, ctx, er);
        }
        catch (OperationCanceledException)
        {
            return ToolOutcome.Denied(CancellationCode);
        }
        catch (GuardIoException ex)
        {
            return ToolOutcome.Denied(ex.Code);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or Microsoft.Data.Sqlite.SqliteException)
        {
            // 意料之外的失败：失败即关闭，返回拒绝而不是让会话崩掉
            return ToolOutcome.Denied("internal_error", ex.GetType().Name);
        }
    }

    private void NoteError(string tool, string code)
    {
        var key = tool + "|" + code;
        if (!_errors.TryGetValue(key, out var w))
        {
            w = new SlidingWindow(TimeSpan.FromMinutes(10));
            _errors[key] = w;
        }

        var now = Now;
        w.Add(now);
        // 熔断、限流、停止本身导致的拒绝不再计数，避免自激
        if (code is not ("breaker_tripped" or "rate_limited" or ModeMachine.Stopped or ModeMachine.Locked or IoCodes.Cancelled)
            && QuotaPolicy.CheckError(w.Count(now), _settings.Limits) == QuotaOutcome.TripRepeatedError
            && !IsTripped(BreakerRepeatedError))
        {
            Trip(BreakerRepeatedError, key);
        }
    }

    private static readonly HashSet<string> SafeReviewerSetAuditKeys = new(StringComparer.Ordinal)
    {
        "mode",
        "protocol",
        "base_url",
        "model",
        "key_action",
        "key_env_var",
        "input_price_per_million_cny",
        "output_price_per_million_cny",
        "timeout_seconds",
        "use_system_proxy",
    };

    private static bool IsSensitiveArgName(string key) =>
        key.Equals("api_key", StringComparison.OrdinalIgnoreCase)
        || key.Equals("apikey", StringComparison.OrdinalIgnoreCase)
        || key.Equals("key", StringComparison.OrdinalIgnoreCase)
        || key.Equals("secret", StringComparison.OrdinalIgnoreCase)
        || key.Equals("token", StringComparison.OrdinalIgnoreCase)
        || key.Equals("password", StringComparison.OrdinalIgnoreCase)
        || key.Contains("api_key", StringComparison.OrdinalIgnoreCase)
        || key.Contains("secret", StringComparison.OrdinalIgnoreCase)
        || key.Contains("password", StringComparison.OrdinalIgnoreCase);

    private static JsonObject Summarize(IReadOnlyDictionary<string, JsonElement>? args, string? method = null)
    {
        var o = new JsonObject();
        if (args == null)
        {
            return o;
        }

        var isReviewerSet = string.Equals(method, "reviewer.set", StringComparison.Ordinal);
        var isWitnessSet = string.Equals(method, "witness.set", StringComparison.Ordinal)
            || string.Equals(method, "proxy.set", StringComparison.Ordinal);
        foreach (var (k, v) in args.Take(16))
        {
            if (IsSensitiveArgName(k)
                || (isReviewerSet && !SafeReviewerSetAuditKeys.Contains(k))
                || (isWitnessSet && (k.Equals("url", StringComparison.OrdinalIgnoreCase) || k.Equals("proxy_url", StringComparison.OrdinalIgnoreCase))))
            {
                o[k] = "[REDACTED]";
                continue;
            }

            var raw = v.ValueKind == JsonValueKind.String ? v.GetString()! : v.GetRawText();
            o[k] = raw.Length <= 300 ? raw : raw[..300] + $"…(+{raw.Length - 300})";
        }

        return o;
    }

    // ------------------------------------------------------------------ 路径与分区

    /// <summary>流水线第 2、3 步：规范化路径 → 分区 → 动作矩阵。</summary>
    private ToolOutcome? Gate(string raw, bool allowMissing, GuardAction action, out ResolvedPath rp, out ZoneInfo zone, out Verdict verdict, string arg = "path")
    {
        rp = null!;
        zone = null!;
        verdict = null!;
        var err = _norm.Resolve(raw, allowMissing, out var resolved);
        if (err != null)
        {
            return ToolOutcome.Denied(err);
        }

        rp = resolved!;
        zone = _zones.Classify(rp.FullPath);
        verdict = ActionMatrix.Decide(new ActionRequest(action, zone), TickMode().Mode);
        if (verdict.Kind == VerdictKind.Deny)
        {
            return ToolOutcome.Denied(verdict.Code);
        }

        // 越权：正常调用 → 抛出以生成越权卡片；执行已批准的卡片 → 核对目标后放行
        verdict = Escalation(verdict, action, (arg, rp, zone));
        return null;
    }

    private static JsonObject Describe(ResolvedPath rp, ZoneInfo zone)
    {
        var o = new JsonObject
        {
            ["path"] = rp.FullPath,
            ["zone"] = zone.Zone.ToString(),
            ["exists"] = rp.Exists,
        };
        if (rp.Info is { } i)
        {
            o["is_dir"] = i.IsDirectory;
            o["size"] = i.Size;
            o["last_write_utc"] = new DateTimeOffset(i.LastWriteUtcTicks, TimeSpan.Zero).ToString("O");
        }

        return o;
    }

    // ------------------------------------------------------------------ 意图日志（RT-11：每次新增与状态变化均入审计链）

    private string BeginIntent(Microsoft.Data.Sqlite.SqliteTransaction? tx, IntentKind kind, object payload)
    {
        var id = NewId("I");
        var now = GuardDb.Ts(Now);
        var payloadJson = JsonSerializer.Serialize(payload, RelaxedJsonOptions);
        if (tx != null)
        {
            _db.Exec("INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES($i,$k,$p,'begun',$a,$a)", tx,
                ("$i", id), ("$k", kind.ToString()), ("$p", payloadJson), ("$a", now));
            _audit.Append(tx, "intent_begun", "guard", new { intent_id = id, kind = kind.ToString(), payload_json = payloadJson, created_at = now });
            return id;
        }

        using var ownTx = _db.Begin();
        _db.Exec("INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES($i,$k,$p,'begun',$a,$a)", ownTx,
            ("$i", id), ("$k", kind.ToString()), ("$p", payloadJson), ("$a", now));
        _audit.Append(ownTx, "intent_begun", "guard", new { intent_id = id, kind = kind.ToString(), payload_json = payloadJson, created_at = now });
        ownTx.Commit();
        _audit.FlushAnchor();
        return id;
    }

    private void EndIntent(Microsoft.Data.Sqlite.SqliteTransaction? tx, string id, string outcome)
    {
        var state = outcome == "done" ? "done" : "aborted";
        var now = GuardDb.Ts(Now);
        if (tx != null)
        {
            _db.Exec("UPDATE intents SET state=$s, outcome=$o, updated_at=$a WHERE id=$i", tx,
                ("$s", state), ("$o", outcome), ("$a", now), ("$i", id));
            _audit.Append(tx, "intent_ended", "guard", new { intent_id = id, state, outcome });
            return;
        }

        using var ownTx = _db.Begin();
        _db.Exec("UPDATE intents SET state=$s, outcome=$o, updated_at=$a WHERE id=$i", ownTx,
            ("$s", state), ("$o", outcome), ("$a", now), ("$i", id));
        _audit.Append(ownTx, "intent_ended", "guard", new { intent_id = id, state, outcome });
        ownTx.Commit();
        _audit.FlushAnchor();
    }

    /// <summary>单步动作：写意图（单独提交）→ 执行 → 结束意图并审计（一个事务）。动手前检查紧急停止标记。</summary>
    private void RunWithIntent(IntentKind kind, object payload, string fault, Action act, string auditKind, object auditPayload)
    {
        ThrowIfEmergencyStopped();
        var id = BeginIntent(null, kind, payload);
        _svc.Faults.Hit(fault + ".after_intent");
        try
        {
            ThrowIfEmergencyStopped();
            act();
        }
        catch
        {
            EndIntent(null, id, "failed");
            throw;
        }

        _svc.Faults.Hit(fault + ".after_io");
        using var tx = _db.Begin();
        EndIntent(tx, id, "done");
        _audit.Append(tx, auditKind, "guard", auditPayload);
        tx.Commit();
        _audit.FlushAnchor();
    }
}
