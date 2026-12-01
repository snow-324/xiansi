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
        lock (_gate)
        {
            var outcome = CallToolCore(name, args, ctx);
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

            if (outcome.IsError)
            {
                NoteError(name, outcome.Code);
            }

            return outcome;
        }
    }

    private ToolOutcome CallToolCore(string name, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var def = GuardTools.Find(name);
        if (def == null)
        {
            return ToolOutcome.Denied("unknown_tool");
        }

        // 1. 严格校验参数（不依赖 SDK）
        if (args != null && JsonSerializer.SerializeToUtf8Bytes(args).Length > ArgSchema.MaxTotalBytes)
        {
            return ToolOutcome.Denied("invalid_args", "arguments too large");
        }

        var err = def.Schema.Validate(args);
        if (err != null)
        {
            return ToolOutcome.Denied("invalid_args", err);
        }

        // 模式：到期自动回到沙箱；紧急停止、完整性锁定时一律拒绝
        var mode = TickMode();
        var block = ModeMachine.BlockReason(mode);
        if (block != null)
        {
            return ToolOutcome.Denied(block);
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

            // 7. 游戏检查（M1 留接口）
            if (_svc.Game.IsUserGaming())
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
        if (code is not ("breaker_tripped" or "rate_limited" or ModeMachine.Stopped or ModeMachine.Locked)
            && QuotaPolicy.CheckError(w.Count(now), _settings.Limits) == QuotaOutcome.TripRepeatedError
            && !IsTripped(BreakerRepeatedError))
        {
            Trip(BreakerRepeatedError, key);
        }
    }

    private static JsonObject Summarize(IReadOnlyDictionary<string, JsonElement>? args)
    {
        var o = new JsonObject();
        if (args == null)
        {
            return o;
        }

        foreach (var (k, v) in args.Take(16))
        {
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

    // ------------------------------------------------------------------ 意图日志

    private string BeginIntent(Microsoft.Data.Sqlite.SqliteTransaction? tx, IntentKind kind, object payload)
    {
        var id = NewId("I");
        var now = GuardDb.Ts(Now);
        _db.Exec("INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES($i,$k,$p,'begun',$a,$a)", tx,
            ("$i", id), ("$k", kind.ToString()), ("$p", JsonSerializer.Serialize(payload)), ("$a", now));
        return id;
    }

    private void EndIntent(Microsoft.Data.Sqlite.SqliteTransaction? tx, string id, string outcome) =>
        _db.Exec("UPDATE intents SET state=$s, outcome=$o, updated_at=$a WHERE id=$i", tx,
            ("$s", outcome == "done" ? "done" : "aborted"), ("$o", outcome), ("$a", GuardDb.Ts(Now)), ("$i", id));

    /// <summary>单步动作：写意图（单独提交）→ 执行 → 结束意图并审计（一个事务）。</summary>
    private void RunWithIntent(IntentKind kind, object payload, string fault, Action act, string auditKind, object auditPayload)
    {
        var id = BeginIntent(null, kind, payload);
        _svc.Faults.Hit(fault + ".after_intent");
        try
        {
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
