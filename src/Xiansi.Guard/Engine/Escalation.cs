using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

/// <summary>越权请求卡片里记下的目标快照：执行前必须与之一致，否则作废。</summary>
public sealed record TargetSnap
{
    public required string Arg { get; init; }
    public required string Path { get; init; }
    public required bool Existed { get; init; }
    public bool IsDir { get; init; }
    public string FileId { get; init; } = "";
    public long Size { get; init; }
    public long LastWrite { get; init; }
    public string Hash { get; init; } = "";
    /// <summary>目标不存在时（新建、移动目的地）：父目录的文件 ID。</summary>
    public string ParentFileId { get; init; } = "";
    public string Zone { get; init; } = "";
}

/// <summary>动作超出分区权限：由流水线抛出，调用入口据此生成越权请求卡片（不执行任何 IO）。</summary>
internal sealed class EscalationRequired(string code, IReadOnlyList<TargetSnap> targets) : Exception(code)
{
    public string Code { get; } = code;
    public IReadOnlyList<TargetSnap> Targets { get; } = targets;
}

/// <summary>已获批准的越权动作执行前，发现目标变了。</summary>
internal sealed class EscalationTargetChanged(string why) : Exception(why)
{
    public string Why { get; } = why;
}

public sealed partial class GuardEngine
{
    private const int ContentPreviewMaxBytes = 2048;

    /// <summary>正在执行一张已获批准的越权卡片时，这里是卡片记下的目标快照（只在串行门内设置）。</summary>
    private Dictionary<string, TargetSnap>? _approvedTargets;

    private bool InApprovedRun => _approvedTargets != null;

    /// <summary>
    /// 越权判定（流水线第 3 步的后半）：矩阵给出 Escalate 时，正常调用抛出 <see cref="EscalationRequired"/>；
    /// 执行已获批准的卡片时把分区判定换成「已获批准」，但目标必须与卡片记下的一致。
    /// </summary>
    private Verdict Escalation(Verdict v, GuardAction action, params (string Arg, ResolvedPath Rp, ZoneInfo Zone)[] targets)
    {
        if (InApprovedRun)
        {
            foreach (var t in targets)
            {
                VerifyApproved(action, t.Rp);
            }

            if (v.Kind == VerdictKind.Escalate)
            {
                return new Verdict(action == GuardAction.WriteFile ? VerdictKind.AllowWithSnapshot : VerdictKind.Allow, "approved");
            }

            return v;
        }

        if (v.Kind == VerdictKind.Escalate && action != GuardAction.RequestDelete)
        {
            throw new EscalationRequired(v.Code, [.. targets.Select(t => Snap(action, t.Arg, t.Rp, t.Zone))]);
        }

        return v;
    }

    private TargetSnap Snap(GuardAction action, string arg, ResolvedPath rp, ZoneInfo zone)
    {
        if (!rp.Exists)
        {
            var parent = _svc.Fs.Probe(rp.Path.Prefix(rp.Path.Segments.Count - 1));
            return new TargetSnap { Arg = arg, Path = rp.FullPath, Existed = false, ParentFileId = parent.FileId, Zone = zone.Zone.ToString() };
        }

        var info = rp.Info!;
        var hash = "";
        if (info.IsDirectory)
        {
            // RT-07a：目录移动（例如自由区成果交付到桌面）必须记录并重算整个目录的内容清单哈希，防止批准前换掉里面内容
            if (action == GuardAction.Move)
            {
                hash = _svc.Fs.HashDirectoryManifest(rp.FullPath, _settings.DirManifestMax, EmergencyStopToken);
            }
        }
        else
        {
            try
            {
                using var h = _svc.Fs.OpenVerified(rp.FullPath, info.FileId, HandleAccess.ReadShared);
                hash = _svc.Fs.HashContent(h, EmergencyStopToken);
            }
            catch (GuardIoException)
            {
                hash = "unavailable";
            }
        }

        return new TargetSnap
        {
            Arg = arg,
            Path = rp.FullPath,
            Existed = true,
            IsDir = info.IsDirectory,
            FileId = info.FileId,
            Size = info.IsDirectory ? 0 : info.Size,
            LastWrite = info.IsDirectory ? 0 : info.LastWriteUtcTicks,
            Hash = hash,
            Zone = zone.Zone.ToString(),
        };
    }

    /// <summary>目标是否仍是批准时的那一个（文件：身份 + 大小 + 修改时间 + 内容；目录移动：身份 + 完整目录清单；不存在的目标：仍不存在且父目录没换）。</summary>
    private void VerifyApproved(GuardAction action, ResolvedPath rp)
    {
        if (!_approvedTargets!.TryGetValue(rp.FullPath, out var s))
        {
            throw new EscalationTargetChanged("path_not_in_approval");
        }

        if (s.Existed != rp.Exists)
        {
            throw new EscalationTargetChanged("existence_changed");
        }

        if (!s.Existed)
        {
            var parent = _svc.Fs.Probe(rp.Path.Prefix(rp.Path.Segments.Count - 1));
            if (parent.FileId != s.ParentFileId)
            {
                throw new EscalationTargetChanged("parent_changed");
            }

            return;
        }

        var now = Snap(action, s.Arg, rp, new ZoneInfo(Zone.Z0Forbidden, null));
        if (now.Hash == "unavailable")
        {
            // 文件正被别的程序独占：核对不了，不算目标变了，按可重试的失败处理（卡片回到待批准）
            throw new GuardIoException(IoCodes.InUse);
        }

        if (now.FileId != s.FileId || now.IsDir != s.IsDir || now.Size != s.Size || now.LastWrite != s.LastWrite || now.Hash != s.Hash)
        {
            throw new EscalationTargetChanged("target_changed");
        }
    }

    // ------------------------------------------------------------------ 生成卡片

    private ToolOutcome CreateEscalationCard(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx, EscalationRequired er)
    {
        // 和删除申请共用「1 小时内的卡片申请」熔断
        var hourAgo = GuardDb.Ts(Now - TimeSpan.FromHours(1));
        var count = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM delete_requests WHERE at > $a", null, ("$a", hourAgo)), CultureInfo.InvariantCulture);
        if (QuotaPolicy.CheckDelete(count, _settings.Limits) == QuotaOutcome.TripDeleteFlood)
        {
            Trip(BreakerDeleteFlood, $"{count + 1} card requests within 1h");
            return ToolOutcome.Denied("breaker_tripped", BreakerDeleteFlood);
        }

        _db.Exec("INSERT INTO delete_requests(at) VALUES($a)", null, ("$a", GuardDb.Ts(Now)));

        // 卡片里存规范化后的路径
        var stored = new Dictionary<string, JsonElement>(args ?? new Dictionary<string, JsonElement>(), StringComparer.Ordinal);
        foreach (var t in er.Targets)
        {
            stored[t.Arg] = JsonSerializer.SerializeToElement(t.Path);
        }

        var primary = er.Targets[0];
        var primaryZone = Enum.Parse<Zone>(primary.Zone);
        var reason = stored.TryGetValue("reason", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString()! : "（未说明理由）";
        var summary = BuildActionSummary(def.Name, stored, er.Targets, primaryZone, out var exceedsNonFreeSnapshot);
        var note = er.Code;
        if (exceedsNonFreeSnapshot)
        {
            note = Append(note, "snapshot_required");
        }

        var payload = JsonSerializer.Serialize(new
        {
            tool = def.Name,
            args = stored,
            targets = er.Targets,
            summary,
            session = ctx.SessionId,
            pid = ctx.Pid,
        });
        var card = new CardRow
        {
            Id = NewId("E"),
            Kind = CardKind.Escalation,
            State = CardState.Pending,
            Action = CardAction.None,
            BatchId = BatchFor(ctx.SessionId),
            OriginalPath = primary.Path,
            CurrentPath = primary.Path,
            Location = CardLocation.InPlace,
            IsDir = primary.IsDir,
            Reason = reason,
            Zone = primaryZone,
            Ext = primary.IsDir ? "" : Path.GetExtension(primary.Path).ToLowerInvariant(),
            Fp = new Fingerprint(0, primary.FileId, primary.Size, primary.LastWrite, primary.Hash),
            CreatedAt = Now,
            Note = note,
            Origin = "escalation:" + def.Name,
            Payload = payload,
        };
        using (var tx = _db.Begin())
        {
            InsertCardRow(tx, card);
            _audit.Append(tx, "escalation_requested", "brain:" + ctx.Pid, new { card_id = card.Id, tool = def.Name, code = er.Code, targets = er.Targets.Select(t => t.Path), reason });
            tx.Commit();
            _audit.FlushAnchor();
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["status"] = "pending_approval",
            ["kind"] = "escalation",
            ["card_id"] = card.Id,
            ["batch_id"] = card.BatchId,
            ["code"] = er.Code,
            ["paths"] = new JsonArray([.. er.Targets.Select(t => (JsonNode)t.Path)]),
        });
    }

    /// <summary>生成越权卡片的完整结构化动作摘要（RT-04、RT-08）：目的地、写入内容预览/字节数/SHA-256、快照与后果代码。</summary>
    private JsonObject BuildActionSummary(
        string tool,
        Dictionary<string, JsonElement> stored,
        IReadOnlyList<TargetSnap> targets,
        Zone primaryZone,
        out bool exceedsNonFreeSnapshot)
    {
        exceedsNonFreeSnapshot = false;
        var primary = targets[0];
        var dst = targets.Count > 1 ? targets[1] : null;
        Zone? dstZone = dst != null ? Enum.Parse<Zone>(dst.Zone) : null;

        var targetNodes = new JsonArray();
        foreach (var t in targets)
        {
            targetNodes.Add(new JsonObject
            {
                ["arg"] = t.Arg,
                ["path"] = t.Path,
                ["zone"] = t.Zone,
                ["exists"] = t.Existed,
                ["is_dir"] = t.IsDir,
                ["size"] = t.Size,
            });
        }

        var summary = new JsonObject
        {
            ["tool"] = tool,
            ["targets"] = targetNodes,
        };

        if (tool == "move" && dst != null)
        {
            summary["source"] = primary.Path;
            summary["source_zone"] = primary.Zone;
            summary["destination"] = dst.Path;
            summary["destination_zone"] = dst.Zone;
        }

        string? writeMode = null;
        var exceedsSnap = false;
        if (tool is "write_text" or "create_new_file")
        {
            var content = stored.TryGetValue("content", out var cv) && cv.ValueKind == JsonValueKind.String ? cv.GetString()! : "";
            var bytes = Encoding.UTF8.GetBytes(content);
            var preview = PreviewUtf8(content, ContentPreviewMaxBytes, out var truncated);
            var sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));
            writeMode = tool == "write_text" && stored.TryGetValue("mode", out var mv) && mv.ValueKind == JsonValueKind.String
                ? mv.GetString()!
                : "create_new";
            var willOverwrite = tool == "write_text" && writeMode == "overwrite";

            summary["write_mode"] = writeMode;
            summary["content_preview"] = preview;
            summary["content_bytes"] = bytes.Length;
            summary["content_truncated"] = truncated;
            summary["content_sha256"] = sha256;
            summary["will_overwrite"] = willOverwrite;

            if (tool == "write_text")
            {
                exceedsSnap = primary.Size > _settings.SnapshotMaxBytes;
                exceedsNonFreeSnapshot = exceedsSnap && primaryZone != Zone.Z3Free;
                summary["snapshot_status"] = exceedsSnap
                    ? (primaryZone == Zone.Z3Free ? "skipped_above_limit" : "snapshot_required")
                    : "will_snapshot";
                summary["snapshot_retention_until"] = (Now + _settings.SnapshotRetention).ToString("O");
                summary["snapshot_policy"] = primaryZone == Zone.Z3Free
                    ? "free_zone_purge_after_retention"
                    : "non_free_recycled_after_retention";
            }
        }

        var consequences = DisplaySanitizer.ClassifyConsequences(
            tool, primary.Path, primaryZone, dst?.Path, dstZone, writeMode, exceedsSnap);
        summary["consequences"] = new JsonArray([.. consequences.Select(c => (JsonNode)c)]);
        return summary;
    }

    private static string PreviewUtf8(string content, int maxBytes, out bool truncated)
    {
        var bytes = Encoding.UTF8.GetBytes(content);
        if (bytes.Length <= maxBytes)
        {
            truncated = false;
            return content;
        }

        truncated = true;
        var len = maxBytes;
        // 避免在多字节 UTF-8 字符中间截断（跳过尾部续字节 10xxxxxx）
        while (len > 0 && (bytes[len] & 0xC0) == 0x80)
        {
            len--;
        }

        return Encoding.UTF8.GetString(bytes, 0, len);
    }

    // ------------------------------------------------------------------ 执行（只经审批管道）

    private ToolOutcome ExecuteEscalation(CardRow card, CardEvent ev, string actor)
    {
        var step = CardMachine.Next(card.State, card.Location, card.Action, ev, card.IsDir, CardKind.Escalation);
        if (step == null)
        {
            return ToolOutcome.Denied("invalid_transition", $"{card.State} + {ev}");
        }

        if (step.State != CardState.Executing)
        {
            var done = card with { State = step.State, Action = step.Action };
            using var tx = _db.Begin();
            UpdateCard(tx, done);
            Decide(tx, done, ev.ToString(), actor, step.State.ToString());
            _audit.Append(tx, "escalation_" + ev.ToString().ToLowerInvariant(), actor, new { card_id = card.Id, state = step.State.ToString() });
            tx.Commit();
            _audit.FlushAnchor();
            var b = done.ToJson();
            b["status"] = done.State.ToString();
            return ToolOutcome.Ok(b);
        }

        // 紧急停止、完整性锁定时不执行（卡片保持待批准）
        if (IsEmergencyStoppedFast())
        {
            return ToolOutcome.Denied(ModeMachine.Stopped);
        }

        if (ModeMachine.BlockReason(TickMode()) is { } block)
        {
            return ToolOutcome.Denied(block);
        }

        using var doc = JsonDocument.Parse(card.Payload!);
        var p = doc.RootElement;
        var def = GuardTools.Find(p.GetProperty("tool").GetString()!)!;
        var args = p.GetProperty("args").EnumerateObject().ToDictionary(x => x.Name, x => x.Value.Clone(), StringComparer.Ordinal);
        var targets = JsonSerializer.Deserialize<List<TargetSnap>>(p.GetProperty("targets").GetRawText())!;
        var ctx = new CallerContext("approval", p.GetProperty("session").GetString()!, p.GetProperty("pid").GetInt32());

        var executing = card with { State = CardState.Executing, Action = step.Action };
        using (var tx = _db.Begin())
        {
            if (IsEmergencyStoppedFast())
            {
                return ToolOutcome.Denied(ModeMachine.Stopped);
            }

            UpdateCard(tx, executing);
            Decide(tx, executing, ev.ToString(), actor, "executing");
            tx.Commit();
        }

        ToolOutcome outcome;
        string? changed = null;
        _approvedTargets = targets.ToDictionary(t => t.Path, StringComparer.OrdinalIgnoreCase);
        try
        {
            ThrowIfEmergencyStopped();
            // 重新走一遍完整流水线：参数校验 → 规范化与链接检查 → 分区（换成「已获批准」）→ 目标核对 → 执行 → 核验 → 审计
            outcome = def.Name == "run_command"
                ? ExecuteApprovedRunCommand(p, args)
                : def.Schema.Validate(args) is { } err ? ToolOutcome.Denied("invalid_args", err) : def.Handler(this, new ToolArgs(args), ctx);
        }
        catch (EscalationTargetChanged ex)
        {
            changed = ex.Why;
            outcome = ToolOutcome.Denied("escalation_target_changed", ex.Why);
        }
        catch (GuardIoException ex)
        {
            outcome = ToolOutcome.Denied(ex.Code);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or Microsoft.Data.Sqlite.SqliteException)
        {
            // RT-15：快照磁盘满、SQLite 异常等意外错误按可重试失败回退到 Pending，绝不让卡片卡在 Executing
            outcome = ToolOutcome.Denied("internal_error", ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            _approvedTargets = null;
        }

        var evDone = outcome.IsError
            ? (changed != null || IsTargetChange(outcome.Code) ? CardEvent.Mismatch : CardEvent.Failed)
            : CardEvent.Succeeded;
        var next = CardMachine.Next(CardState.Executing, executing.Location, executing.Action, evDone, executing.IsDir, CardKind.Escalation)!;
        var final = executing with
        {
            State = next.State,
            Action = CardAction.None,
            LastError = outcome.IsError ? outcome.Code + (changed != null ? ":" + changed : "") : null,
            Result = outcome.Body.ToJsonString(),
        };
        using (var tx = _db.Begin())
        {
            UpdateCard(tx, final);
            Decide(tx, final, "executed", actor, final.State.ToString());
            _audit.Append(tx, "escalation_" + final.State.ToString().ToLowerInvariant(), actor, new { card_id = card.Id, tool = def.Name, code = outcome.Code });
            tx.Commit();
            _audit.FlushAnchor();
        }

        var body = final.ToJson();
        body["status"] = final.State.ToString();
        body["result"] = outcome.Body.DeepClone();
        return new ToolOutcome(outcome.IsError, body);
    }

    /// <summary>执行时的拒绝代码意味着「目标变了」（链接、硬链接、路径写法、换成了自身文件等）：作废而不是回到待批准。</summary>
    private static bool IsTargetChange(string code) =>
        code.StartsWith("path_", StringComparison.Ordinal)
        || code is ActionMatrix.SelfDenied or ActionMatrix.ZoneRootDenied or IoCodes.Exists or IoCodes.NotFound
            or "escalation_target_changed" or "not_a_directory" or "is_a_directory";

    // ------------------------------------------------------------------ 大脑一侧：只读查询

    internal ToolOutcome ToolCardStatus(ToolArgs a)
    {
        var card = LoadCard(a.Str("card_id"));
        if (card == null)
        {
            return ToolOutcome.Denied("card_not_found");
        }

        var body = card.ToJson();
        if (card.Result != null)
        {
            body["result"] = JsonNode.Parse(card.Result);
        }

        return ToolOutcome.Ok(body);
    }

    /// <summary>
    /// RT-M7-14：审批确认 <c>cards.confirm</c> 时，若目标为 <c>run_command</c> 关键权限卡片，
    /// 仅在 <c>_gate</c> 锁内完成状态转换与落库，将命令执行（最长 300s）移出 <c>_gate</c>，
    /// 避免阻塞急停、状态查询及其他并发工具调用。
    /// </summary>
    private ToolOutcome ApproveCardConfirmOutsideGateIfCommand(IReadOnlyDictionary<string, JsonElement>? rawArgs)
    {
        var a = new ToolArgs(rawArgs);
        var cardId = a.Str("card_id");
        var isPermanent = a.OptBool("permanent") == true;

        CardRow executing = null!;
        Policy.Commands.CommandShell shell = default;
        string command = string.Empty;
        string workingDir = string.Empty;
        int timeoutSec = 0;
        List<Policy.Commands.ScriptRef> scripts = [];
        CardRow? biliCard = null;

        lock (_gate)
        {
            if (isPermanent)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ApCard(cardId, CardEvent.RequestPermanent, null));
            }

            var card = LoadCard(cardId);
            if (card == null)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied("card_not_found"));
            }

            if (card.Kind == CardKind.Escalation
                && (string.Equals(card.Origin, BiliOriginVideoPublish, StringComparison.Ordinal)
                    || string.Equals(card.Origin, BiliOriginCoin, StringComparison.Ordinal)))
            {
                biliCard = card;
                executing = card;
                shell = default;
                command = string.Empty;
                workingDir = string.Empty;
                timeoutSec = 0;
            }
            else if (card.Kind != CardKind.Escalation || !string.Equals(card.Origin, "escalation:run_command", StringComparison.Ordinal))
            {
                ToolOutcome nonCmdOutcome;
                try
                {
                    nonCmdOutcome = ExecuteCard(card, CardEvent.Confirm, ShellActor, null);
                }
                catch (GuardIoException ex)
                {
                    nonCmdOutcome = ToolOutcome.Denied(ex.Code);
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or JsonException or Microsoft.Data.Sqlite.SqliteException)
                {
                    nonCmdOutcome = ToolOutcome.Denied("internal_error", ex.GetType().Name + ": " + ex.Message);
                }

                return FinalizeApprovalAudit("cards.confirm", rawArgs, nonCmdOutcome);
            }

            if (biliCard == null)
            {
                var step = CardMachine.Next(card.State, card.Location, card.Action, CardEvent.Confirm, card.IsDir, CardKind.Escalation);
            if (step == null)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied("invalid_state", card.State.ToString()));
            }

            if (step.State != CardState.Executing)
            {
                var done = card with { State = step.State, Action = step.Action };
                using var tx = _db.Begin();
                UpdateCard(tx, done);
                Decide(tx, done, CardEvent.Confirm.ToString(), ShellActor, step.State.ToString());
                _audit.Append(tx, "escalation_confirm", ShellActor, new { card_id = card.Id, state = step.State.ToString() });
                tx.Commit();
                _audit.FlushAnchor();
                var b = done.ToJson();
                b["status"] = done.State.ToString();
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Ok(b));
            }

            if (IsEmergencyStoppedFast())
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(ModeMachine.Stopped));
            }

            var mode = TickMode();
            if (ModeMachine.BlockReason(mode) is { } block)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(block));
            }

            if (mode.Mode != PermissionMode.FullAccess)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(ActionMatrix.RequiresFullAccess));
            }

            if (_svc.CommandExecutor == null)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(ActionMatrix.NotImplemented));
            }

            using var doc = JsonDocument.Parse(card.Payload!);
            var p = doc.RootElement;
            var cmdArgs = p.GetProperty("args").EnumerateObject().ToDictionary(x => x.Name, x => x.Value.Clone(), StringComparer.Ordinal);
            var ca = new ToolArgs(cmdArgs);
            command = ca.Str("command");
            shell = ParseCommandShell(ca.OptStr("shell"));
            workingDir = ca.Str("working_dir");
            timeoutSec = (int)Math.Clamp(ca.OptInt("timeout_seconds") ?? 60, 1, 300);

            scripts = [];
            if (p.TryGetProperty("scripts", out var scriptsEl) && scriptsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in scriptsEl.EnumerateArray())
                {
                    var sp = item.TryGetProperty("path", out var pEl) ? pEl.GetString() : null;
                    var sha = item.TryGetProperty("sha256", out var hEl) ? hEl.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(sp) && !string.IsNullOrWhiteSpace(sha))
                    {
                        scripts.Add(new Policy.Commands.ScriptRef(sp, Exists: true, Size: 0, Sha256: sha, FromInternet: false, Policy.Commands.ScriptVerdict.Clean));
                    }
                }
            }

            executing = card with { State = CardState.Executing, Action = step.Action };
            using (var tx = _db.Begin())
            {
                if (IsEmergencyStoppedFast())
                {
                    return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(ModeMachine.Stopped));
                }

                UpdateCard(tx, executing);
                Decide(tx, executing, CardEvent.Confirm.ToString(), ShellActor, "executing");
                tx.Commit();
            }
            }
        }

        if (biliCard != null)
        {
            return ApproveBilibiliCardOutsideGate(biliCard, rawArgs);
        }

        // 在 _gate 锁外执行命令，不阻塞急停、其他工具与审批调用
        ToolOutcome outcome;
        string? changed = null;
        try
        {
            ThrowIfEmergencyStopped();
            outcome = ExecuteCommandWithScriptLocks(shell, command, workingDir, timeoutSec, scripts, []);
            if (outcome.IsError && outcome.Code == "script_toctou_mismatch")
            {
                changed = "script_toctou_mismatch";
                outcome = ToolOutcome.Denied("escalation_target_changed", "script_toctou_mismatch");
            }
        }
        catch (GuardIoException ex)
        {
            outcome = ToolOutcome.Denied(ex.Code);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or Microsoft.Data.Sqlite.SqliteException)
        {
            outcome = ToolOutcome.Denied("internal_error", ex.GetType().Name + ": " + ex.Message);
        }

        lock (_gate)
        {
            var evDone = outcome.IsError
                ? (changed != null || IsTargetChange(outcome.Code) ? CardEvent.Mismatch : CardEvent.Failed)
                : CardEvent.Succeeded;
            var next = CardMachine.Next(CardState.Executing, executing.Location, executing.Action, evDone, executing.IsDir, CardKind.Escalation)!;
            var final = executing with
            {
                State = next.State,
                Action = CardAction.None,
                LastError = outcome.IsError ? outcome.Code + (changed != null ? ":" + changed : "") : null,
                Result = outcome.Body.ToJsonString(),
            };
            using (var tx = _db.Begin())
            {
                UpdateCard(tx, final);
                Decide(tx, final, "executed", ShellActor, final.State.ToString());
                _audit.Append(tx, "escalation_" + final.State.ToString().ToLowerInvariant(), ShellActor, new { card_id = executing.Id, tool = "run_command", code = outcome.Code });
                tx.Commit();
                _audit.FlushAnchor();
            }

            var body = final.ToJson();
            body["status"] = final.State.ToString();
            body["result"] = outcome.Body.DeepClone();
            return FinalizeApprovalAudit("cards.confirm", rawArgs, new ToolOutcome(outcome.IsError, body));
        }
    }
}
