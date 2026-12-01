using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

/// <summary>卡片在库里的形态。</summary>
public sealed record CardRow
{
    public required string Id { get; init; }
    public CardKind Kind { get; init; } = CardKind.Delete;
    /// <summary>越权卡片：工具名、规范化后的参数、目标快照、调用方会话。</summary>
    public string? Payload { get; init; }
    /// <summary>越权卡片执行后的结果（大脑经 card_status 读取）。</summary>
    public string? Result { get; init; }
    public required CardState State { get; init; }
    public required CardAction Action { get; init; }
    public string? BatchId { get; init; }
    public required string OriginalPath { get; init; }
    public required string CurrentPath { get; init; }
    public required CardLocation Location { get; init; }
    public required bool IsDir { get; init; }
    public required string Reason { get; init; }
    public required Zone Zone { get; init; }
    public required string Ext { get; init; }
    public required Fingerprint Fp { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public string? TicketId { get; init; }
    public string? Note { get; init; }
    public string? LastError { get; init; }
    public string? PermanentNonce { get; init; }
    public bool Reminded { get; init; }
    public string? SupersededBy { get; init; }
    public required string Origin { get; init; }

    public JsonObject ToJson()
    {
        var warnings = new HashSet<string>(StringComparer.Ordinal);
        var shownOrig = DisplaySanitizer.SanitizePath(OriginalPath, out var wOrig);
        var shownCur = DisplaySanitizer.SanitizePath(CurrentPath, out var wCur);
        var shownReason = DisplaySanitizer.SanitizeReason(Reason, out var wReason);
        warnings.UnionWith(wOrig);
        warnings.UnionWith(wCur);
        warnings.UnionWith(wReason);

        var obj = new JsonObject
        {
            ["card_id"] = Id,
            ["kind"] = Kind == CardKind.Escalation ? "escalation" : "delete",
            ["state"] = State.ToString(),
            ["batch_id"] = BatchId,
            ["original_path"] = shownOrig,
            ["current_path"] = shownCur,
            ["location"] = Location.ToString(),
            ["is_dir"] = IsDir,
            ["reason"] = shownReason,
            ["zone"] = Zone.ToString(),
            ["size"] = Fp.Size,
            ["last_write_utc"] = new DateTimeOffset(Fp.LastWriteUtcTicks, TimeSpan.Zero).ToString("O"),
            ["created_at"] = CreatedAt.ToString("O"),
            ["origin"] = Origin,
            ["ticket_id"] = TicketId,
            ["note"] = Note,
            ["last_error"] = LastError,
            ["reminder_due"] = Reminded,
            ["superseded_by"] = SupersededBy,
        };

        if (Kind == CardKind.Escalation && Payload != null)
        {
            var actionObj = BuildDisplayAction(Payload, warnings);
            if (actionObj != null)
            {
                obj["action"] = actionObj;
            }
        }
        else if (Kind == CardKind.Delete && Result != null)
        {
            try
            {
                obj["recycle_receipt"] = JsonNode.Parse(Result);
            }
            catch (JsonException)
            {
            }
        }

        obj["display_warnings"] = new JsonArray([.. warnings.OrderBy(x => x, StringComparer.Ordinal).Select(w => (JsonNode)w)]);
        return obj;
    }

    private static JsonObject? BuildDisplayAction(string payloadJson, HashSet<string> warnings)
    {
        try
        {
            var root = JsonNode.Parse(payloadJson)?.AsObject();
            if (root == null || root["summary"] is not JsonObject rawSummary)
            {
                return null;
            }

            var summary = rawSummary.DeepClone().AsObject();
            SanitizePathProp(summary, "source", warnings);
            SanitizePathProp(summary, "destination", warnings);
            if (summary["targets"] is JsonArray targets)
            {
                foreach (var item in targets)
                {
                    if (item is JsonObject t)
                    {
                        SanitizePathProp(t, "path", warnings);
                    }
                }
            }

            return summary;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void SanitizePathProp(JsonObject obj, string prop, HashSet<string> warnings)
    {
        if (obj[prop] is JsonValue v && v.TryGetValue<string>(out var raw))
        {
            obj[prop] = DisplaySanitizer.SanitizePath(raw, out var w);
            warnings.UnionWith(w);
        }
    }
}

internal sealed class FingerprintMismatchException(string diff) : Exception(diff)
{
    public string Diff { get; } = diff;
}

public sealed partial class GuardEngine
{
    // ------------------------------------------------------------------ request_delete_file

    internal ToolOutcome ToolRequestDelete(ToolArgs a, CallerContext ctx)
    {
        var deny = Gate(a.Str("path"), false, GuardAction.RequestDelete, out var rp, out var zone, out var verdict);
        if (deny != null)
        {
            return deny;
        }

        var reason = a.Str("reason");
        if (verdict.Kind == VerdictKind.AllowWithSnapshot)
        {
            return SnapshotDelete(rp, zone);
        }

        // 只读区、禁区（非自身）的删除：同样出删除卡片（不走自动规则，也不预隔离），注明越权
        var beyondZone = verdict.Kind == VerdictKind.Escalate;

        // 1 小时内申请删除超过上限即熔断
        var hourAgo = GuardDb.Ts(Now - TimeSpan.FromHours(1));
        var count = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM delete_requests WHERE at > $a", null, ("$a", hourAgo)), CultureInfo.InvariantCulture);
        if (QuotaPolicy.CheckDelete(count, _settings.Limits) == QuotaOutcome.TripDeleteFlood)
        {
            Trip(BreakerDeleteFlood, $"{count + 1} delete requests within 1h");
            return ToolOutcome.Denied("breaker_tripped", BreakerDeleteFlood);
        }

        _db.Exec("INSERT INTO delete_requests(at) VALUES($a)", null, ("$a", GuardDb.Ts(Now)));

        var fp = ComputeFingerprint(rp);
        var mode = TickMode().Mode;
        var semantic = _svc.Reviewer.Review(new SemanticReviewRequest("delete", rp.FullPath, reason, null));
        var semanticBlocks = semantic is SemanticVerdict.Block or SemanticVerdict.Unsure;

        var ticketId = a.OptStr("ticket_id");
        string origin = "card";
        string? note = semanticBlocks ? "semantic_review_flagged" : null;
        if (beyondZone)
        {
            note = Append(note, "beyond_zone:" + verdict.Code);
        }

        var autoExecute = false;
        if (ticketId != null)
        {
            var t = LoadTicket(ticketId);
            var ticketSemantic = semanticBlocks
                ? SemanticVerdict.Block
                : _svc.Reviewer.Review(new SemanticReviewRequest("ticket_delete", rp.FullPath, reason, t?.Text));
            var recentlyMoved = WasRecentlyMovedByGuard(rp, _settings.GuardMoveTicketWindow);
            var check = TicketPolicy.Check(t, rp.FullPath, zone.Zone, mode, Now, ticketSemantic, rp.IsDirectory, recentlyMoved);
            if (check == TicketCheck.Approved)
            {
                origin = "ticket:" + t!.Id;
                autoExecute = true;
                _db.Exec("UPDATE tickets SET used_count=used_count+1 WHERE id=$i", null, ("$i", t.Id));
            }
            else
            {
                note = Append(note, "ticket_rejected:" + check);
                AuditNow("ticket_rejected", "guard", new { ticket_id = ticketId, path = rp.FullPath, check = check.ToString() });
            }
        }
        else if (!semanticBlocks && !beyondZone && MatchRule(rp, zone, fp) is { } rule)
        {
            origin = "auto_rule:" + rule.Id;
            autoExecute = true;
        }

        var card = InsertCard(rp, zone, fp, reason, origin, ticketId, note, BatchFor(ctx.SessionId));
        if (autoExecute)
        {
            var r = ExecuteCard(card, CardEvent.Confirm, origin, null);
            var body = r.Body;
            body["auto"] = origin;
            return r;
        }

        if (_db.GetMeta("pre_quarantine") == "1" && !beyondZone)
        {
            card = PreQuarantine(card);
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["card_id"] = card.Id,
            ["batch_id"] = card.BatchId,
            ["status"] = "pending_confirmation",
            ["location"] = card.Location.ToString(),
            ["note"] = card.Note,
        });
    }

    private ToolOutcome SnapshotDelete(ResolvedPath rp, ZoneInfo zone)
    {
        if (rp.Info!.VolumeSerial != _snapshotVolume)
        {
            return ToolOutcome.Denied("snapshot_store_other_volume");
        }

        if (rp.IsDirectory)
        {
            _svc.Fs.HashDirectoryManifest(rp.FullPath, _settings.DirManifestMax);
        }

        var target = NewSnapshotPath(rp.LeafName);
        RunWithIntent(IntentKind.SnapshotDelete, new { source = rp.FullPath, target, file_id = rp.Info.FileId }, "zdelete", () =>
        {
            using var h = _svc.Fs.OpenVerified(rp.FullPath, rp.Info.FileId, HandleAccess.Delete);
            _svc.Fs.Rename(h, target, replace: false);
        }, "free_zone_deleted", new { path = rp.FullPath, snapshot = target });
        RecordSnapshot(rp.FullPath, target, "delete", rp.Info.Size, zone.Zone);
        return ToolOutcome.Ok(new JsonObject { ["status"] = "deleted_with_snapshot", ["path"] = rp.FullPath, ["zone"] = zone.Zone.ToString() });
    }

    /// <summary>指纹：打开时只共享读（别人正在写就报「文件被占用」）。</summary>
    private Fingerprint ComputeFingerprint(ResolvedPath rp)
    {
        using var h = _svc.Fs.OpenVerified(rp.FullPath, rp.Info!.FileId, rp.IsDirectory ? HandleAccess.ReadShared : HandleAccess.ReadExclusive);
        return FingerprintOf(h);
    }

    private Fingerprint FingerprintOf(VerifiedHandle h)
    {
        var hash = h.Facts.IsDirectory
            ? _svc.Fs.HashDirectoryManifest(h.Path, _settings.DirManifestMax)
            : _svc.Fs.HashContent(h);
        return new Fingerprint(h.Facts.VolumeSerial, h.Facts.FileId, h.Facts.Size, h.Facts.LastWriteUtcTicks, hash);
    }

    private AutoRule? MatchRule(ResolvedPath rp, ZoneInfo zone, Fingerprint fp)
    {
        foreach (var r in LoadRules())
        {
            var window = TimeSpan.FromDays(Math.Max(_settings.GuardMoveRuleMinDays, r.MinAgeDays));
            var recentlyMoved = WasRecentlyMovedByGuard(rp, window);
            if (AutoRulePolicy.Matches(r, zone.Zone, rp.FullPath, rp.IsDirectory, fp.Size, new DateTimeOffset(fp.LastWriteUtcTicks, TimeSpan.Zero), Now, recentlyMoved))
            {
                return r;
            }
        }

        return null;
    }

    /// <summary>RT-09：检查目标本身、其上级目录或（当目标为目录时）其子项是否在窗口内被 Guard 移动/改名过。</summary>
    private bool WasRecentlyMovedByGuard(ResolvedPath rp, TimeSpan window)
    {
        var cutoff = GuardDb.Ts(Now - window);
        var vol = rp.Info!.VolumeSerial.ToString(CultureInfo.InvariantCulture);
        var byId = _db.Scalar("SELECT 1 FROM guard_moves WHERE volume_serial=$v AND file_id=$f AND moved_at >= $c LIMIT 1", null,
            ("$v", vol), ("$f", rp.Info.FileId), ("$c", cutoff));
        if (byId != null)
        {
            return true;
        }

        var recent = _db.Query("SELECT new_path, is_dir FROM guard_moves WHERE moved_at >= $c",
            r => (NewPath: r.GetString(0), IsDir: r.GetInt64(1) != 0), null, ("$c", cutoff));
        foreach (var (newPath, isDir) in recent)
        {
            if (isDir && ZoneMap.IsUnder(rp.FullPath, newPath))
            {
                return true;
            }

            if (rp.IsDirectory && ZoneMap.IsUnder(newPath, rp.FullPath))
            {
                return true;
            }
        }

        return false;
    }

    private string BatchFor(string session)
    {
        var now = Now;
        var rows = _db.Query("SELECT id,last_at FROM batches WHERE session=$s ORDER BY last_at DESC LIMIT 1", r => (r.GetString(0), GuardDb.ParseTs(r.GetString(1))), null, ("$s", session));
        if (rows.Count == 1 && now - rows[0].Item2 <= _settings.BatchGap)
        {
            _db.Exec("UPDATE batches SET last_at=$a WHERE id=$i", null, ("$a", GuardDb.Ts(now)), ("$i", rows[0].Item1));
            return rows[0].Item1;
        }

        var id = NewId("B");
        _db.Exec("INSERT INTO batches(id,session,created_at,last_at) VALUES($i,$s,$a,$a)", null, ("$i", id), ("$s", session), ("$a", GuardDb.Ts(now)));
        return id;
    }

    private CardRow InsertCard(ResolvedPath rp, ZoneInfo zone, Fingerprint fp, string reason, string origin, string? ticketId, string? note, string? batchId)
    {
        var card = new CardRow
        {
            Id = NewId("C"),
            State = CardState.Pending,
            Action = CardAction.None,
            BatchId = batchId,
            OriginalPath = rp.FullPath,
            CurrentPath = rp.FullPath,
            Location = CardLocation.InPlace,
            IsDir = rp.IsDirectory,
            Reason = reason,
            Zone = zone.Zone,
            Ext = rp.IsDirectory ? "" : Path.GetExtension(rp.FullPath).ToLowerInvariant(),
            Fp = fp,
            CreatedAt = Now,
            TicketId = ticketId,
            Note = note,
            Origin = origin,
        };
        using var tx = _db.Begin();
        InsertCardRow(tx, card);
        _audit.Append(tx, "card_created", "guard", new { card_id = card.Id, path = card.OriginalPath, reason, origin, note });
        tx.Commit();
        _audit.FlushAnchor();
        return card;
    }

    /// <summary>预隔离：申请时就把文件移进同卷隔离区。该卷没有隔离区就留在原地并在卡片上注明。</summary>
    private CardRow PreQuarantine(CardRow card)
    {
        if (!_quarantineByVolume.TryGetValue(card.Fp.VolumeSerial, out var qroot))
        {
            var noted = card with { Note = Append(card.Note, "no_quarantine_on_volume") };
            UpdateCard(null, noted);
            return noted;
        }

        var dir = Path.Combine(qroot, card.Id);
        Directory.CreateDirectory(dir);
        var target = dir + "\\" + Path.GetFileName(card.CurrentPath);
        var intent = BeginIntent(null, IntentKind.QuarantineMove, new { card_id = card.Id, source = card.CurrentPath, target, file_id = card.Fp.FileId });
        _svc.Faults.Hit("quarantine.after_intent");
        try
        {
            using var h = _svc.Fs.OpenVerified(card.CurrentPath, card.Fp.FileId, HandleAccess.Delete);
            _svc.Fs.Rename(h, target, replace: false);
        }
        catch (GuardIoException ex)
        {
            EndIntent(null, intent, "failed");
            var failed = card with { Note = Append(card.Note, "quarantine_failed:" + ex.Code) };
            UpdateCard(null, failed);
            return failed;
        }

        _svc.Faults.Hit("quarantine.after_move");
        var moved = card with { CurrentPath = target, Location = CardLocation.Quarantined };
        using var tx = _db.Begin();
        UpdateCard(tx, moved);
        EndIntent(tx, intent, "done");
        _audit.Append(tx, "card_quarantined", "guard", new { card_id = card.Id, from = card.CurrentPath, to = target });
        tx.Commit();
        _audit.FlushAnchor();
        return moved;
    }

    // ------------------------------------------------------------------ 卡片执行（只由审批管道、票据、自动规则驱动）

    internal ToolOutcome ExecuteCard(CardRow card, CardEvent ev, string actor, string? nonce)
    {
        if (card.Kind == CardKind.Escalation)
        {
            return ExecuteEscalation(card, ev, actor);
        }

        var step = CardMachine.Next(card.State, card.Location, card.Action, ev, card.IsDir);
        if (step == null)
        {
            return ToolOutcome.Denied("invalid_transition", $"{card.State} + {ev}");
        }

        if (ev == CardEvent.ConfirmPermanent && (nonce == null || card.PermanentNonce == null
            || !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.UTF8.GetBytes(nonce), System.Text.Encoding.UTF8.GetBytes(card.PermanentNonce))))
        {
            return ToolOutcome.Denied("bad_confirmation_nonce");
        }

        if (step.State != CardState.Executing)
        {
            var updated = card with
            {
                State = step.State,
                Action = step.Action,
                PermanentNonce = step.State == CardState.AwaitingPermanentConfirm ? NewId("N") : null,
            };
            using var tx = _db.Begin();
            UpdateCard(tx, updated);
            Decide(tx, updated, ev.ToString(), actor, step.State.ToString());
            _audit.Append(tx, "card_" + ev.ToString().ToLowerInvariant(), actor, new { card_id = card.Id, state = step.State.ToString() });
            tx.Commit();
            _audit.FlushAnchor();
            var body = updated.ToJson();
            if (updated.PermanentNonce != null)
            {
                body["confirm_nonce"] = updated.PermanentNonce;
            }

            body["status"] = updated.State.ToString();
            return ToolOutcome.Ok(body);
        }

        var kind = step.Action switch
        {
            CardAction.Recycle => IntentKind.Recycle,
            CardAction.PermanentDelete => IntentKind.PermanentDelete,
            _ => IntentKind.RestoreMove,
        };
        string? restoreTarget = null;
        if (kind == IntentKind.RestoreMove)
        {
            restoreTarget = FreeRestoreTarget(card.OriginalPath);
            if (restoreTarget == null)
            {
                return ToolOutcome.Denied("restore_target_invalid");
            }
        }

        var executing = card with { State = CardState.Executing, Action = step.Action, PermanentNonce = null };
        string intent;
        using (var tx = _db.Begin())
        {
            UpdateCard(tx, executing);
            intent = BeginIntent(tx, kind, new { card_id = card.Id, source = card.CurrentPath, target = restoreTarget, file_id = card.Fp.FileId, prev_state = card.State.ToString() });
            Decide(tx, executing, ev.ToString(), actor, "executing");
            tx.Commit();
        }

        _svc.Faults.Hit("card.after_intent");
        RecycleReceipt? receipt = null;
        try
        {
            switch (kind)
            {
                case IntentKind.RestoreMove:
                    {
                        using var h = _svc.Fs.OpenVerified(card.CurrentPath, card.Fp.FileId, HandleAccess.Delete);
                        _svc.Fs.Rename(h, restoreTarget!, replace: false);
                        break;
                    }

                case IntentKind.PermanentDelete:
                    {
                        using var h = _svc.Fs.OpenVerified(card.CurrentPath, card.Fp.FileId, HandleAccess.Delete);
                        VerifyFingerprint(card, h);
                        _svc.Fs.MarkDelete(h);
                        break;
                    }

                default:
                    {
                        using (var h = _svc.Fs.OpenVerified(card.CurrentPath, card.Fp.FileId, HandleAccess.Delete))
                        {
                            VerifyFingerprint(card, h);
                        }

                        _svc.Faults.Hit("card.before_recycle");
                        receipt = _svc.RecycleBin.RecycleVerified(card.CurrentPath, card.Fp.FileId);
                        break;
                    }
            }
        }
        catch (FingerprintMismatchException mm)
        {
            return Void(executing, intent, mm.Diff, actor);
        }
        catch (GuardIoException ex) when (ex.Code is IoCodes.Race or IoCodes.NotFound)
        {
            return Void(executing, intent, ex.Code, actor);
        }
        catch (GuardIoException ex)
        {
            var back = executing with { State = CardState.Pending, Action = CardAction.None, LastError = ex.Code };
            using var tx = _db.Begin();
            UpdateCard(tx, back);
            EndIntent(tx, intent, "failed");
            Decide(tx, back, "execute_failed", actor, ex.Code);
            _audit.Append(tx, "card_execute_failed", actor, new { card_id = card.Id, code = ex.Code });
            tx.Commit();
            _audit.FlushAnchor();
            var fb = back.ToJson();
            fb["ok"] = false;
            fb["code"] = ex.Code;
            fb["status"] = "pending_confirmation";
            return new ToolOutcome(true, fb);
        }

        _svc.Faults.Hit("card.after_io");
        if (kind == IntentKind.Recycle && receipt == null)
        {
            return FinishUnverifiedRecycle(executing, intent, actor);
        }

        var done = Finish(executing, intent, restoreTarget, receipt, actor);
        var ok = done.ToJson();
        ok["status"] = done.State.ToString();
        return ToolOutcome.Ok(ok);
    }

    /// <summary>RT-01：移入回收站后原项已消失但拿不到回收站凭据 → 判定为可能已被永久删除，立即告警，卡片记为 DeletedUnverified。</summary>
    private ToolOutcome FinishUnverifiedRecycle(CardRow executing, string intent, string actor)
    {
        var next = CardMachine.Next(CardState.Executing, executing.Location, executing.Action, CardEvent.DeletedUnverified, executing.IsDir)!;
        var done = executing with
        {
            State = next.State,
            Action = CardAction.None,
            LastError = IoCodes.RecycleUnverified,
            Note = Append(executing.Note, "deleted_unverified"),
        };
        using var tx = _db.Begin();
        UpdateCard(tx, done);
        EndIntent(tx, intent, "unverified_delete");
        AddAlert(tx, "recycle_unverified", $"文件可能已被永久删除，未能证实进入回收站：{executing.OriginalPath}");
        Decide(tx, done, "executed", actor, done.State.ToString());
        _audit.Append(tx, "card_deleted_unverified", actor, new { card_id = done.Id, path = executing.CurrentPath, original_path = executing.OriginalPath });
        tx.Commit();
        _audit.FlushAnchor();

        var body = done.ToJson();
        body["ok"] = false;
        body["code"] = IoCodes.RecycleUnverified;
        body["status"] = done.State.ToString();
        return new ToolOutcome(true, body);
    }

    private CardRow Finish(CardRow executing, string intent, string? restoreTarget, RecycleReceipt? receipt, string actor)
    {
        var next = CardMachine.Next(CardState.Executing, executing.Location, executing.Action, CardEvent.Succeeded, executing.IsDir)!;
        var receiptJson = receipt == null
            ? executing.Result
            : JsonSerializer.Serialize(new
            {
                bin_item = receipt.BinItemPath,
                info_file = receipt.InfoFilePath,
                original_path = receipt.OriginalPath,
                original_size = receipt.OriginalSize,
            });
        var done = executing with
        {
            State = next.State,
            Action = CardAction.None,
            CurrentPath = restoreTarget ?? executing.CurrentPath,
            Location = restoreTarget != null ? CardLocation.InPlace : executing.Location,
            LastError = null,
            Result = receiptJson,
        };
        using var tx = _db.Begin();
        UpdateCard(tx, done);
        EndIntent(tx, intent, "done");
        Decide(tx, done, "executed", actor, done.State.ToString());
        _audit.Append(tx, "card_" + done.State.ToString().ToLowerInvariant(), actor, new
        {
            card_id = done.Id,
            path = executing.CurrentPath,
            restored_to = restoreTarget,
            bin_item = receipt?.BinItemPath,
            info_file = receipt?.InfoFilePath,
        });
        tx.Commit();
        _audit.FlushAnchor();
        return done;
    }

    private void VerifyFingerprint(CardRow card, VerifiedHandle h)
    {
        var diff = FingerprintPolicy.Compare(card.Fp, FingerprintOf(h));
        if (diff != FingerprintDiff.Same)
        {
            throw new FingerprintMismatchException(diff.ToString());
        }
    }

    /// <summary>文件在确认前被改过（或不见了）：作废这张卡片；文件还在就重新出一张卡片问你。</summary>
    private ToolOutcome Void(CardRow executing, string intent, string why, string actor)
    {
        var voided = executing with { State = CardState.Voided, Action = CardAction.None, LastError = "fingerprint:" + why };
        using (var tx = _db.Begin())
        {
            UpdateCard(tx, voided);
            EndIntent(tx, intent, "voided");
            Decide(tx, voided, "voided", actor, why);
            _audit.Append(tx, "card_voided", "guard", new { card_id = executing.Id, why });
            tx.Commit();
            _audit.FlushAnchor();
        }

        var body = voided.ToJson();
        body["ok"] = false;
        body["code"] = "card_voided_file_changed";
        body["status"] = "Voided";
        var again = ReAsk(voided);
        if (again != null)
        {
            body["new_card_id"] = again.Id;
            using var tx = _db.Begin();
            UpdateCard(tx, voided with { SupersededBy = again.Id });
            tx.Commit();
        }

        return new ToolOutcome(true, body);
    }

    private CardRow? ReAsk(CardRow old)
    {
        if (_norm.Resolve(old.CurrentPath, false, out var rp) != null)
        {
            return null;
        }

        try
        {
            var fp = ComputeFingerprint(rp!);
            var zone = _zones.Classify(old.OriginalPath);
            var card = InsertCard(rp!, zone, fp, old.Reason, "reask:" + old.Id, null, "file_changed_before_confirm", old.BatchId);
            if (old.Location == CardLocation.Quarantined)
            {
                // 文件仍在隔离区里：新卡片沿用隔离区位置与原始路径
                card = card with { OriginalPath = old.OriginalPath, Location = CardLocation.Quarantined, Zone = old.Zone };
                UpdateCard(null, card);
            }

            return card;
        }
        catch (GuardIoException)
        {
            return null;
        }
    }

    /// <summary>恢复目标：原位置空着就用原位置；被占用就加后缀「 (1)」「 (2)」……；父目录不再合法就返回 null。</summary>
    private string? FreeRestoreTarget(string original)
    {
        var dir = Path.GetDirectoryName(original)!;
        var stem = Path.GetFileNameWithoutExtension(original);
        var ext = Path.GetExtension(original);
        for (var i = 0; i < 100; i++)
        {
            var candidate = i == 0 ? original : $"{dir}\\{stem} ({i}){ext}";
            if (_norm.Resolve(candidate, true, out var rp) != null)
            {
                return null;
            }

            if (_zones.Classify(rp!.FullPath).Zone != Zone.Z2Managed)
            {
                return null;
            }

            if (!rp.Exists)
            {
                return rp.FullPath;
            }
        }

        return null;
    }

    // ------------------------------------------------------------------ 持久化辅助

    private void InsertCardRow(SqliteTransaction tx, CardRow card) =>
        _db.Exec("""
            INSERT INTO cards(id,kind,state,action,batch_id,original_path,current_path,location,is_dir,reason,zone,ext,size,last_write_ticks,
                volume_serial,file_id,content_hash,created_at,updated_at,ticket_id,note,origin,payload_json)
            VALUES($id,$k,$st,$ac,$b,$op,$cp,$loc,$dir,$r,$z,$e,$sz,$lw,$vs,$fi,$h,$t,$t,$tk,$n,$o,$p)
            """, tx,
            ("$id", card.Id), ("$k", card.Kind == CardKind.Escalation ? "escalation" : "delete"), ("$st", card.State.ToString()),
            ("$ac", card.Action.ToString()), ("$b", card.BatchId), ("$op", card.OriginalPath),
            ("$cp", card.CurrentPath), ("$loc", card.Location.ToString()), ("$dir", card.IsDir ? 1 : 0), ("$r", card.Reason), ("$z", card.Zone.ToString()),
            ("$e", card.Ext), ("$sz", card.Fp.Size), ("$lw", card.Fp.LastWriteUtcTicks), ("$vs", card.Fp.VolumeSerial.ToString(CultureInfo.InvariantCulture)),
            ("$fi", card.Fp.FileId), ("$h", card.Fp.ContentHash), ("$t", GuardDb.Ts(card.CreatedAt)), ("$tk", card.TicketId), ("$n", card.Note),
            ("$o", card.Origin), ("$p", card.Payload));

    internal void UpdateCard(SqliteTransaction? tx, CardRow c) =>
        _db.Exec("""
            UPDATE cards SET state=$st, action=$ac, current_path=$cp, original_path=$op, location=$loc, zone=$z, note=$n, last_error=$e,
                permanent_nonce=$pn, reminded=$rm, superseded_by=$sb, result_json=$res, updated_at=$u WHERE id=$id
            """, tx,
            ("$res", c.Result),
            ("$st", c.State.ToString()), ("$ac", c.Action.ToString()), ("$cp", c.CurrentPath), ("$op", c.OriginalPath), ("$loc", c.Location.ToString()),
            ("$z", c.Zone.ToString()), ("$n", c.Note), ("$e", c.LastError), ("$pn", c.PermanentNonce), ("$rm", c.Reminded ? 1 : 0),
            ("$sb", c.SupersededBy), ("$u", GuardDb.Ts(Now)), ("$id", c.Id));

    internal CardRow? LoadCard(string id, SqliteTransaction? tx = null) =>
        _db.Query("SELECT * FROM cards WHERE id=$i", MapCard, tx, ("$i", id)).FirstOrDefault();

    internal List<CardRow> LoadCards(string where, params (string, object?)[] args) => LoadCards(where, 100000, args);

    internal List<CardRow> LoadCards(string where, long limit, params (string, object?)[] args) =>
        _db.Query("SELECT * FROM cards WHERE " + where + " ORDER BY created_at LIMIT $limit", MapCard, null, [.. args, ("$limit", limit)]);

    private static CardRow MapCard(SqliteDataReader r) => new()
    {
        Id = r.GetString(r.GetOrdinal("id")),
        Kind = r.GetString(r.GetOrdinal("kind")) == "escalation" ? CardKind.Escalation : CardKind.Delete,
        Payload = Opt(r, "payload_json"),
        Result = Opt(r, "result_json"),
        State = Enum.Parse<CardState>(r.GetString(r.GetOrdinal("state"))),
        Action = Enum.Parse<CardAction>(r.GetString(r.GetOrdinal("action"))),
        BatchId = r.IsDBNull(r.GetOrdinal("batch_id")) ? null : r.GetString(r.GetOrdinal("batch_id")),
        OriginalPath = r.GetString(r.GetOrdinal("original_path")),
        CurrentPath = r.GetString(r.GetOrdinal("current_path")),
        Location = Enum.Parse<CardLocation>(r.GetString(r.GetOrdinal("location"))),
        IsDir = r.GetInt64(r.GetOrdinal("is_dir")) != 0,
        Reason = r.GetString(r.GetOrdinal("reason")),
        Zone = Enum.Parse<Zone>(r.GetString(r.GetOrdinal("zone"))),
        Ext = r.GetString(r.GetOrdinal("ext")),
        Fp = new Fingerprint(
            ulong.Parse(r.GetString(r.GetOrdinal("volume_serial")), CultureInfo.InvariantCulture),
            r.GetString(r.GetOrdinal("file_id")),
            r.GetInt64(r.GetOrdinal("size")),
            r.GetInt64(r.GetOrdinal("last_write_ticks")),
            r.GetString(r.GetOrdinal("content_hash"))),
        CreatedAt = GuardDb.ParseTs(r.GetString(r.GetOrdinal("created_at"))),
        TicketId = Opt(r, "ticket_id"),
        Note = Opt(r, "note"),
        LastError = Opt(r, "last_error"),
        PermanentNonce = Opt(r, "permanent_nonce"),
        Reminded = r.GetInt64(r.GetOrdinal("reminded")) != 0,
        SupersededBy = Opt(r, "superseded_by"),
        Origin = r.GetString(r.GetOrdinal("origin")),
    };

    private static string? Opt(SqliteDataReader r, string col)
    {
        var i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetString(i);
    }

    /// <summary>记录每一次决定（你的、票据的、自动规则的），供 M3 写入经验。</summary>
    private void Decide(SqliteTransaction? tx, CardRow c, string decision, string actor, string outcome)
    {
        var ageDays = (Now - new DateTimeOffset(c.Fp.LastWriteUtcTicks, TimeSpan.Zero)).TotalDays;
        var details = JsonSerializer.Serialize(new
        {
            path = c.OriginalPath,
            zone = c.Zone.ToString(),
            ext = c.Ext,
            size = c.Fp.Size,
            age_days = Math.Round(ageDays, 2),
            is_dir = c.IsDir,
            reason = c.Reason,
            origin = c.Origin,
            outcome,
        });
        _db.Exec("INSERT INTO decisions(card_id,decision,actor,at,details_json) VALUES($c,$d,$a,$t,$j)", tx,
            ("$c", c.Id), ("$d", decision), ("$a", actor), ("$t", GuardDb.Ts(Now)), ("$j", details));
    }

    private static string Append(string? note, string add) => string.IsNullOrEmpty(note) ? add : note + ";" + add;
}
