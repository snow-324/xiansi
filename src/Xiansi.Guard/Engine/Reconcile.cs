using System.Text.Json;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    /// <summary>
    /// 启动对账（崩溃安全）：对每条「已开始未完成」的意图，看磁盘上的实际情况，决定回滚还是补完；
    /// 判断不了的告警。保证强杀之后不丢文件，也不残留半完成的状态。
    /// RT-11 + 紧急停止：完整性锁定或处于紧急停止状态时只判定并告警，不做任何破坏性文件操作（不删临时文件、不覆盖恢复快照）。
    /// </summary>
    private void Reconcile(bool integrityLocked)
    {
        var open = _db.Query("SELECT id,kind,payload_json FROM intents WHERE state='begun' ORDER BY created_at",
            r => (Id: r.GetString(0), Kind: Enum.Parse<IntentKind>(r.GetString(1)), Payload: r.GetString(2)));
        foreach (var (id, kind, payloadJson) in open)
        {
            var emergencyStopped = IsEmergencyStoppedFast();
            var skipDestructive = integrityLocked || emergencyStopped;
            using var doc = JsonDocument.Parse(payloadJson);
            var p = doc.RootElement;
            string? S(string name) => p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var source = S("source");
            var target = S("target");
            var fileId = S("file_id");
            var cardId = S("card_id");
            var card = cardId == null ? null : LoadCard(cardId);

            bool Same(string? path)
            {
                if (path == null)
                {
                    return false;
                }

                var info = _svc.Fs.Probe(path);
                return info.Status == ProbeStatus.Exists && (fileId == null || info.FileId == fileId);
            }

            ReconcileOutcome outcome;
            if (skipDestructive)
            {
                // RT-11 + 要求 2：完整性锁定或紧急停止时不做破坏性对账动作，一律告警留给人工核查
                outcome = ReconcileOutcome.NeedsAttention;
            }
            else
            {
                switch (kind)
                {
                    case IntentKind.WriteViaTemp:
                        {
                            var temp = S("temp");
                            var tempExists = temp != null && _svc.Fs.Exists(temp);
                            outcome = ReconcilePolicy.Decide(kind, tempExists, target != null && _svc.Fs.Exists(target), !tempExists, null);
                            if (outcome == ReconcileOutcome.RolledBack && tempExists)
                            {
                                // RT-11：只删符合 Guard 命名规则（~xiansi-<24hex>.tmp）且位于目标同目录的临时文件
                                if (PathSyntax.IsGuardTempPath(temp, target))
                                {
                                    if (IsEmergencyStoppedFast())
                                    {
                                        emergencyStopped = true;
                                        skipDestructive = true;
                                        outcome = ReconcileOutcome.NeedsAttention;
                                    }
                                    else
                                    {
                                        DeleteOwnTemp(temp!);
                                    }
                                }
                                else
                                {
                                    outcome = ReconcileOutcome.NeedsAttention;
                                }
                            }

                            break;
                        }

                    case IntentKind.CreateDir:
                        outcome = ReconcilePolicy.Decide(kind, false, target != null && _svc.Fs.Exists(target), true, null);
                        break;

                    case IntentKind.WriteInPlace:
                        {
                            var snap = S("snapshot");
                            outcome = ReconcilePolicy.Decide(kind, snap != null && _svc.Fs.Exists(snap), false, false, null);
                            if (outcome == ReconcileOutcome.RolledBack)
                            {
                                if (IsEmergencyStoppedFast())
                                {
                                    emergencyStopped = true;
                                    skipDestructive = true;
                                    outcome = ReconcileOutcome.NeedsAttention;
                                }
                                else if (!RestoreFromSnapshot(target!, fileId, snap!))
                                {
                                    outcome = ReconcileOutcome.NeedsAttention;
                                }
                            }

                            break;
                        }

                    case IntentKind.Recycle:
                        {
                            var srcSame = Same(source);
                            outcome = ReconcilePolicy.Decide(kind, srcSame, false, false, srcSame ? null : _svc.RecycleBin.Contains(source!));
                            break;
                        }

                    default:
                        outcome = ReconcilePolicy.Decide(kind, Same(source), Same(target), Same(target), null);
                        break;
                }
            }

            using var tx = _db.Begin();
            if (card != null && !skipDestructive)
            {
                var fixedCard = ReconcileCard(card, kind, outcome, target);
                UpdateCard(tx, fixedCard);
                if (fixedCard.State != card.State)
                {
                    Decide(tx, fixedCard, "reconciled", "guard", fixedCard.State.ToString());
                }
            }

            if (outcome == ReconcileOutcome.NeedsAttention)
            {
                var msg = integrityLocked
                    ? $"{kind} {source ?? target}: skipped destructive reconcile while integrity locked"
                    : emergencyStopped
                        ? $"{kind} {source ?? target}: skipped destructive reconcile while emergency stopped"
                        : $"{kind} {source ?? target}: needs attention";
                AddAlert(tx, "reconcile", msg);
            }

            if (!skipDestructive)
            {
                _db.Exec("UPDATE intents SET state='reconciled', outcome=$o, updated_at=$a WHERE id=$i", tx,
                    ("$o", outcome.ToString()), ("$a", GuardDb.Ts(Now)), ("$i", id));
            }

            _audit.Append(tx, "reconciled", "guard", new { intent = id, kind = kind.ToString(), outcome = outcome.ToString(), card_id = cardId, source, target, integrity_locked = integrityLocked, emergency_stopped = emergencyStopped });
            tx.Commit();
            _audit.FlushAnchor();
        }

        if (!integrityLocked && !IsEmergencyStoppedFast())
        {
            // 理论上不会出现：卡片停在 Executing 但没有对应的未完成意图 → 退回待确认
            foreach (var c in LoadCards("state='Executing'"))
            {
                UpdateCard(null, c with { State = CardState.Pending, Action = CardAction.None, LastError = "reconciled_without_intent" });
            }
        }
    }

    private static CardRow ReconcileCard(CardRow card, IntentKind kind, ReconcileOutcome outcome, string? target)
    {
        switch (kind)
        {
            case IntentKind.QuarantineMove:
                return outcome == ReconcileOutcome.RolledForward
                    ? card with { CurrentPath = target!, Location = CardLocation.Quarantined }
                    : card;

            case IntentKind.RestoreMove:
                return outcome == ReconcileOutcome.RolledForward
                    ? card with { State = CardState.Restored, Action = CardAction.None, CurrentPath = target!, Location = CardLocation.InPlace }
                    : card with { State = CardState.Pending, Action = CardAction.None, LastError = "interrupted" };

            case IntentKind.Recycle:
                if (outcome == ReconcileOutcome.RolledForward)
                {
                    return card with { State = CardState.Recycled, Action = CardAction.None };
                }

                // RT-01b：无法证实进回收站绝不按已回收补完，记为 DeletedUnverified
                return outcome == ReconcileOutcome.RolledBack
                    ? card with { State = CardState.Pending, Action = CardAction.None, LastError = "interrupted" }
                    : card with { State = CardState.DeletedUnverified, Action = CardAction.None, LastError = "recycle_unverified_after_crash" };

            case IntentKind.PermanentDelete:
                if (outcome == ReconcileOutcome.RolledForward)
                {
                    return card with { State = CardState.PermanentlyDeleted, Action = CardAction.None };
                }

                // 回滚：回到待确认，需要你重新确认（永久删除也要重新走两次确认）
                return outcome == ReconcileOutcome.RolledBack
                    ? card with { State = CardState.Pending, Action = CardAction.None, LastError = "interrupted" }
                    : card with { State = CardState.Voided, Action = CardAction.None, LastError = "missing_after_crash" };

            default:
                return card;
        }
    }

    private void DeleteOwnTemp(string temp)
    {
        try
        {
            using var h = _svc.Fs.OpenVerified(temp, null, HandleAccess.Delete);
            _svc.Fs.MarkDelete(h);
        }
        catch (GuardIoException)
        {
            AddAlert(null, "reconcile", "temp file could not be removed: " + temp);
        }
    }

    private bool RestoreFromSnapshot(string target, string? fileId, string snapshot)
    {
        try
        {
            using var t = _svc.Fs.OpenVerified(target, fileId, HandleAccess.Write);
            using var s = _svc.Fs.OpenVerified(snapshot, null, HandleAccess.ReadShared);
            // 流式复制恢复快照，避免大文件一次读进内存
            var len = RandomAccess.GetLength(s.Handle);
            RandomAccess.SetLength(t.Handle, len);
            var buf = new byte[81920];
            long off = 0;
            while (off < len)
            {
                var r = RandomAccess.Read(s.Handle, buf, off);
                if (r == 0)
                {
                    break;
                }

                RandomAccess.Write(t.Handle, buf.AsSpan(0, r), off);
                off += r;
            }

            RandomAccess.FlushToDisk(t.Handle);
            return true;
        }
        catch (Exception ex) when (ex is GuardIoException or IOException)
        {
            return false;
        }
    }
}
