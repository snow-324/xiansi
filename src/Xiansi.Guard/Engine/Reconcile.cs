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
    /// </summary>
    private void Reconcile()
    {
        var open = _db.Query("SELECT id,kind,payload_json FROM intents WHERE state='begun' ORDER BY created_at",
            r => (Id: r.GetString(0), Kind: Enum.Parse<IntentKind>(r.GetString(1)), Payload: r.GetString(2)));
        foreach (var (id, kind, payloadJson) in open)
        {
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
            switch (kind)
            {
                case IntentKind.WriteViaTemp:
                    {
                        var temp = S("temp");
                        var tempExists = temp != null && _svc.Fs.Exists(temp);
                        outcome = ReconcilePolicy.Decide(kind, tempExists, target != null && _svc.Fs.Exists(target), !tempExists, null);
                        if (outcome == ReconcileOutcome.RolledBack && tempExists)
                        {
                            DeleteOwnTemp(temp!);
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
                        if (outcome == ReconcileOutcome.RolledBack && !RestoreFromSnapshot(target!, fileId, snap!))
                        {
                            outcome = ReconcileOutcome.NeedsAttention;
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

            using var tx = _db.Begin();
            if (card != null)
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
                AddAlert(tx, "reconcile", $"{kind} {source ?? target}: needs attention");
            }

            _db.Exec("UPDATE intents SET state='reconciled', outcome=$o, updated_at=$a WHERE id=$i", tx,
                ("$o", outcome.ToString()), ("$a", GuardDb.Ts(Now)), ("$i", id));
            _audit.Append(tx, "reconciled", "guard", new { intent = id, kind = kind.ToString(), outcome = outcome.ToString(), card_id = cardId, source, target });
            tx.Commit();
            _audit.FlushAnchor();
        }

        // 理论上不会出现：卡片停在 Executing 但没有对应的未完成意图 → 退回待确认
        foreach (var c in LoadCards("state='Executing'"))
        {
            UpdateCard(null, c with { State = CardState.Pending, Action = CardAction.None, LastError = "reconciled_without_intent" });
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
            case IntentKind.PermanentDelete:
                if (outcome == ReconcileOutcome.RolledForward)
                {
                    return card with { State = kind == IntentKind.Recycle ? CardState.Recycled : CardState.PermanentlyDeleted, Action = CardAction.None };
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
            var data = _svc.Fs.Read(s, int.MaxValue, out _);
            _svc.Fs.Write(t, data);
            return true;
        }
        catch (GuardIoException)
        {
            return false;
        }
    }
}
