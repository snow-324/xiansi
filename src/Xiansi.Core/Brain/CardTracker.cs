using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Brain;

public sealed record TrackedCard(
    string CardId,
    string Kind,
    string? Path,
    string? Tool,
    string Status,
    string? CycleId,
    DateTimeOffset? LastCheckedAt,
    string? LastResultJson,
    DateTimeOffset CreatedAt);

/// <summary>
/// 非阻塞卡片跟踪器（M3 简报第 2 项）：
/// 越权卡片与删除卡片都不阻塞当前周期；大脑记下卡片号，之后的周期通过 <c>card_status</c> 查询结果。
/// </summary>
public sealed class CardTracker
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;

    public CardTracker(CoreDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    /// <summary>观察一次工具调用结果；若生成了待确认删除卡片或待批准越权卡片，自动登记到 tracked_cards。</summary>
    public TrackedCard? ObserveToolResult(string toolName, string resultJson, string cycleId)
    {
        try
        {
            if (JsonNode.Parse(resultJson) is not JsonObject root)
            {
                return null;
            }

            var status = root["status"]?.GetValue<string>();
            var cardId = root["card_id"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(cardId))
            {
                return null;
            }

            if (string.Equals(status, "pending_confirmation", StringComparison.OrdinalIgnoreCase)
                || string.Equals(status, "pending_approval", StringComparison.OrdinalIgnoreCase)
                || string.Equals(status, "pending_card", StringComparison.OrdinalIgnoreCase))
            {
                var kind = root["kind"]?.GetValue<string>()
                    ?? (string.Equals(toolName, "bili_publish_video", StringComparison.Ordinal)
                        ? "bili_publish_video"
                        : string.Equals(status, "pending_approval", StringComparison.OrdinalIgnoreCase) ? "escalation" : "delete");
                var path = root["original_path"]?.GetValue<string>()
                    ?? root["draft_id"]?.GetValue<string>()
                    ?? (root["paths"] is JsonArray arr && arr.Count > 0 ? arr[0]?.GetValue<string>() : null);
                var now = _clock.GetUtcNow();
                _db.Exec("""
                    INSERT INTO tracked_cards(card_id, kind, path, tool, status, cycle_id, created_at)
                    VALUES($id, $k, $p, $t, $s, $c, $at)
                    ON CONFLICT(card_id) DO UPDATE SET status=excluded.status
                    """,
                    ("$id", cardId), ("$k", kind), ("$p", path), ("$t", toolName), ("$s", status), ("$c", cycleId), ("$at", CoreDb.Ts(now)));
                return new TrackedCard(cardId, kind, path, toolName, status!, cycleId, null, null, now);
            }

            // 如果这是 card_status 的返回，更新卡片状态与结果
            if (string.Equals(toolName, "card_status", StringComparison.Ordinal))
            {
                var state = root["state"]?.GetValue<string>() ?? status;
                if (!string.IsNullOrWhiteSpace(state))
                {
                    var now = _clock.GetUtcNow();
                    var resJson = root["result"]?.ToJsonString(Wire.RelaxedJsonOptions);
                    _db.Exec("""
                        UPDATE tracked_cards
                        SET status=$s, last_checked_at=$at, last_result_json=COALESCE($r, last_result_json)
                        WHERE card_id=$id
                        """,
                        ("$s", state), ("$at", CoreDb.Ts(now)), ("$r", resJson), ("$id", cardId));
                }
            }
        }
        catch (JsonException)
        {
        }

        return null;
    }

    public IReadOnlyList<TrackedCard> PendingCards() =>
        _db.Query("""
            SELECT card_id, kind, path, tool, status, cycle_id, last_checked_at, last_result_json, created_at
            FROM tracked_cards
            WHERE status IN ('pending_confirmation', 'pending_approval', 'pending_card', 'Pending', 'AwaitingPermanentConfirm', 'Executing')
            ORDER BY created_at ASC
            """, Map);

    public IReadOnlyList<TrackedCard> AllCards(int limit = 50) =>
        _db.Query("""
            SELECT card_id, kind, path, tool, status, cycle_id, last_checked_at, last_result_json, created_at
            FROM tracked_cards
            ORDER BY created_at DESC LIMIT $l
            """, Map, ("$l", limit));

    private static TrackedCard Map(Microsoft.Data.Sqlite.SqliteDataReader r) => new(
        r.GetString(0),
        r.GetString(1),
        r.IsDBNull(2) ? null : r.GetString(2),
        r.IsDBNull(3) ? null : r.GetString(3),
        r.GetString(4),
        r.IsDBNull(5) ? null : r.GetString(5),
        r.IsDBNull(6) ? null : CoreDb.ParseTs(r.GetString(6)),
        r.IsDBNull(7) ? null : r.GetString(7),
        CoreDb.ParseTs(r.GetString(8)));
}
