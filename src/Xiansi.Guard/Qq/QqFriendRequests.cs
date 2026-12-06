using System.Text.Json.Nodes;
using Xiansi.Guard.Policy.Qq;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Qq;

public sealed record QqFriendRequestRecord(
    string RequestId,
    string Flag,
    long UserId,
    string Nickname,
    string Comment,
    string? CardId,
    string State,
    DateTimeOffset CreatedAt,
    DateTimeOffset? DecidedAt)
{
    public JsonObject ToJson() => new()
    {
        ["request_id"] = RequestId,
        ["user_id"] = UserId,
        ["nickname"] = Nickname,
        ["comment"] = Comment,
        ["comment_tainted"] = true,
        ["card_id"] = CardId,
        ["state"] = State,
        ["created_at"] = CreatedAt.ToString("O"),
        ["decided_at"] = DecidedAt?.ToString("O"),
    };
}

/// <summary>
/// QQ 好友申请管理（ADR-048 第 7 节）：
/// - 默认 policy="card"：生成主人审批卡片，验证消息标污只当数据；同意前绝不调用 set_friend_add_request；
/// - policy="deny"：直接拒绝，不生成卡片；
/// - 72 小时未处理自动调用 set_friend_add_request(approve=false) 拒绝。
/// </summary>
public sealed class QqFriendRequestStore
{
    public static readonly TimeSpan AutoRejectTimeout = TimeSpan.FromHours(72);

    private readonly GuardDb _db;
    private readonly TimeProvider _clock;

    public QqFriendRequestStore(GuardDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
        EnsureSchema();
    }

    private void EnsureSchema()
    {
        _db.Exec("""
            CREATE TABLE IF NOT EXISTS qq_friend_requests(
                request_id TEXT PRIMARY KEY,
                flag TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                nickname TEXT NOT NULL,
                comment TEXT NOT NULL,
                card_id TEXT NULL,
                state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                decided_at TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_qq_fr_state ON qq_friend_requests(state, created_at);
            """);
    }

    public QqFriendRequestRecord Add(string requestId, QqInboundFriendRequest req, string? cardId, string initialState)
    {
        var now = _clock.GetUtcNow();
        var decidedAt = initialState == "pending" ? (DateTimeOffset?)null : now;
        _db.Exec("""
            INSERT INTO qq_friend_requests(request_id, flag, user_id, nickname, comment, card_id, state, created_at, decided_at)
            VALUES($id, $fl, $uid, $nn, $cm, $cid, $st, $ca, $da)
            """, null,
            ("$id", requestId),
            ("$fl", req.Flag),
            ("$uid", req.UserId),
            ("$nn", req.Nickname),
            ("$cm", req.Comment),
            ("$cid", cardId),
            ("$st", initialState),
            ("$ca", GuardDb.Ts(now)),
            ("$da", decidedAt.HasValue ? GuardDb.Ts(decidedAt.Value) : null));
        return new QqFriendRequestRecord(requestId, req.Flag, req.UserId, req.Nickname, req.Comment, cardId, initialState, now, decidedAt);
    }

    public QqFriendRequestRecord? Get(string requestId) =>
        _db.Query(
            "SELECT request_id,flag,user_id,nickname,comment,card_id,state,created_at,decided_at FROM qq_friend_requests WHERE request_id=$id",
            MapRow,
            null,
            ("$id", requestId)).FirstOrDefault();

    public IReadOnlyList<QqFriendRequestRecord> ListPending() =>
        _db.Query(
            "SELECT request_id,flag,user_id,nickname,comment,card_id,state,created_at,decided_at FROM qq_friend_requests WHERE state='pending' ORDER BY created_at ASC",
            MapRow);

    public IReadOnlyList<QqFriendRequestRecord> ListExpiredPending(DateTimeOffset now)
    {
        var cutoff = now - AutoRejectTimeout;
        return [.. ListPending().Where(r => r.CreatedAt <= cutoff)];
    }

    public void MarkDecided(string requestId, string newState)
    {
        var now = _clock.GetUtcNow();
        _db.Exec(
            "UPDATE qq_friend_requests SET state=$st, decided_at=$da WHERE request_id=$id",
            null,
            ("$st", newState),
            ("$da", GuardDb.Ts(now)),
            ("$id", requestId));
    }

    private static QqFriendRequestRecord MapRow(Microsoft.Data.Sqlite.SqliteDataReader r) => new(
        RequestId: r.GetString(0),
        Flag: r.GetString(1),
        UserId: r.GetInt64(2),
        Nickname: r.GetString(3),
        Comment: r.GetString(4),
        CardId: r.IsDBNull(5) ? null : r.GetString(5),
        State: r.GetString(6),
        CreatedAt: GuardDb.ParseTs(r.GetString(7)),
        DecidedAt: r.IsDBNull(8) ? null : GuardDb.ParseTs(r.GetString(8)));
}
