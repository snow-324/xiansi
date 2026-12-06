using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy.Qq;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Qq;

public sealed record QqInboxEntry(
    long Seq,
    string SessionKey,
    string MessageId,
    long SenderId,
    string SenderName,
    string Trust,
    bool Tainted,
    IReadOnlyList<QqMessageSegment> Segments,
    string PlainText,
    bool Offline,
    bool Wake,
    string Ts)
{
    public JsonObject ToJson()
    {
        var segs = new JsonArray();
        foreach (var s in Segments)
        {
            var so = new JsonObject
            {
                ["type"] = s.Type,
                ["text"] = s.Text,
            };
            if (s.TargetId != null)
            {
                so["target_id"] = s.TargetId;
            }

            segs.Add(so);
        }

        return new JsonObject
        {
            ["seq"] = Seq,
            ["session_key"] = SessionKey,
            ["message_id"] = MessageId,
            ["sender_id"] = SenderId,
            ["sender_name"] = SenderName,
            ["trust"] = Trust,
            ["tainted"] = Tainted,
            ["segments"] = segs,
            ["plain_text"] = PlainText,
            ["offline"] = Offline,
            ["wake"] = Wake,
            ["ts"] = Ts,
        };
    }
}

/// <summary>
/// QQ 收件箱（SQLite 持久化）：
/// - 单调递增 seq；
/// - 每会话保留最近 500 条滚动删除；
/// - message_id 内存 2000 条 + SQLite 持久化去重；
/// - 群内出现过的成员记录（供出站 @ 校验）；
/// - 支持 Core 侧 qq.channel.inbox_wait 长轮询。
/// </summary>
public sealed class QqInbox
{
    public const int MaxPerSession = 500;
    public const int DedupMemoryCap = 2000;

    private readonly GuardDb _db;
    private readonly TimeProvider _clock;
    private readonly object _dedupLock = new();
    private readonly HashSet<string> _dedupSet = new(StringComparer.Ordinal);
    private readonly Queue<string> _dedupOrder = new();
    private readonly object _waitLock = new();
    private readonly List<TaskCompletionSource<bool>> _waiters = [];

    public QqInbox(GuardDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
        EnsureSchema();
        WarmDedupCache();
    }

    private void EnsureSchema()
    {
        _db.Exec("""
            CREATE TABLE IF NOT EXISTS qq_inbox(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                session_key TEXT NOT NULL,
                message_id TEXT NOT NULL,
                sender_id INTEGER NOT NULL,
                sender_name TEXT NOT NULL,
                trust TEXT NOT NULL,
                tainted INTEGER NOT NULL,
                segments_json TEXT NOT NULL,
                plain_text TEXT NOT NULL,
                offline INTEGER NOT NULL,
                wake INTEGER NOT NULL,
                ts TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_qq_inbox_session ON qq_inbox(session_key, seq DESC);
            CREATE TABLE IF NOT EXISTS qq_dedup(
                message_id TEXT PRIMARY KEY,
                seen_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS qq_cursors(
                session_key TEXT PRIMARY KEY,
                last_message_id TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS qq_group_members(
                group_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                last_seen TEXT NOT NULL,
                PRIMARY KEY(group_id, user_id)
            );
            """);
    }

    private void WarmDedupCache()
    {
        var recent = _db.Query("SELECT message_id FROM qq_dedup ORDER BY rowid DESC LIMIT $n", r => r.GetString(0), null, ("$n", DedupMemoryCap));
        recent.Reverse();
        lock (_dedupLock)
        {
            foreach (var id in recent)
            {
                if (_dedupSet.Add(id))
                {
                    _dedupOrder.Enqueue(id);
                }
            }
        }
    }

    public bool IsDuplicate(string messageId)
    {
        lock (_dedupLock)
        {
            if (_dedupSet.Contains(messageId))
            {
                return true;
            }
        }

        return _db.Scalar("SELECT 1 FROM qq_dedup WHERE message_id=$m", null, ("$m", messageId)) != null;
    }

    /// <summary>写入一条已通过入站策略的消息，执行去重、每会话 500 条滚动与群成员登记。</summary>
    public QqInboxEntry? Append(QqInboundMessage msg, bool offline)
    {
        if (IsDuplicate(msg.MessageId))
        {
            return null;
        }

        var nowStr = GuardDb.Ts(_clock.GetUtcNow());
        var tsStr = msg.TimestampSeconds > 0
            ? GuardDb.Ts(DateTimeOffset.FromUnixTimeSeconds(msg.TimestampSeconds))
            : nowStr;
        var segJson = JsonSerializer.Serialize(msg.Segments);

        long seq;
        using (var tx = _db.Begin())
        {
            var exists = _db.Scalar("SELECT 1 FROM qq_dedup WHERE message_id=$m", tx, ("$m", msg.MessageId));
            if (exists != null)
            {
                return null;
            }

            _db.Exec("INSERT INTO qq_dedup(message_id, seen_at) VALUES($m, $a)", tx, ("$m", msg.MessageId), ("$a", nowStr));
            _db.Exec("""
                INSERT INTO qq_inbox(session_key, message_id, sender_id, sender_name, trust, tainted, segments_json, plain_text, offline, wake, ts)
                VALUES($sk, $mid, $sid, $sn, $tr, $ta, $seg, $pt, $off, $wk, $ts)
                """, tx,
                ("$sk", msg.SessionKey),
                ("$mid", msg.MessageId),
                ("$sid", msg.SenderId),
                ("$sn", msg.SenderName),
                ("$tr", msg.Trust),
                ("$ta", msg.Tainted ? 1 : 0),
                ("$seg", segJson),
                ("$pt", msg.PlainText),
                ("$off", offline ? 1 : 0),
                ("$wk", msg.Wake ? 1 : 0),
                ("$ts", tsStr));
            seq = Convert.ToInt64(_db.Scalar("SELECT last_insert_rowid()", tx)!, CultureInfo.InvariantCulture);

            // 每会话保留最近 500 条滚动删除
            _db.Exec("""
                DELETE FROM qq_inbox
                WHERE session_key = $sk
                  AND seq NOT IN (
                      SELECT seq FROM qq_inbox WHERE session_key = $sk ORDER BY seq DESC LIMIT $lim
                  )
                """, tx, ("$sk", msg.SessionKey), ("$lim", MaxPerSession));

            // 更新离线补读游标
            _db.Exec("""
                INSERT INTO qq_cursors(session_key, last_message_id, updated_at)
                VALUES($sk, $mid, $a)
                ON CONFLICT(session_key) DO UPDATE SET last_message_id=excluded.last_message_id, updated_at=excluded.updated_at
                """, tx, ("$sk", msg.SessionKey), ("$mid", msg.MessageId), ("$a", nowStr));

            // 群消息记录出现过的成员（供出站 @ 成员核对）
            if (msg.IsGroup && msg.GroupId.HasValue)
            {
                _db.Exec("""
                    INSERT INTO qq_group_members(group_id, user_id, last_seen)
                    VALUES($g, $u, $a)
                    ON CONFLICT(group_id, user_id) DO UPDATE SET last_seen=excluded.last_seen
                    """, tx, ("$g", msg.GroupId.Value), ("$u", msg.SenderId), ("$a", nowStr));
            }

            tx.Commit();
        }

        lock (_dedupLock)
        {
            if (_dedupSet.Add(msg.MessageId))
            {
                _dedupOrder.Enqueue(msg.MessageId);
                while (_dedupOrder.Count > DedupMemoryCap)
                {
                    var old = _dedupOrder.Dequeue();
                    _dedupSet.Remove(old);
                }
            }
        }

        SignalWaiters();
        return new QqInboxEntry(seq, msg.SessionKey, msg.MessageId, msg.SenderId, msg.SenderName, msg.Trust, msg.Tainted, msg.Segments, msg.PlainText, offline, msg.Wake, tsStr);
    }

    public QqInboxEntry? GetBySeq(long seq) =>
        _db.Query(
            "SELECT seq,session_key,message_id,sender_id,sender_name,trust,tainted,segments_json,plain_text,offline,wake,ts FROM qq_inbox WHERE seq=$s",
            MapRow,
            null,
            ("$s", seq)).FirstOrDefault();

    public IReadOnlyList<QqInboxEntry> GetAfterSeq(long afterSeq, int limit = 100) =>
        _db.Query(
            "SELECT seq,session_key,message_id,sender_id,sender_name,trust,tainted,segments_json,plain_text,offline,wake,ts FROM qq_inbox WHERE seq > $s ORDER BY seq ASC LIMIT $l",
            MapRow,
            null,
            ("$s", afterSeq),
            ("$l", Math.Clamp(limit, 1, 500)));

    public IReadOnlyList<QqInboxEntry> GetRecentBySession(string sessionKey, int limit = 30)
    {
        var rows = _db.Query(
            "SELECT seq,session_key,message_id,sender_id,sender_name,trust,tainted,segments_json,plain_text,offline,wake,ts FROM qq_inbox WHERE session_key=$sk ORDER BY seq DESC LIMIT $l",
            MapRow,
            null,
            ("$sk", sessionKey),
            ("$l", Math.Clamp(limit, 1, MaxPerSession)));
        rows.Reverse();
        return rows;
    }

    public IReadOnlyList<QqInboxEntry> GetRange(long fromSeq, long toSeq) =>
        _db.Query(
            "SELECT seq,session_key,message_id,sender_id,sender_name,trust,tainted,segments_json,plain_text,offline,wake,ts FROM qq_inbox WHERE seq >= $a AND seq <= $b ORDER BY seq ASC",
            MapRow,
            null,
            ("$a", fromSeq),
            ("$b", toSeq));

    public HashSet<long> GetSeenGroupMembers(long groupId) =>
        [.. _db.Query("SELECT user_id FROM qq_group_members WHERE group_id=$g", r => r.GetInt64(0), null, ("$g", groupId))];

    public void RecordGroupMember(long groupId, long userId)
    {
        _db.Exec("""
            INSERT INTO qq_group_members(group_id, user_id, last_seen)
            VALUES($g, $u, $a)
            ON CONFLICT(group_id, user_id) DO UPDATE SET last_seen=excluded.last_seen
            """, null, ("$g", groupId), ("$u", userId), ("$a", GuardDb.Ts(_clock.GetUtcNow())));
    }

    public Dictionary<string, string> GetCursors()
    {
        var rows = _db.Query("SELECT session_key, last_message_id FROM qq_cursors", r => (r.GetString(0), r.GetString(1)));
        return rows.ToDictionary(x => x.Item1, x => x.Item2, StringComparer.Ordinal);
    }

    public async Task<(IReadOnlyList<QqInboxEntry> Items, long NextSeq)> WaitAsync(long afterSeq, int timeoutMs, CancellationToken ct)
    {
        var immediate = GetAfterSeq(afterSeq);
        if (immediate.Count > 0 || timeoutMs <= 0)
        {
            var next = immediate.Count > 0 ? immediate[^1].Seq : afterSeq;
            return (immediate, next);
        }

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_waitLock)
        {
            _waiters.Add(tcs);
        }

        try
        {
            // 双重检查，避免注册 waiter 前刚入库导致漏信号
            var check = GetAfterSeq(afterSeq);
            if (check.Count > 0)
            {
                return (check, check[^1].Seq);
            }

            var delay = TimeSpan.FromMilliseconds(Math.Clamp(timeoutMs, 1, 30_000));
            using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
            using var timer = _clock.CreateTimer(_ => tcs.TrySetResult(false), null, delay, Timeout.InfiniteTimeSpan);
            await tcs.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        finally
        {
            lock (_waitLock)
            {
                _waiters.Remove(tcs);
            }
        }

        var items = GetAfterSeq(afterSeq);
        var nextSeq = items.Count > 0 ? items[^1].Seq : afterSeq;
        return (items, nextSeq);
    }

    private void SignalWaiters()
    {
        List<TaskCompletionSource<bool>> toWake;
        lock (_waitLock)
        {
            if (_waiters.Count == 0)
            {
                return;
            }

            toWake = [.. _waiters];
            _waiters.Clear();
        }

        foreach (var w in toWake)
        {
            w.TrySetResult(true);
        }
    }

    private static QqInboxEntry MapRow(Microsoft.Data.Sqlite.SqliteDataReader r)
    {
        var segs = JsonSerializer.Deserialize<List<QqMessageSegment>>(r.GetString(7)) ?? [];
        return new QqInboxEntry(
            Seq: r.GetInt64(0),
            SessionKey: r.GetString(1),
            MessageId: r.GetString(2),
            SenderId: r.GetInt64(3),
            SenderName: r.GetString(4),
            Trust: r.GetString(5),
            Tainted: r.GetInt64(6) != 0,
            Segments: segs,
            PlainText: r.GetString(8),
            Offline: r.GetInt64(9) != 0,
            Wake: r.GetInt64(10) != 0,
            Ts: r.GetString(11));
    }
}
