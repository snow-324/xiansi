using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Xiansi.Guard.Storage;

/// <summary>
/// guard.db（Guard 独占）。WAL + synchronous=FULL，保证强杀进程后已提交的事务不丢。
/// 以 locking_mode=EXCLUSIVE 打开：Guard 运行期间其他进程无法写入这个库。
/// 内部使用独立叶锁 <see cref="SyncRoot"/> 串行化单连接读写与审计哈希链（绝不反过来获取引擎 _gate），
/// 使控制通道事件和快速紧急停止审计无需等待引擎 _gate。
/// </summary>
public sealed class GuardDb : IDisposable
{
    public const int SchemaVersion = 1;
    private readonly object _sync = new();
    private readonly SqliteConnection _conn;

    public GuardDb(string path)
    {
        Path = path;
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        _conn = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        _conn.Open();
        Exec("PRAGMA journal_mode=WAL;");
        Exec("PRAGMA synchronous=FULL;");
        Exec("PRAGMA foreign_keys=ON;");
        Exec("PRAGMA locking_mode=EXCLUSIVE;");
        Migrate();
    }

    public string Path { get; }

    public SqliteConnection Connection => _conn;

    internal object SyncRoot => _sync;

    internal Action? OnTransactionRollback { get; set; }

    public GuardTransaction Begin() => new(this);

    public void Exec(string sql, SqliteTransaction? tx = null, params (string, object?)[] args)
    {
        lock (_sync)
        {
            using var cmd = Cmd(sql, tx, args);
            cmd.ExecuteNonQuery();
        }
    }

    public object? Scalar(string sql, SqliteTransaction? tx = null, params (string, object?)[] args)
    {
        lock (_sync)
        {
            using var cmd = Cmd(sql, tx, args);
            return cmd.ExecuteScalar();
        }
    }

    public List<T> Query<T>(string sql, Func<SqliteDataReader, T> map, SqliteTransaction? tx = null, params (string, object?)[] args)
    {
        lock (_sync)
        {
            using var cmd = Cmd(sql, tx, args);
            using var r = cmd.ExecuteReader();
            var list = new List<T>();
            while (r.Read())
            {
                list.Add(map(r));
            }

            return list;
        }
    }

    public SqliteCommand Cmd(string sql, SqliteTransaction? tx, params (string, object?)[] args)
    {
        var cmd = _conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        foreach (var (k, v) in args)
        {
            cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
        }

        return cmd;
    }

    public string? GetMeta(string key, SqliteTransaction? tx = null) =>
        Scalar("SELECT value FROM meta WHERE key=$k", tx, ("$k", key)) as string;

    public void SetMeta(string key, string value, SqliteTransaction? tx = null) =>
        Exec("INSERT INTO meta(key,value) VALUES($k,$v) ON CONFLICT(key) DO UPDATE SET value=excluded.value", tx, ("$k", key), ("$v", value));

    private void Migrate()
    {
        Exec("""
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS mode_state(id INTEGER PRIMARY KEY CHECK(id=1), json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS batches(id TEXT PRIMARY KEY, session TEXT NOT NULL, created_at TEXT NOT NULL, last_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS cards(
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL, action TEXT NOT NULL,
                batch_id TEXT, original_path TEXT NOT NULL, current_path TEXT NOT NULL, location TEXT NOT NULL,
                is_dir INTEGER NOT NULL, reason TEXT NOT NULL, zone TEXT NOT NULL, ext TEXT NOT NULL,
                size INTEGER NOT NULL, last_write_ticks INTEGER NOT NULL, volume_serial TEXT NOT NULL, file_id TEXT NOT NULL,
                content_hash TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                ticket_id TEXT, note TEXT, last_error TEXT, permanent_nonce TEXT, reminded INTEGER NOT NULL DEFAULT 0,
                superseded_by TEXT, origin TEXT NOT NULL, payload_json TEXT, result_json TEXT);
            CREATE INDEX IF NOT EXISTS ix_cards_state ON cards(state);
            CREATE TABLE IF NOT EXISTS tickets(
                id TEXT PRIMARY KEY, source TEXT NOT NULL, issued_at TEXT NOT NULL, text TEXT NOT NULL,
                scope_json TEXT NOT NULL, max_items INTEGER NOT NULL, used_count INTEGER NOT NULL, revoked INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS auto_rules(id TEXT PRIMARY KEY, json TEXT NOT NULL, created_at TEXT NOT NULL, enabled INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY AUTOINCREMENT, card_id TEXT NOT NULL, decision TEXT NOT NULL,
                actor TEXT NOT NULL, at TEXT NOT NULL, details_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload_json TEXT NOT NULL, state TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL, outcome TEXT);
            CREATE INDEX IF NOT EXISTS ix_intents_state ON intents(state);
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL,
                payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS breakers(name TEXT PRIMARY KEY, tripped_at TEXT NOT NULL, reason TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS delete_requests(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY, original_path TEXT NOT NULL, snapshot_path TEXT NOT NULL,
                kind TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT NOT NULL, purged INTEGER NOT NULL DEFAULT 0, zone TEXT NOT NULL DEFAULT 'Z3Free');
            CREATE TABLE IF NOT EXISTS guard_moves(id INTEGER PRIMARY KEY AUTOINCREMENT, volume_serial TEXT NOT NULL, file_id TEXT NOT NULL,
                original_path TEXT NOT NULL, new_path TEXT NOT NULL, is_dir INTEGER NOT NULL, moved_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_guard_moves_fid ON guard_moves(volume_serial, file_id);
            CREATE INDEX IF NOT EXISTS ix_guard_moves_at ON guard_moves(moved_at);
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS witness_queue(
                id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL, event TEXT NOT NULL,
                payload_text TEXT NOT NULL, payload_json TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_retry_at TEXT NOT NULL,
                last_error TEXT, state TEXT NOT NULL DEFAULT 'pending');
            CREATE INDEX IF NOT EXISTS ix_witness_queue_state ON witness_queue(state, priority DESC, next_retry_at);
            """);
        // 旧库补列（M1 第一次提交时还没有越权卡片；M1 修复轮补快照原分区）
        var cols = Query("PRAGMA table_info(cards)", r => r.GetString(1));
        foreach (var col in new[] { "payload_json", "result_json" })
        {
            if (!cols.Contains(col))
            {
                Exec("ALTER TABLE cards ADD COLUMN " + col + " TEXT;");
            }
        }

        var snapCols = Query("PRAGMA table_info(snapshots)", r => r.GetString(1));
        if (!snapCols.Contains("zone"))
        {
            Exec("ALTER TABLE snapshots ADD COLUMN zone TEXT NOT NULL DEFAULT 'Z3Free';");
        }

        var ruleCols = Query("PRAGMA table_info(auto_rules)", r => r.GetString(1));
        if (!ruleCols.Contains("updated_at"))
        {
            Exec("ALTER TABLE auto_rules ADD COLUMN updated_at TEXT;");
        }

        if (!ruleCols.Contains("hit_count"))
        {
            Exec("ALTER TABLE auto_rules ADD COLUMN hit_count INTEGER NOT NULL DEFAULT 0;");
        }

        if (!ruleCols.Contains("last_hit_at"))
        {
            Exec("ALTER TABLE auto_rules ADD COLUMN last_hit_at TEXT;");
        }

        if (GetMeta("schema_version") == null)
        {
            SetMeta("schema_version", SchemaVersion.ToString(CultureInfo.InvariantCulture));
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _conn.Dispose();
        }
    }

    public static string Ts(DateTimeOffset t) => t.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    public static DateTimeOffset ParseTs(string s) => DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
}

/// <summary>
/// 受 <see cref="GuardDb.SyncRoot"/> 保护的事务包装：持有数据库叶锁直到事务提交并刷新锚点（或回滚释放），
/// 防止并发的通道审计写入穿插进未提交事务或错乱哈希链顺序。
/// </summary>
public sealed class GuardTransaction : IDisposable
{
    private readonly GuardDb _db;
    private bool _committed;
    private bool _disposed;

    internal GuardTransaction(GuardDb db)
    {
        _db = db;
        Monitor.Enter(_db.SyncRoot);
        try
        {
            Inner = _db.Connection.BeginTransaction();
        }
        catch
        {
            Monitor.Exit(_db.SyncRoot);
            throw;
        }
    }

    public SqliteTransaction Inner { get; }

    public static implicit operator SqliteTransaction(GuardTransaction tx) => tx.Inner;

    public void Commit()
    {
        Inner.Commit();
        _committed = true;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            if (!_committed)
            {
                _db.OnTransactionRollback?.Invoke();
            }

            Inner.Dispose();
        }
        finally
        {
            Monitor.Exit(_db.SyncRoot);
        }
    }
}

/// <summary>
/// 哈希链审计：hash_i = SHA256(prev_hash | seq | at | kind | actor | payload)。
/// 另在审计目录里写一个锚点文件（最后一条的序号和哈希），用来发现「截掉尾部」这种不破坏链的篡改。
/// 全部读写均受 <see cref="GuardDb.SyncRoot"/> 串行保护，独立于引擎 _gate。
/// </summary>
public sealed class AuditLog
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };
    private readonly GuardDb _db;
    private readonly string _anchorPath;
    private readonly TimeProvider _clock;

    public AuditLog(GuardDb db, string auditDir, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
        Directory.CreateDirectory(auditDir);
        _anchorPath = System.IO.Path.Combine(auditDir, "anchor.json");
        _db.OnTransactionRollback = ClearPendingAnchor;
    }

    public string AnchorPath => _anchorPath;

    public long Append(SqliteTransaction? tx, string kind, string actor, object payload)
    {
        var json = JsonSerializer.Serialize(payload, Json);
        lock (_db.SyncRoot)
        {
            var last = _db.Query("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1", r => (r.GetInt64(0), r.GetString(1)), tx);
            var seq = last.Count == 0 ? 1 : last[0].Item1 + 1;
            var prev = last.Count == 0 ? Genesis : last[0].Item2;
            var at = GuardDb.Ts(_clock.GetUtcNow());
            var hash = Hash(prev, seq, at, kind, actor, json);
            _db.Exec("INSERT INTO audit(seq,at,kind,actor,payload,prev_hash,hash) VALUES($s,$a,$k,$ac,$p,$ph,$h)", tx,
                ("$s", seq), ("$a", at), ("$k", kind), ("$ac", actor), ("$p", json), ("$ph", prev), ("$h", hash));
            _pendingAnchor = (seq, hash);
            if (tx == null)
            {
                FlushAnchor();
            }

            return seq;
        }
    }

    private (long Seq, string Hash)? _pendingAnchor;

    internal void ClearPendingAnchor()
    {
        lock (_db.SyncRoot)
        {
            _pendingAnchor = null;
        }
    }

    /// <summary>事务提交后调用，刷新锚点文件（先写临时文件再原子替换）。</summary>
    public void FlushAnchor()
    {
        lock (_db.SyncRoot)
        {
            if (_pendingAnchor is not { } a)
            {
                return;
            }

            var tmp = _anchorPath + ".tmp";
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { seq = a.Seq, hash = a.Hash }));
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tmp, _anchorPath, overwrite: true);
            _pendingAnchor = null;
        }
    }

    public static string Hash(string prev, long seq, string at, string kind, string actor, string payload)
    {
        var s = string.Join('\u001F', prev, seq.ToString(CultureInfo.InvariantCulture), at, kind, actor, payload);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    }

    /// <summary>
    /// 校验链与锚点。返回 null 表示完好；否则返回问题描述。
    /// <paramref name="fromSeq"/> 大于 1 时表示你确认过一次断链（「重新锚定」）：从那一条开始校验，它的 prev 不再核对。
    /// </summary>
    public string? Verify(long fromSeq = 1)
    {
        if (fromSeq < 1)
        {
            return "audit_rebase_invalid";
        }

        lock (_db.SyncRoot)
        {
            var prev = Genesis;
            long expectSeq = fromSeq;
            string? err = null;
            long lastSeq = 0;
            using (var cmd = _db.Cmd("SELECT seq,at,kind,actor,payload,prev_hash,hash FROM audit WHERE seq >= $f ORDER BY seq", null, ("$f", fromSeq)))
            using (var r = cmd.ExecuteReader())
            {
                while (r.Read())
                {
                    var seq = r.GetInt64(0);
                    if (seq != expectSeq)
                    {
                        err = $"audit_gap at seq {expectSeq}";
                        break;
                    }

                    if (seq == fromSeq && fromSeq > 1)
                    {
                        // RT-12a：重新锚定的起点必须是 Shell 显式确认完整性后写入的 integrity_accepted 记录
                        if (r.GetString(2) != "integrity_accepted" || r.GetString(3) != "shell")
                        {
                            err = $"audit_rebase_invalid at seq {seq}";
                            break;
                        }

                        prev = r.GetString(5);
                    }

                    if (r.GetString(5) != prev)
                    {
                        err = $"audit_prev_mismatch at seq {seq}";
                        break;
                    }

                    var h = Hash(prev, seq, r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4));
                    if (h != r.GetString(6))
                    {
                        err = $"audit_hash_mismatch at seq {seq}";
                        break;
                    }

                    prev = h;
                    lastSeq = seq;
                    expectSeq++;
                }
            }

            if (err != null)
            {
                return err;
            }

            if (fromSeq > 1 && lastSeq == 0)
            {
                return "audit_rebase_invalid";
            }

            if (!File.Exists(_anchorPath))
            {
                return lastSeq == 0 ? null : "audit_anchor_missing";
            }

            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(_anchorPath));
                var aSeq = doc.RootElement.GetProperty("seq").GetInt64();
                var aHash = doc.RootElement.GetProperty("hash").GetString();
                if (aSeq > lastSeq || (lastSeq == 0 && fromSeq > 1))
                {
                    return $"audit_truncated (anchor {aSeq} > db {lastSeq})";
                }

                // 锚点落后于库是允许的（提交后、刷新锚点前崩溃），但锚点那一条必须在链上
                var onChain = _db.Scalar("SELECT hash FROM audit WHERE seq=$s", null, ("$s", aSeq)) as string;
                return onChain == aHash ? null : "audit_anchor_mismatch";
            }
            catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                return "audit_anchor_corrupt";
            }
        }
    }

    /// <summary>崩溃恢复后把锚点追平到库里最后一条（链本身已校验通过时调用）。</summary>
    public void ResyncAnchor()
    {
        lock (_db.SyncRoot)
        {
            var last = _db.Query("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1", r => (r.GetInt64(0), r.GetString(1)));
            if (last.Count > 0)
            {
                _pendingAnchor = last[0];
                FlushAnchor();
            }
        }
    }

    /// <summary>返回当前审计链头（序号与完整哈希；空链返回 (0, Genesis)）。</summary>
    public (long Seq, string Hash) Head()
    {
        lock (_db.SyncRoot)
        {
            var last = _db.Query("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1", r => (r.GetInt64(0), r.GetString(1)));
            return last.Count == 0 ? (0, Genesis) : last[0];
        }
    }

    /// <summary>按序号查询链上记录的哈希，不存在返回 null。</summary>
    public string? HashAt(long seq)
    {
        lock (_db.SyncRoot)
        {
            return _db.Scalar("SELECT hash FROM audit WHERE seq=$s", null, ("$s", seq)) as string;
        }
    }

    /// <summary>
    /// RT-11 意图入链核验：检查 intents 表中全部未完成意图（state='begun'）是否与审计链中的
    /// intent_begun / intent_ended / reconciled 记录逐项一致；发现伪造、篡改或重放旧意图时返回 intent_chain_mismatch。
    /// </summary>
    public string? VerifyIntents(long fromSeq = 1)
    {
        lock (_db.SyncRoot)
        {
            var openIntents = _db.Query(
                "SELECT id, kind, payload_json FROM intents WHERE state='begun'",
                r => (Id: r.GetString(0), Kind: r.GetString(1), PayloadJson: r.GetString(2)));
            if (openIntents.Count == 0)
            {
                return null;
            }

            var begun = new Dictionary<string, (string Kind, string PayloadJson)>(StringComparer.Ordinal);
            var ended = new HashSet<string>(StringComparer.Ordinal);
            using (var cmd = _db.Cmd("SELECT kind, actor, payload FROM audit WHERE seq >= $f AND kind IN ('intent_begun','intent_ended','reconciled') ORDER BY seq", null, ("$f", fromSeq)))
            using (var r = cmd.ExecuteReader())
            {
                while (r.Read())
                {
                    var kind = r.GetString(0);
                    var actor = r.GetString(1);
                    if (actor != "guard")
                    {
                        continue;
                    }

                    using var doc = JsonDocument.Parse(r.GetString(2));
                    var root = doc.RootElement;
                    if (kind == "intent_begun")
                    {
                        if (root.TryGetProperty("intent_id", out var idEl) && idEl.ValueKind == JsonValueKind.String
                            && root.TryGetProperty("kind", out var kEl) && kEl.ValueKind == JsonValueKind.String
                            && root.TryGetProperty("payload_json", out var pEl) && pEl.ValueKind == JsonValueKind.String)
                        {
                            var iid = idEl.GetString()!;
                            begun[iid] = (kEl.GetString()!, pEl.GetString()!);
                        }
                    }
                    else
                    {
                        if (kind == "reconciled"
                            && ((root.TryGetProperty("emergency_stopped", out var esEl) && esEl.ValueKind == JsonValueKind.True)
                                || (root.TryGetProperty("integrity_locked", out var ilEl) && ilEl.ValueKind == JsonValueKind.True)))
                        {
                            // 急停或完整性锁定期间对账跳过了破坏性清理，意图仍合法处于 begun 状态，不视为已终结
                            continue;
                        }

                        var keyName = kind == "intent_ended" ? "intent_id" : "intent";
                        if (root.TryGetProperty(keyName, out var idEl) && idEl.ValueKind == JsonValueKind.String)
                        {
                            var iid = idEl.GetString()!;
                            begun.Remove(iid);
                            ended.Add(iid);
                        }
                    }
                }
            }

            foreach (var (id, kind, payloadJson) in openIntents)
            {
                if (ended.Contains(id)
                    || !begun.TryGetValue(id, out var expected)
                    || expected.Kind != kind
                    || expected.PayloadJson != payloadJson)
                {
                    return "intent_chain_mismatch";
                }
            }

            return null;
        }
    }
}
