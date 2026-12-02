using System.Globalization;
using Microsoft.Data.Sqlite;
using Xiansi.Llm;

namespace Xiansi.Core.Storage;

/// <summary>
/// core.db（Core 独占）。WAL + synchronous=FULL：强杀进程后已提交的事务不丢（闹钟不丢）。
/// 时间一律存 ISO 8601 往返格式的 UTC 字符串（同一格式，可直接按字符串排序）。
/// </summary>
public sealed class CoreDb : IDisposable
{
    public const int SchemaVersion = 4;
    private readonly SqliteConnection _conn;
    private readonly object _lock = new();
    private bool _vecLoaded;
    private bool _vecAttempted;

    public CoreDb(string path)
    {
        Path = path;
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        _conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        _conn.Open();
        Exec("PRAGMA journal_mode=WAL;");
        Exec("PRAGMA synchronous=FULL;");
        Exec("PRAGMA busy_timeout=5000;");
        Migrate();
    }

    public string Path { get; }

    public bool IsVecExtensionLoaded => _vecLoaded;

    internal SqliteConnection Connection => _conn;

    internal object SyncLock => _lock;

    /// <summary>尝试加载 sqlite-vec（vec0）扩展；失败时保持静默，检索层自动退回到内存余弦计算。</summary>
    public bool TryLoadVecExtension()
    {
        lock (_lock)
        {
            if (_vecAttempted)
            {
                return _vecLoaded;
            }

            _vecAttempted = true;
            try
            {
                _conn.EnableExtensions(true);
                _conn.LoadExtension("vec0");
                _vecLoaded = true;
            }
            catch
            {
                _vecLoaded = false;
            }

            return _vecLoaded;
        }
    }

    public static string Ts(DateTimeOffset t) => t.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    public static DateTimeOffset ParseTs(string s) => DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();

    public int Exec(string sql, params (string, object?)[] args)
    {
        lock (_lock)
        {
            using var cmd = Cmd(sql, args);
            return cmd.ExecuteNonQuery();
        }
    }

    public object? Scalar(string sql, params (string, object?)[] args)
    {
        lock (_lock)
        {
            using var cmd = Cmd(sql, args);
            var v = cmd.ExecuteScalar();
            return v is DBNull ? null : v;
        }
    }

    public List<T> Query<T>(string sql, Func<SqliteDataReader, T> map, params (string, object?)[] args)
    {
        lock (_lock)
        {
            using var cmd = Cmd(sql, args);
            using var r = cmd.ExecuteReader();
            var list = new List<T>();
            while (r.Read())
            {
                list.Add(map(r));
            }

            return list;
        }
    }

    /// <summary>在同一个事务里执行（整体提交或整体回滚）。</summary>
    public T InTransaction<T>(Func<T> body)
    {
        lock (_lock)
        {
            using var tx = _conn.BeginTransaction();
            try
            {
                var r = body();
                tx.Commit();
                return r;
            }
            catch
            {
                tx.Rollback();
                throw;
            }
        }
    }

    public string? GetMeta(string key) => Scalar("SELECT value FROM meta WHERE key=$k", ("$k", key)) as string;

    public void SetMeta(string key, string value) =>
        Exec("INSERT INTO meta(key,value) VALUES($k,$v) ON CONFLICT(key) DO UPDATE SET value=excluded.value", ("$k", key), ("$v", value));

    private SqliteCommand Cmd(string sql, (string, object?)[] args)
    {
        var cmd = _conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (k, v) in args)
        {
            cmd.Parameters.AddWithValue(k, v ?? DBNull.Value);
        }

        return cmd;
    }

    private void Migrate()
    {
        Exec("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)");
        var current = int.TryParse(GetMeta("schema_version"), CultureInfo.InvariantCulture, out var v) ? v : 0;
        if (current < 1)
        {
            InTransaction(() =>
            {
                // 闹钟：由大脑自己设定，10 分钟到 24 小时，必须附理由。duration_s 保留「原本要等多久」，用来在时钟回拨时钳制到期时间。
                Exec("""
                    CREATE TABLE alarms(
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      reason TEXT NOT NULL,
                      set_at TEXT NOT NULL,
                      due_at TEXT NOT NULL,
                      duration_s REAL NOT NULL,
                      state TEXT NOT NULL,          -- pending | fired | cancelled
                      fired_at TEXT NULL,
                      cycle_id TEXT NULL)
                    """);
                Exec("CREATE INDEX alarms_pending ON alarms(state, due_at)");
                Exec("CREATE TABLE activity_mode(id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL, changed_at TEXT NOT NULL, reason TEXT NOT NULL)");
                Exec("""
                    CREATE TABLE cycles(
                      cycle_id TEXT PRIMARY KEY,
                      source TEXT NOT NULL,
                      scope TEXT NOT NULL,
                      light_only INTEGER NOT NULL,
                      status TEXT NOT NULL,         -- running | completed | interrupted | paused_game | aborted
                      state TEXT NOT NULL,
                      started_at TEXT NOT NULL,
                      ended_at TEXT NULL,
                      tool_calls INTEGER NOT NULL DEFAULT 0,
                      checkpoint TEXT NULL,
                      note TEXT NULL)
                    """);
                Exec("CREATE TABLE cycle_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, cycle_id TEXT NOT NULL, step TEXT NOT NULL, at TEXT NOT NULL, detail TEXT NULL)");
                Exec("CREATE INDEX cycle_log_cycle ON cycle_log(cycle_id, seq)");
                // 每一次唤醒的请求与处理结果（推迟、拒绝、执行），用来核对「游戏期间零自主唤醒」
                Exec("CREATE TABLE wake_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, source TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NULL)");
                SetMeta("schema_version", "1");
                return 0;
            });
            current = 1;
        }

        if (current < 2)
        {
            InTransaction(() =>
            {
                // M3：花费账本
                Exec("""
                    CREATE TABLE IF NOT EXISTS llm_usage(
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      at_utc TEXT NOT NULL,
                      source TEXT NOT NULL,
                      tier TEXT NOT NULL,
                      model TEXT NOT NULL,
                      input_tokens INTEGER NOT NULL,
                      output_tokens INTEGER NOT NULL,
                      cost_cny REAL NOT NULL,
                      cycle_id TEXT NULL,
                      external_ref TEXT NULL)
                    """);
                Exec("CREATE INDEX IF NOT EXISTS ix_llm_usage_at ON llm_usage(at_utc)");
                Exec("CREATE UNIQUE INDEX IF NOT EXISTS ix_llm_usage_extref ON llm_usage(external_ref) WHERE external_ref IS NOT NULL");

                // M3：环境认知（带置信度与新旧取代关系）
                Exec("""
                    CREATE TABLE IF NOT EXISTS memory_facts(
                      id TEXT PRIMARY KEY,
                      subject TEXT NOT NULL,
                      fact TEXT NOT NULL,
                      confidence REAL NOT NULL,
                      provenance TEXT NOT NULL,
                      tainted INTEGER NOT NULL,
                      cycle_id TEXT NULL,
                      importance REAL NOT NULL,
                      created_at TEXT NOT NULL,
                      updated_at TEXT NOT NULL,
                      superseded_by TEXT NULL,
                      status TEXT NOT NULL)
                    """);
                Exec("CREATE INDEX IF NOT EXISTS ix_memory_facts_status ON memory_facts(status, subject)");

                // M3：项目与目标
                Exec("""
                    CREATE TABLE IF NOT EXISTS memory_projects(
                      id TEXT PRIMARY KEY,
                      title TEXT NOT NULL,
                      goal TEXT NOT NULL,
                      status TEXT NOT NULL,
                      progress_note TEXT NOT NULL,
                      provenance TEXT NOT NULL,
                      tainted INTEGER NOT NULL,
                      importance REAL NOT NULL,
                      created_at TEXT NOT NULL,
                      updated_at TEXT NOT NULL)
                    """);

                // M3：经验教训（附证据；可从 Guard 的 decisions 表导入）
                Exec("""
                    CREATE TABLE IF NOT EXISTS memory_lessons(
                      id TEXT PRIMARY KEY,
                      lesson TEXT NOT NULL,
                      evidence TEXT NOT NULL,
                      guard_decision_id INTEGER NULL,
                      provenance TEXT NOT NULL,
                      tainted INTEGER NOT NULL,
                      importance REAL NOT NULL,
                      created_at TEXT NOT NULL,
                      status TEXT NOT NULL)
                    """);
                Exec("CREATE UNIQUE INDEX IF NOT EXISTS ix_memory_lessons_gdec ON memory_lessons(guard_decision_id) WHERE guard_decision_id IS NOT NULL");

                // M3：情节日志（每个周期一份完整转录）
                Exec("""
                    CREATE TABLE IF NOT EXISTS memory_episodes(
                      cycle_id TEXT PRIMARY KEY,
                      source TEXT NOT NULL,
                      scope TEXT NOT NULL,
                      summary TEXT NOT NULL,
                      transcript_json TEXT NOT NULL,
                      provenance TEXT NOT NULL,
                      tainted INTEGER NOT NULL,
                      importance REAL NOT NULL,
                      reflected INTEGER NOT NULL DEFAULT 0,
                      created_at TEXT NOT NULL)
                    """);

                // M3：受污染 / 外部来源待升格暂存表（等用户在控制台批准）
                Exec("""
                    CREATE TABLE IF NOT EXISTS memory_staged_promotions(
                      id TEXT PRIMARY KEY,
                      target_layer TEXT NOT NULL,
                      content TEXT NOT NULL,
                      evidence TEXT NULL,
                      provenance TEXT NOT NULL,
                      tainted INTEGER NOT NULL,
                      source_cycle_id TEXT NULL,
                      reason TEXT NOT NULL,
                      status TEXT NOT NULL,
                      created_at TEXT NOT NULL,
                      resolved_at TEXT NULL)
                    """);

                // M3：统一中文混合检索索引（两字切分 FTS5 + 向量 BLOB / sqlite-vec）
                Exec("""
                    CREATE TABLE IF NOT EXISTS memory_search_docs(
                      rid INTEGER PRIMARY KEY AUTOINCREMENT,
                      doc_id TEXT NOT NULL UNIQUE,
                      layer TEXT NOT NULL,
                      ref_id TEXT NOT NULL,
                      text TEXT NOT NULL,
                      provenance TEXT NOT NULL,
                      tainted INTEGER NOT NULL,
                      importance REAL NOT NULL,
                      created_at TEXT NOT NULL,
                      embedding BLOB NULL)
                    """);
                Exec("CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(doc_id UNINDEXED, toks, tokenize='unicode61 remove_diacritics 2')");

                // M3：非阻塞待确认卡片跟踪（删除卡片与越权卡片）
                Exec("""
                    CREATE TABLE IF NOT EXISTS tracked_cards(
                      card_id TEXT PRIMARY KEY,
                      kind TEXT NOT NULL,
                      path TEXT NULL,
                      tool TEXT NULL,
                      status TEXT NOT NULL,
                      cycle_id TEXT NULL,
                      last_checked_at TEXT NULL,
                      last_result_json TEXT NULL,
                      created_at TEXT NOT NULL)
                    """);

                SetMeta("schema_version", "2");
                return 0;
            });
            current = 2;
        }

        if (current < 3)
        {
            InTransaction(() =>
            {
                // M3 修复轮：记录 Z0 越权卡片正文「已外发给云端模型」的一次性账本（跨重启持久有效）
                Exec("""
                    CREATE TABLE IF NOT EXISTS z0_disclosed_cards(
                      card_id TEXT PRIMARY KEY,
                      disclosed_at TEXT NOT NULL)
                    """);
                SetMeta("schema_version", "3");
                return 0;
            });
            current = 3;
        }

        if (current < 4)
        {
            InTransaction(() =>
            {
                // M4 桥接：周期表补充唤醒详情（闹钟理由 / 指令原文）与删除票据号，供 journal.list 返回
                Exec("ALTER TABLE cycles ADD COLUMN wake_detail TEXT NULL");
                Exec("ALTER TABLE cycles ADD COLUMN ticket_id TEXT NULL");
                SetMeta("schema_version", SchemaVersion.ToString(CultureInfo.InvariantCulture));
                return 0;
            });
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _conn.Dispose();
        }
    }
}

/// <summary>基于 <see cref="CoreDb"/> 的 Z0 越权卡片正文一次性外发持久化账本（重启后仍有效）。</summary>
public sealed class SqliteZ0DisclosureLedger : IZ0DisclosureLedger
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;

    public SqliteZ0DisclosureLedger(CoreDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    public bool TryMarkDisclosedOnce(string cardId)
    {
        if (string.IsNullOrWhiteSpace(cardId))
        {
            return false;
        }

        var rows = _db.Exec(
            "INSERT OR IGNORE INTO z0_disclosed_cards(card_id, disclosed_at) VALUES($id, $at)",
            ("$id", cardId), ("$at", CoreDb.Ts(_clock.GetUtcNow())));
        return rows == 1;
    }

    public bool HasBeenDisclosed(string cardId) =>
        !string.IsNullOrWhiteSpace(cardId)
        && _db.Scalar("SELECT 1 FROM z0_disclosed_cards WHERE card_id=$id", ("$id", cardId)) != null;
}
