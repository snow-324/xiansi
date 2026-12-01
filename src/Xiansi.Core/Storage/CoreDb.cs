using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Xiansi.Core.Storage;

/// <summary>
/// core.db（Core 独占）。WAL + synchronous=FULL：强杀进程后已提交的事务不丢（闹钟不丢）。
/// 时间一律存 ISO 8601 往返格式的 UTC 字符串（同一格式，可直接按字符串排序）。
/// </summary>
public sealed class CoreDb : IDisposable
{
    public const int SchemaVersion = 1;
    private readonly SqliteConnection _conn;
    private readonly object _lock = new();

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
        if (GetMeta("schema_version") != null)
        {
            return;
        }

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
            SetMeta("schema_version", SchemaVersion.ToString(CultureInfo.InvariantCulture));
            return 0;
        });
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _conn.Dispose();
        }
    }
}
