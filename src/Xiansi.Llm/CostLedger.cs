using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Xiansi.Llm;

public sealed record CostRecord(
    long Id,
    DateTimeOffset AtUtc,
    string Source,
    string Tier,
    string Model,
    long InputTokens,
    long OutputTokens,
    decimal CostCny,
    string? CycleId,
    string? ExternalRef);

public sealed record TemporaryOverride(
    DateTimeOffset GrantedAtUtc,
    DateTimeOffset? ExpiresAtUtc,
    decimal? ExtraCny,
    decimal SpentAtGrantCny,
    string Reason);

public sealed record BudgetSnapshot(
    DateTimeOffset AsOfUtc,
    decimal HourlySpentCny,
    decimal DailySpentCny,
    decimal MonthlySpentCny,
    decimal GuardReviewCostCny,
    BudgetConfig Config,
    IReadOnlyList<string> BreachedThresholds,
    bool AutonomousPaused,
    TemporaryOverride? ActiveOverride)
{
    public JsonObject ToJson() => new()
    {
        ["as_of_utc"] = AsOfUtc.ToString("O"),
        ["hourly_spent_cny"] = Math.Round(HourlySpentCny, 4),
        ["daily_spent_cny"] = Math.Round(DailySpentCny, 4),
        ["monthly_spent_cny"] = Math.Round(MonthlySpentCny, 4),
        ["guard_review_cost_cny"] = Math.Round(GuardReviewCostCny, 4),
        ["daily_limit_cny"] = Config.DailyEnabled ? Config.DailyLimitCny : null,
        ["monthly_limit_cny"] = Config.MonthlyEnabled ? Config.MonthlyLimitCny : null,
        ["hourly_spike_limit_cny"] = Config.HourlySpikeEnabled ? Config.HourlySpikeLimitCny : null,
        ["breached_thresholds"] = new JsonArray([.. BreachedThresholds.Select(t => (JsonNode)t)]),
        ["autonomous_paused"] = AutonomousPaused,
        ["temporary_override_active"] = ActiveOverride != null,
        ["temporary_override_reason"] = ActiveOverride?.Reason,
    };

    public string ToPromptSummary()
    {
        var dayLimit = Config.DailyEnabled ? $"¥{Config.DailyLimitCny:F2}" : "已关闭";
        var monthLimit = Config.MonthlyEnabled ? $"¥{Config.MonthlyLimitCny:F2}" : "已关闭";
        var hourLimit = Config.HourlySpikeEnabled ? $"¥{Config.HourlySpikeLimitCny:F2}" : "已关闭";
        var status = AutonomousPaused
            ? $"已触及上限（{string.Join(", ", BreachedThresholds)}），自主唤醒已暂停"
            : ActiveOverride != null
                ? $"临时放行中（{ActiveOverride.Reason}）"
                : "正常";
        return $"账本（含 Guard 审查 ¥{GuardReviewCostCny:F4}）：1h ¥{HourlySpentCny:F4}/{hourLimit}，今日 ¥{DailySpentCny:F4}/{dayLimit}，本月 ¥{MonthlySpentCny:F4}/{monthLimit}；状态：{status}";
    }
}

public sealed record BudgetAlert(DateTimeOffset AtUtc, IReadOnlyList<string> BreachedThresholds, BudgetSnapshot Snapshot);

/// <summary>只追加的花费账本存储（可共用 core.db 或独立 SQLite 库）。</summary>
public interface ICostStore
{
    void Record(DateTimeOffset atUtc, string source, string tier, string model, long inputTokens, long outputTokens, decimal costCny, string? cycleId, string? externalRef = null);

    bool HasExternalRef(string externalRef);

    IReadOnlyList<CostRecord> QuerySince(DateTimeOffset sinceUtc);

    decimal SumAllForSource(string source);
}

public sealed class SqliteCostStore : ICostStore, IDisposable
{
    private readonly SqliteConnection _conn;
    private readonly bool _ownsConnection;
    private readonly object _lock = new();

    public SqliteCostStore(string dbPath)
    {
        var dir = Path.GetDirectoryName(dbPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        _conn = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        _conn.Open();
        _ownsConnection = true;
        Exec("PRAGMA journal_mode=WAL;");
        Exec("PRAGMA synchronous=FULL;");
        Exec("PRAGMA busy_timeout=5000;");
        EnsureSchema();
    }

    public SqliteCostStore(SqliteConnection existingConnection, object? sharedLock = null)
    {
        _conn = existingConnection;
        _ownsConnection = false;
        _lock = sharedLock ?? new object();
        EnsureSchema();
    }

    private void EnsureSchema()
    {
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
                external_ref TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_llm_usage_at ON llm_usage(at_utc);
            CREATE UNIQUE INDEX IF NOT EXISTS ix_llm_usage_extref ON llm_usage(external_ref) WHERE external_ref IS NOT NULL;
            """);
    }

    public void Record(DateTimeOffset atUtc, string source, string tier, string model, long inputTokens, long outputTokens, decimal costCny, string? cycleId, string? externalRef = null)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT OR IGNORE INTO llm_usage(at_utc, source, tier, model, input_tokens, output_tokens, cost_cny, cycle_id, external_ref)
                VALUES($a, $s, $t, $m, $in, $out, $c, $cid, $ref)
                """;
            cmd.Parameters.AddWithValue("$a", atUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$s", source);
            cmd.Parameters.AddWithValue("$t", tier);
            cmd.Parameters.AddWithValue("$m", model);
            cmd.Parameters.AddWithValue("$in", inputTokens);
            cmd.Parameters.AddWithValue("$out", outputTokens);
            cmd.Parameters.AddWithValue("$c", (double)costCny);
            cmd.Parameters.AddWithValue("$cid", (object?)cycleId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$ref", (object?)externalRef ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
    }

    public bool HasExternalRef(string externalRef)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT 1 FROM llm_usage WHERE external_ref=$r LIMIT 1";
            cmd.Parameters.AddWithValue("$r", externalRef);
            return cmd.ExecuteScalar() != null;
        }
    }

    public IReadOnlyList<CostRecord> QuerySince(DateTimeOffset sinceUtc)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT id, at_utc, source, tier, model, input_tokens, output_tokens, cost_cny, cycle_id, external_ref FROM llm_usage WHERE at_utc >= $s ORDER BY id";
            cmd.Parameters.AddWithValue("$s", sinceUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            using var r = cmd.ExecuteReader();
            var list = new List<CostRecord>();
            while (r.Read())
            {
                list.Add(new CostRecord(
                    r.GetInt64(0),
                    DateTimeOffset.Parse(r.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
                    r.GetString(2),
                    r.GetString(3),
                    r.GetString(4),
                    r.GetInt64(5),
                    r.GetInt64(6),
                    (decimal)r.GetDouble(7),
                    r.IsDBNull(8) ? null : r.GetString(8),
                    r.IsDBNull(9) ? null : r.GetString(9)));
            }

            return list;
        }
    }

    public decimal SumAllForSource(string source)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT COALESCE(SUM(cost_cny), 0) FROM llm_usage WHERE source=$s";
            cmd.Parameters.AddWithValue("$s", source);
            var val = cmd.ExecuteScalar();
            return val is null or DBNull ? 0m : Convert.ToDecimal(val, CultureInfo.InvariantCulture);
        }
    }

    private void Exec(string sql)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = sql;
            cmd.ExecuteNonQuery();
        }
    }

    public void Dispose()
    {
        if (_ownsConnection)
        {
            _conn.Dispose();
        }
    }
}

/// <summary>
/// 花费控制器（总方案 13.2）：
/// - 单日 ¥8 / 单月 ¥60 / 1 小时飙升 ¥5，每道可单独关闭，运行中修改立即生效；
/// - 触发后暂停自主唤醒并发出提醒；用户指令照常执行并同样计入花费；
/// - 提供「临时放行」接口；
/// - 支持同步 Guard 侧语义审查花费到同一本账本。
/// </summary>
public sealed class BudgetController
{
    public const string SourceCore = "core";
    public const string SourceGuardReview = "guard_review";

    private readonly ICostStore _store;
    private readonly TimeProvider _clock;
    private readonly object _sync = new();
    private BudgetConfig _config;
    private TemporaryOverride? _override;
    private bool _lastPaused;

    public BudgetController(ICostStore store, TimeProvider clock, BudgetConfig? initialConfig = null)
    {
        _store = store;
        _clock = clock;
        _config = initialConfig ?? new BudgetConfig();
    }

    /// <summary>触发阈值暂停自主唤醒时发出提醒。</summary>
    public event Action<BudgetAlert>? BudgetExceeded;

    /// <summary>阈值变更、临时放行或恢复时通知调度器立即重算。</summary>
    public event Action? PolicyChanged;

    public BudgetConfig Config
    {
        get
        {
            lock (_sync)
            {
                return _config;
            }
        }
    }

    /// <summary>运行中修改阈值或开关：立即生效。</summary>
    public void UpdateConfig(BudgetConfig newConfig)
    {
        ArgumentNullException.ThrowIfNull(newConfig);
        lock (_sync)
        {
            _config = newConfig;
            var snap = EvaluateLocked(_clock.GetUtcNow());
            _lastPaused = snap.AutonomousPaused;
        }

        PolicyChanged?.Invoke();
    }

    /// <summary>「临时放行」接口：按额外金额和/或有效期放行自主唤醒。</summary>
    public TemporaryOverride GrantTemporaryOverride(string reason, TimeSpan? duration = null, decimal? extraCny = null)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            throw new ArgumentException("Override reason is required", nameof(reason));
        }

        TemporaryOverride ov;
        lock (_sync)
        {
            var now = _clock.GetUtcNow();
            var currentSnap = EvaluateLocked(now);
            ov = new TemporaryOverride(
                now,
                duration is { } d ? now + d : null,
                extraCny,
                currentSnap.MonthlySpentCny,
                reason.Trim());
            _override = ov;
            _lastPaused = false;
        }

        PolicyChanged?.Invoke();
        return ov;
    }

    public void RevokeTemporaryOverride()
    {
        lock (_sync)
        {
            _override = null;
        }

        PolicyChanged?.Invoke();
    }

    public void RecordUsage(string source, ModelTier tier, string model, long inputTokens, long outputTokens, decimal costCny, string? cycleId, string? externalRef = null)
    {
        _store.Record(_clock.GetUtcNow(), source, tier.ToString().ToLowerInvariant(), model, inputTokens, outputTokens, costCny, cycleId, externalRef);
        EvaluateAndNotify();
    }

    /// <summary>
    /// 从 Guard 的 <c>guard_status</c> 同步审查费用进账本：
    /// 若返回了带 id/时间戳的 <c>reviewer_recent_costs</c>，逐条按 <c>external_ref</c> 幂等写入；
    /// 否则按累计 <c>reviewer_cost_cny</c> 的增量补记。
    /// </summary>
    public void SyncGuardReviewCost(JsonObject guardStatus)
    {
        if (guardStatus["reviewer_recent_costs"] is JsonArray arr && arr.Count > 0)
        {
            var added = false;
            foreach (var item in arr.OfType<JsonObject>())
            {
                var id = item["id"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(id))
                {
                    continue;
                }

                var extRef = "guard_review:" + id;
                if (_store.HasExternalRef(extRef))
                {
                    continue;
                }

                var at = item["at_utc"]?.GetValue<string>() is { } ts
                    ? DateTimeOffset.Parse(ts, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime()
                    : _clock.GetUtcNow();
                var model = item["model"]?.GetValue<string>() ?? "reviewer";
                var inTok = ReadInt64(item["input_tokens"]);
                var outTok = ReadInt64(item["output_tokens"]);
                var cost = ReadDecimal(item["cost_cny"]);
                _store.Record(at, SourceGuardReview, "triage", model, inTok, outTok, cost, null, extRef);
                added = true;
            }

            if (added)
            {
                EvaluateAndNotify();
            }

            return;
        }

        if (guardStatus["reviewer_cost_cny"] is { } totalNode)
        {
            var totalGuardCost = ReadDecimal(totalNode);
            var recorded = _store.SumAllForSource(SourceGuardReview);
            var delta = totalGuardCost - recorded;
            if (delta > 0.000001m)
            {
                _store.Record(_clock.GetUtcNow(), SourceGuardReview, "triage", "guard_reviewer", 0, 0, delta, null, null);
                EvaluateAndNotify();
            }
        }
    }

    private static long ReadInt64(JsonNode? node)
    {
        if (node is not JsonValue v)
        {
            return 0;
        }

        if (v.TryGetValue<long>(out var l))
        {
            return l;
        }

        if (v.TryGetValue<int>(out var i))
        {
            return i;
        }

        return v.TryGetValue<double>(out var d) ? (long)d : 0;
    }

    private static decimal ReadDecimal(JsonNode? node)
    {
        if (node is not JsonValue v)
        {
            return 0m;
        }

        if (v.TryGetValue<decimal>(out var m))
        {
            return m;
        }

        if (v.TryGetValue<double>(out var d))
        {
            return (decimal)d;
        }

        if (v.TryGetValue<long>(out var l))
        {
            return l;
        }

        return v.TryGetValue<int>(out var i) ? i : 0m;
    }

    public BudgetSnapshot GetSnapshot()
    {
        lock (_sync)
        {
            return EvaluateLocked(_clock.GetUtcNow());
        }
    }

    /// <summary>自主唤醒门控：返回 null 允许；否则返回暂停原因并触发提醒。</summary>
    public string? CheckAutonomousGate()
    {
        BudgetAlert? alert = null;
        BudgetSnapshot snap;
        lock (_sync)
        {
            snap = EvaluateLocked(_clock.GetUtcNow());
            if (snap.AutonomousPaused && !_lastPaused)
            {
                _lastPaused = true;
                alert = new BudgetAlert(snap.AsOfUtc, snap.BreachedThresholds, snap);
            }
            else if (!snap.AutonomousPaused)
            {
                _lastPaused = false;
            }
        }

        if (alert != null)
        {
            BudgetExceeded?.Invoke(alert);
        }

        return snap.AutonomousPaused ? "budget_exceeded:" + string.Join(",", snap.BreachedThresholds) : null;
    }

    private void EvaluateAndNotify()
    {
        BudgetAlert? alert = null;
        lock (_sync)
        {
            var snap = EvaluateLocked(_clock.GetUtcNow());
            if (snap.AutonomousPaused && !_lastPaused)
            {
                _lastPaused = true;
                alert = new BudgetAlert(snap.AsOfUtc, snap.BreachedThresholds, snap);
            }
            else if (!snap.AutonomousPaused)
            {
                _lastPaused = false;
            }
        }

        if (alert != null)
        {
            BudgetExceeded?.Invoke(alert);
        }
    }

    private BudgetSnapshot EvaluateLocked(DateTimeOffset now)
    {
        var utc = now.ToUniversalTime();
        var monthStart = new DateTimeOffset(utc.Year, utc.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var dayStart = new DateTimeOffset(utc.Year, utc.Month, utc.Day, 0, 0, 0, TimeSpan.Zero);
        var hourStart = utc - TimeSpan.FromHours(1);
        var queryStart = hourStart < monthStart ? hourStart : monthStart;

        var rows = _store.QuerySince(queryStart);
        decimal hourly = 0m, daily = 0m, monthly = 0m, guardMonthly = 0m;
        foreach (var r in rows)
        {
            if (r.AtUtc >= hourStart)
            {
                hourly += r.CostCny;
            }

            if (r.AtUtc >= dayStart)
            {
                daily += r.CostCny;
            }

            if (r.AtUtc >= monthStart)
            {
                monthly += r.CostCny;
                if (string.Equals(r.Source, SourceGuardReview, StringComparison.Ordinal))
                {
                    guardMonthly += r.CostCny;
                }
            }
        }

        var breached = new List<string>();
        if (_config.HourlySpikeEnabled && hourly >= _config.HourlySpikeLimitCny)
        {
            breached.Add("hourly_spike");
        }

        if (_config.DailyEnabled && daily >= _config.DailyLimitCny)
        {
            breached.Add("daily_limit");
        }

        if (_config.MonthlyEnabled && monthly >= _config.MonthlyLimitCny)
        {
            breached.Add("monthly_limit");
        }

        // 检查临时放行是否仍然有效
        TemporaryOverride? activeOverride = null;
        if (_override is { } ov)
        {
            var timeValid = ov.ExpiresAtUtc == null || utc < ov.ExpiresAtUtc.Value;
            var budgetValid = ov.ExtraCny == null || (monthly - ov.SpentAtGrantCny) < ov.ExtraCny.Value;
            if (timeValid && budgetValid)
            {
                activeOverride = ov;
            }
            else
            {
                _override = null;
            }
        }

        var paused = breached.Count > 0 && activeOverride == null;
        return new BudgetSnapshot(utc, hourly, daily, monthly, guardMonthly, _config, breached, paused, activeOverride);
    }
}
