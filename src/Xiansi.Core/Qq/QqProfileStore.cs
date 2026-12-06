using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using Xiansi.Core.Memory;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Qq;

public sealed record QqPersonProfile(
    long QqId,
    string Nickname,
    string Impression,
    IReadOnlyList<string> Memes,
    IReadOnlyList<string> Facts,
    bool Wary,
    string EffectiveTrust,
    bool Tainted,
    DateTimeOffset UpdatedAt);

/// <summary>
/// QQ 一人一档跨群社交记忆池（ADR-048 第 6.6 节，存进 core.db）：
/// - 按 QQ 号一人一档记录昵称、事实、梗、印象与 wary 标记；
/// - 组装上下文时为当前说话人和被 @ 的人各注入 ≤8 条事实；
/// - wary 标记只能降低信任（提醒谨慎防套话 -> wary_social），绝不能提高信任；
/// - 池中从外部社交提炼的新条目一律标污（tainted=true），整理后进入 memory_staged_promotions 由主人手动勾选升格。
/// </summary>
public sealed class QqProfileStore
{
    public const int DefaultMaxFactsPerPerson = 8;
    public const string TrustSocial = "social";
    public const string TrustWarySocial = "wary_social";

    private static readonly JsonSerializerOptions RelaxedJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private readonly CoreDb _db;
    private readonly TimeProvider _clock;

    public QqProfileStore(CoreDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
        EnsureSchema();
    }

    private void EnsureSchema()
    {
        _db.Exec("""
            CREATE TABLE IF NOT EXISTS qq_profiles(
                qq_id INTEGER PRIMARY KEY,
                nickname TEXT NOT NULL DEFAULT '',
                impression TEXT NOT NULL DEFAULT '',
                memes_json TEXT NOT NULL DEFAULT '[]',
                wary INTEGER NOT NULL DEFAULT 0,
                trust_level TEXT NOT NULL DEFAULT 'social',
                tainted INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS qq_profile_facts(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                qq_id INTEGER NOT NULL,
                fact TEXT NOT NULL,
                source_group_id INTEGER NULL,
                tainted INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                UNIQUE(qq_id, fact)
            );
            CREATE INDEX IF NOT EXISTS ix_qq_profile_facts_qq ON qq_profile_facts(qq_id, id DESC);
            """);
    }

    /// <summary>
    /// 计算社交档案有效信任等级：社交档案池永不产出 owner 权限；wary=true 只能单调降级到 wary_social，绝不能提权。
    /// </summary>
    public static string ComputeEffectiveTrust(string? requestedTrust, bool wary)
    {
        if (wary)
        {
            return TrustWarySocial;
        }

        // 社交记忆池中任何人物都绝不可被抬升为 owner
        return TrustSocial;
    }

    /// <summary>创建或更新一人一档档案（外部社交条目强制 tainted=true，wary 单调降信）。</summary>
    public QqPersonProfile UpsertProfile(
        long qqId,
        string? nickname = null,
        string? impression = null,
        IEnumerable<string>? memes = null,
        bool? wary = null,
        string? requestedTrust = null)
    {
        if (qqId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(qqId), "QQ ID must be positive");
        }

        var existing = GetProfile(qqId, maxFacts: 0);
        var effectiveNick = !string.IsNullOrWhiteSpace(nickname) ? nickname.Trim() : existing?.Nickname ?? string.Empty;
        var effectiveImpression = impression != null ? impression.Trim() : existing?.Impression ?? string.Empty;

        var mergedMemes = new List<string>(existing?.Memes ?? []);
        if (memes != null)
        {
            foreach (var m in memes)
            {
                var trimmed = m?.Trim();
                if (!string.IsNullOrEmpty(trimmed) && !mergedMemes.Contains(trimmed, StringComparer.Ordinal))
                {
                    mergedMemes.Add(trimmed);
                }
            }
        }

        // wary 标记支持显式更新，但计算信任等级时只能降低、绝不能提权
        var effectiveWary = wary ?? existing?.Wary ?? false;
        var effectiveTrust = ComputeEffectiveTrust(requestedTrust, effectiveWary);
        var now = _clock.GetUtcNow();
        var memesJson = JsonSerializer.Serialize(mergedMemes, RelaxedJson);

        _db.Exec("""
            INSERT INTO qq_profiles(qq_id, nickname, impression, memes_json, wary, trust_level, tainted, updated_at)
            VALUES($q, $n, $imp, $mj, $w, $tr, 1, $at)
            ON CONFLICT(qq_id) DO UPDATE SET
                nickname = excluded.nickname,
                impression = excluded.impression,
                memes_json = excluded.memes_json,
                wary = excluded.wary,
                trust_level = excluded.trust_level,
                tainted = 1,
                updated_at = excluded.updated_at
            """,
            ("$q", qqId),
            ("$n", effectiveNick),
            ("$imp", effectiveImpression),
            ("$mj", memesJson),
            ("$w", effectiveWary ? 1 : 0),
            ("$tr", effectiveTrust),
            ("$at", CoreDb.Ts(now)));

        return GetProfile(qqId, DefaultMaxFactsPerPerson)!;
    }

    /// <summary>向指定 QQ 号档案追加一条事实（强制标污 tainted=true，去重幂等）。</summary>
    public bool AddFact(long qqId, string fact, long? sourceGroupId = null)
    {
        if (qqId <= 0 || string.IsNullOrWhiteSpace(fact))
        {
            return false;
        }

        var trimmed = fact.Trim();
        var now = _clock.GetUtcNow();
        // 确保档案主行存在
        if (_db.Scalar("SELECT 1 FROM qq_profiles WHERE qq_id=$q", ("$q", qqId)) == null)
        {
            UpsertProfile(qqId);
        }

        var changed = _db.Exec("""
            INSERT OR IGNORE INTO qq_profile_facts(qq_id, fact, source_group_id, tainted, created_at)
            VALUES($q, $f, $g, 1, $at)
            """,
            ("$q", qqId),
            ("$f", trimmed),
            ("$g", sourceGroupId),
            ("$at", CoreDb.Ts(now)));

        if (changed > 0)
        {
            _db.Exec("UPDATE qq_profiles SET updated_at=$at, tainted=1 WHERE qq_id=$q", ("$at", CoreDb.Ts(now)), ("$q", qqId));
        }

        return changed > 0;
    }

    /// <summary>读取单个人物档案，事实严格限制 ≤ maxFacts（默认 8 条，取最新）。</summary>
    public QqPersonProfile? GetProfile(long qqId, int maxFacts = DefaultMaxFactsPerPerson)
    {
        var row = _db.Query(
            "SELECT qq_id, nickname, impression, memes_json, wary, trust_level, tainted, updated_at FROM qq_profiles WHERE qq_id=$q",
            r => (
                QqId: r.GetInt64(0),
                Nickname: r.GetString(1),
                Impression: r.GetString(2),
                MemesJson: r.GetString(3),
                Wary: r.GetInt64(4) != 0,
                TrustLevel: r.GetString(5),
                Tainted: r.GetInt64(6) != 0,
                UpdatedAt: CoreDb.ParseTs(r.GetString(7))),
            ("$q", qqId)).FirstOrDefault();

        if (row.QqId == 0)
        {
            return null;
        }

        List<string> memes;
        try
        {
            memes = JsonSerializer.Deserialize<List<string>>(row.MemesJson) ?? [];
        }
        catch (JsonException)
        {
            memes = [];
        }

        IReadOnlyList<string> facts = [];
        if (maxFacts > 0)
        {
            var capped = Math.Clamp(maxFacts, 1, 50);
            facts = _db.Query(
                "SELECT fact FROM qq_profile_facts WHERE qq_id=$q ORDER BY id DESC LIMIT $lim",
                r => r.GetString(0),
                ("$q", qqId),
                ("$lim", capped));
        }

        var effectiveTrust = ComputeEffectiveTrust(row.TrustLevel, row.Wary);
        return new QqPersonProfile(
            row.QqId,
            row.Nickname,
            row.Impression,
            memes,
            facts,
            row.Wary,
            effectiveTrust,
            Tainted: true,
            row.UpdatedAt);
    }

    /// <summary>按 QQ 号列表批量读取人物档案（每人事实严格 ≤ maxFactsPerPerson，默认 8 条）。</summary>
    public IReadOnlyList<QqPersonProfile> GetProfilesForContext(
        IEnumerable<long> qqIds,
        int maxFactsPerPerson = DefaultMaxFactsPerPerson)
    {
        var result = new List<QqPersonProfile>();
        var seen = new HashSet<long>();
        foreach (var id in qqIds)
        {
            if (id <= 0 || !seen.Add(id))
            {
                continue;
            }

            var profile = GetProfile(id, maxFactsPerPerson);
            if (profile != null)
            {
                result.Add(profile);
            }
        }

        return result;
    }

    public int CountProfiles() =>
        Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM qq_profiles") ?? 0, CultureInfo.InvariantCulture);

    public int CountFacts(long qqId) =>
        Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM qq_profile_facts WHERE qq_id=$q", ("$q", qqId)) ?? 0, CultureInfo.InvariantCulture);

    /// <summary>
    /// 将外部社交提炼的新档案条目以标污（tainted=true, ExternalPlatform）形态送入 memory_staged_promotions，
    /// 由主人在控制台手动勾选升格，绝不自动写入核心记忆。
    /// </summary>
    public StagedObservationEnqueueResult StageSocialObservation(
        MemoryStore memory,
        long qqId,
        string content,
        string? rawTaintedText = null,
        string? sourceCycleId = null,
        string? evidence = null)
    {
        return memory.StageExternalObservation(
            category: StagedMemoryCategory.SocialImpression,
            content: content,
            rawTaintedText: rawTaintedText,
            platform: "qq",
            senderId: qqId.ToString(CultureInfo.InvariantCulture),
            sourceTimestamp: _clock.GetUtcNow(),
            evidence: evidence ?? $"qq_profile:{qqId.ToString(CultureInfo.InvariantCulture)}",
            provenance: MemoryProvenance.ExternalPlatform,
            sourceCycleId: sourceCycleId,
            reason: "qq_social_profile_tainted_staged");
    }
}
