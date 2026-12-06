using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Memory;

public sealed record EnvironmentFact(
    string Id,
    string Subject,
    string Fact,
    double Confidence,
    MemoryProvenance Provenance,
    bool Tainted,
    string? CycleId,
    double Importance,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    string? SupersededBy,
    string Status);

public sealed record MemoryProject(
    string Id,
    string Title,
    string Goal,
    string Status,
    string ProgressNote,
    MemoryProvenance Provenance,
    bool Tainted,
    double Importance,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record MemoryLesson(
    string Id,
    string Lesson,
    string Evidence,
    long? GuardDecisionId,
    MemoryProvenance Provenance,
    bool Tainted,
    double Importance,
    DateTimeOffset CreatedAt,
    string Status);

public sealed record MemoryEpisode(
    string CycleId,
    string Source,
    string Scope,
    string Summary,
    string TranscriptJson,
    MemoryProvenance Provenance,
    bool Tainted,
    double Importance,
    bool Reflected,
    DateTimeOffset CreatedAt);

public sealed record StagedPromotion(
    string Id,
    string TargetLayer,
    string Content,
    string? Evidence,
    MemoryProvenance Provenance,
    bool Tainted,
    string? SourceCycleId,
    string Reason,
    string Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ResolvedAt,
    string? Category = null,
    string? RawTaintedText = null,
    string? Platform = null,
    string? SenderId = null,
    DateTimeOffset? SourceTimestamp = null,
    IReadOnlyList<string>? RiskKeywords = null,
    string? ResolutionReason = null,
    string? ApprovedCommit = null);

public sealed record StagedObservationEnqueueResult(
    bool Enqueued,
    string? StagedId,
    string? DropReason,
    IReadOnlyList<string> RiskKeywords);

public sealed record StagedSocialApproveResult(
    bool Ok,
    string? CommitHash,
    string? ErrorCode);

public sealed record PromotionResult(bool AutoPromoted, string? ActiveId, string? StagedId, string Reason);

public sealed record GuardDecisionItem(long Id, string CardId, string Decision, string Actor, DateTimeOffset At, string DetailsJson);

/// <summary>
/// 分层记忆存储（存进 <c>core.db</c>，总方案第 7 节）：
/// - 环境认知（带置信度与新旧取代关系）；
/// - 项目与目标；
/// - 经验教训（附证据，支持从 Guard 的 <c>decisions</c> 表导入）；
/// - 情节日志（每周期完整转录）；
/// - 污点与来源升格门禁（外部来源或受污染内容一律进入暂存区，绝不自动升格为核心记忆或经验教训）。
/// </summary>
public sealed class MemoryStore
{
    private readonly CoreDb _db;
    private readonly TimeProvider _clock;
    private readonly MemorySearchEngine _search;
    private readonly CoreMemoryGitStore? _coreMemory;

    public MemoryStore(CoreDb db, TimeProvider clock, MemorySearchEngine search, CoreMemoryGitStore? coreMemory = null)
    {
        _db = db;
        _clock = clock;
        _search = search;
        _coreMemory = coreMemory;
    }

    public MemorySearchEngine Search => _search;

    public CoreMemoryGitStore? CoreMemory => _coreMemory;

    // ------------------------------------------------------------------ 1. 环境认知（带置信度与取代关系）

    public async Task<EnvironmentFact> AddFactAsync(
        string subject,
        string fact,
        double confidence,
        MemoryProvenance provenance,
        bool tainted,
        string? cycleId = null,
        double importance = 5.0,
        CancellationToken ct = default)
    {
        var now = _clock.GetUtcNow();
        var id = NewId("F");
        var effectiveTainted = tainted || ProvenancePolicy.IsExternal(provenance);
        var conf = Math.Clamp(confidence, 0.0, 1.0);
        _db.Exec("""
            INSERT INTO memory_facts(id, subject, fact, confidence, provenance, tainted, cycle_id, importance, created_at, updated_at, superseded_by, status)
            VALUES($id, $sub, $f, $c, $p, $t, $cid, $im, $at, $at, NULL, 'active')
            """,
            ("$id", id), ("$sub", subject), ("$f", fact), ("$c", conf), ("$p", provenance.ToString()),
            ("$t", effectiveTainted ? 1 : 0), ("$cid", cycleId), ("$im", importance), ("$at", CoreDb.Ts(now)));

        await _search.IndexAsync("fact:" + id, "fact", id, $"{subject}：{fact}", provenance, effectiveTainted, importance, now, ct: ct).ConfigureAwait(false);
        return new EnvironmentFact(id, subject, fact, conf, provenance, effectiveTainted, cycleId, importance, now, now, null, "active");
    }

    /// <summary>新事实取代旧事实：旧事实标为 superseded 并记录 superseded_by，保留演化历史。</summary>
    public async Task<EnvironmentFact> SupersedeFactAsync(
        string oldFactId,
        string newFact,
        double confidence,
        MemoryProvenance provenance,
        bool tainted,
        string? cycleId = null,
        double importance = 6.0,
        CancellationToken ct = default)
    {
        var old = GetFact(oldFactId) ?? throw new InvalidOperationException($"Fact not found: {oldFactId}");
        var created = await AddFactAsync(old.Subject, newFact, confidence, provenance, tainted, cycleId, importance, ct).ConfigureAwait(false);
        _db.Exec(
            "UPDATE memory_facts SET status='superseded', superseded_by=$newId, updated_at=$at WHERE id=$oldId",
            ("$newId", created.Id), ("$at", CoreDb.Ts(_clock.GetUtcNow())), ("$oldId", oldFactId));
        return created;
    }

    public EnvironmentFact? GetFact(string id) =>
        _db.Query("SELECT id,subject,fact,confidence,provenance,tainted,cycle_id,importance,created_at,updated_at,superseded_by,status FROM memory_facts WHERE id=$id", MapFact, ("$id", id)).FirstOrDefault();

    public IReadOnlyList<EnvironmentFact> ActiveFacts(string? subject = null) =>
        subject == null
            ? _db.Query("SELECT id,subject,fact,confidence,provenance,tainted,cycle_id,importance,created_at,updated_at,superseded_by,status FROM memory_facts WHERE status='active' ORDER BY updated_at DESC", MapFact)
            : _db.Query("SELECT id,subject,fact,confidence,provenance,tainted,cycle_id,importance,created_at,updated_at,superseded_by,status FROM memory_facts WHERE status='active' AND subject=$s ORDER BY updated_at DESC", MapFact, ("$s", subject));

    // ------------------------------------------------------------------ 2. 项目与目标

    public async Task<MemoryProject> UpsertProjectAsync(
        string? id,
        string title,
        string goal,
        MemoryProvenance provenance,
        string status = "active",
        string progressNote = "",
        bool tainted = false,
        double importance = 7.0,
        CancellationToken ct = default)
    {
        var now = _clock.GetUtcNow();
        var pid = string.IsNullOrWhiteSpace(id) ? NewId("P") : id;
        var effectiveTainted = tainted || ProvenancePolicy.IsExternal(provenance);
        _db.Exec("""
            INSERT INTO memory_projects(id, title, goal, status, progress_note, provenance, tainted, importance, created_at, updated_at)
            VALUES($id, $ti, $g, $st, $pn, $p, $t, $im, $at, $at)
            ON CONFLICT(id) DO UPDATE SET title=excluded.title, goal=excluded.goal, status=excluded.status,
              progress_note=excluded.progress_note, updated_at=excluded.updated_at, importance=excluded.importance
            """,
            ("$id", pid), ("$ti", title), ("$g", goal), ("$st", status), ("$pn", progressNote),
            ("$p", provenance.ToString()), ("$t", effectiveTainted ? 1 : 0), ("$im", importance), ("$at", CoreDb.Ts(now)));

        await _search.IndexAsync("project:" + pid, "project", pid, $"项目 {title}：{goal} {progressNote}", provenance, effectiveTainted, importance, now, ct: ct).ConfigureAwait(false);
        return new MemoryProject(pid, title, goal, status, progressNote, provenance, effectiveTainted, importance, now, now);
    }

    public IReadOnlyList<MemoryProject> ActiveProjects() =>
        _db.Query("SELECT id,title,goal,status,progress_note,provenance,tainted,importance,created_at,updated_at FROM memory_projects WHERE status='active' ORDER BY importance DESC, updated_at DESC", MapProject);

    // ------------------------------------------------------------------ 3. 经验教训（附证据 + 升格污点门禁）

    public async Task<PromotionResult> ProposeLessonAsync(
        string lesson,
        string evidence,
        MemoryProvenance provenance,
        bool tainted,
        string? sourceCycleId = null,
        double importance = 7.0,
        long? guardDecisionId = null,
        CancellationToken ct = default,
        bool computeEmbedding = false)
    {
        if (string.IsNullOrWhiteSpace(evidence))
        {
            throw new ArgumentException("Lesson must include evidence", nameof(evidence));
        }

        var effectiveTainted = tainted || ProvenancePolicy.IsExternal(provenance);
        if (!ProvenancePolicy.CanAutoPromote(provenance, effectiveTainted))
        {
            var noise = StagedMemoryFilter.CheckOperationalNoise(lesson, evidence: evidence, provenance: provenance, platform: null);
            if (noise.IsNoise)
            {
                return new PromotionResult(false, null, null, "filtered:" + noise.Reason);
            }

            if (HasSimilarStagedOrActiveMemory(lesson, senderId: null))
            {
                return new PromotionResult(false, null, null, "filtered:duplicate");
            }

            var stagedId = StagePromotion("lesson", lesson, evidence, provenance, effectiveTainted, sourceCycleId, "tainted_or_external_cannot_auto_promote");
            return new PromotionResult(false, null, stagedId, "staged_for_user_approval");
        }

        var id = await InsertActiveLessonAsync(lesson, evidence, guardDecisionId, provenance, false, importance, computeEmbedding, ct).ConfigureAwait(false);
        return new PromotionResult(true, id, null, "promoted");
    }

    /// <summary>尝试将一段总结升格到核心记忆：受污染或外部来源一律拦截并暂存。</summary>
    public PromotionResult ProposeCoreMemoryUpdate(
        string noteText,
        string? evidence,
        MemoryProvenance provenance,
        bool tainted,
        string? sourceCycleId = null)
    {
        var effectiveTainted = tainted || ProvenancePolicy.IsExternal(provenance);
        if (!ProvenancePolicy.CanAutoPromote(provenance, effectiveTainted))
        {
            var noise = StagedMemoryFilter.CheckOperationalNoise(noteText, evidence: evidence, provenance: provenance, platform: null);
            if (noise.IsNoise)
            {
                return new PromotionResult(false, null, null, "filtered:" + noise.Reason);
            }

            if (HasSimilarStagedOrActiveMemory(noteText, senderId: null))
            {
                return new PromotionResult(false, null, null, "filtered:duplicate");
            }

            var stagedId = StagePromotion("core_memory", noteText, evidence, provenance, effectiveTainted, sourceCycleId, "tainted_or_external_cannot_auto_promote");
            return new PromotionResult(false, null, stagedId, "staged_for_user_approval");
        }

        if (_coreMemory == null)
        {
            return new PromotionResult(false, null, null, "core_memory_not_attached");
        }

        var current = _coreMemory.ReadAll();
        const string header = "## 偏好与行为准则";
        var idx = current.IndexOf(header, StringComparison.Ordinal);
        var existingNotes = idx >= 0 ? current[(idx + header.Length)..].Trim() : string.Empty;
        var merged = string.IsNullOrWhiteSpace(existingNotes)
            ? $"- {noteText.Trim()}"
            : existingNotes + $"\n- {noteText.Trim()}";

        if (!_coreMemory.TryUpdateNonRedlineSections(merged, out var err))
        {
            var stagedId = StagePromotion("core_memory", noteText, evidence, provenance, false, sourceCycleId, err ?? "core_memory_update_rejected");
            return new PromotionResult(false, null, stagedId, err ?? "core_memory_update_rejected");
        }

        return new PromotionResult(true, "CORE.md", null, "promoted");
    }

    public IReadOnlyList<MemoryLesson> ActiveLessons(int limit = 100) =>
        _db.Query("SELECT id,lesson,evidence,guard_decision_id,provenance,tainted,importance,created_at,status FROM memory_lessons WHERE status='active' ORDER BY created_at DESC LIMIT $l", MapLesson, ("$l", limit));

    /// <summary>从 Guard 的 decisions 记录列表导入经验教训（附证据、幂等去重）。</summary>
    public async Task<int> ImportGuardDecisionsAsync(IReadOnlyList<GuardDecisionItem> decisions, CancellationToken ct = default)
    {
        var imported = 0;
        foreach (var d in decisions)
        {
            var exists = _db.Scalar("SELECT 1 FROM memory_lessons WHERE guard_decision_id=$g", ("$g", d.Id)) != null;
            if (exists)
            {
                continue;
            }

            string path = string.Empty, reason = string.Empty, outcome = string.Empty;
            try
            {
                if (JsonNode.Parse(d.DetailsJson) is JsonObject o)
                {
                    path = o["path"]?.GetValue<string>() ?? string.Empty;
                    reason = o["reason"]?.GetValue<string>() ?? string.Empty;
                    outcome = o["outcome"]?.GetValue<string>() ?? string.Empty;
                }
            }
            catch (JsonException)
            {
            }

            var isUser = string.Equals(d.Actor, "shell", StringComparison.OrdinalIgnoreCase)
                || d.Actor.StartsWith("shell:", StringComparison.OrdinalIgnoreCase);
            var prov = isUser ? MemoryProvenance.UserSaid : MemoryProvenance.LocalObservation;
            var lessonText = $"卡片 {d.CardId}（{path}）：决定={d.Decision}（结果={outcome}，原因={reason}）";
            var evidence = $"guard.decisions#{d.Id} actor={d.Actor} at={d.At:O}";
            await InsertActiveLessonAsync(lessonText, evidence, d.Id, prov, false, importance: isUser ? 8.0 : 5.0, computeEmbedding: false, ct).ConfigureAwait(false);
            imported++;
        }

        return imported;
    }

    /// <summary>只读打开 guard.db 导入尚未同步的 decisions 表记录（若库被 Guard 独占锁定，返回 0 而不抛异常）。</summary>
    public async Task<int> ImportGuardDecisionsFromDbAsync(string guardDbPath, CancellationToken ct = default)
    {
        if (!File.Exists(guardDbPath))
        {
            return 0;
        }

        var lastId = long.TryParse(_db.GetMeta("last_guard_decision_id"), CultureInfo.InvariantCulture, out var parsed) ? parsed : 0L;
        var items = new List<GuardDecisionItem>();
        try
        {
            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = guardDbPath,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false,
            }.ToString());
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT id, card_id, decision, actor, at, details_json FROM decisions WHERE id > $last ORDER BY id LIMIT 500";
            cmd.Parameters.AddWithValue("$last", lastId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                items.Add(new GuardDecisionItem(
                    r.GetInt64(0),
                    r.GetString(1),
                    r.GetString(2),
                    r.GetString(3),
                    CoreDb.ParseTs(r.GetString(4)),
                    r.GetString(5)));
            }
        }
        catch (SqliteException)
        {
            // guard.db 运行期可能被 EXCLUSIVE 锁定，等待合适时机或审批导出接口同步
            return 0;
        }

        if (items.Count == 0)
        {
            return 0;
        }

        var count = await ImportGuardDecisionsAsync(items, ct).ConfigureAwait(false);
        _db.SetMeta("last_guard_decision_id", items[^1].Id.ToString(CultureInfo.InvariantCulture));
        return count;
    }

    private async Task<string> InsertActiveLessonAsync(string lesson, string evidence, long? guardDecisionId, MemoryProvenance provenance, bool tainted, double importance, bool computeEmbedding, CancellationToken ct)
    {
        var now = _clock.GetUtcNow();
        var id = NewId("L");
        _db.Exec("""
            INSERT INTO memory_lessons(id, lesson, evidence, guard_decision_id, provenance, tainted, importance, created_at, status)
            VALUES($id, $l, $ev, $gd, $p, $t, $im, $at, 'active')
            """,
            ("$id", id), ("$l", lesson), ("$ev", evidence), ("$gd", guardDecisionId),
            ("$p", provenance.ToString()), ("$t", tainted ? 1 : 0), ("$im", importance), ("$at", CoreDb.Ts(now)));
        await _search.IndexAsync("lesson:" + id, "lesson", id, $"{lesson} 证据：{evidence}", provenance, tainted, importance, now, computeEmbedding: computeEmbedding, ct: ct).ConfigureAwait(false);
        return id;
    }

    // ------------------------------------------------------------------ 4. 情节日志（每周期一份完整转录）

    public async Task<MemoryEpisode> RecordEpisodeAsync(
        string cycleId,
        string source,
        string scope,
        string summary,
        string transcriptJson,
        MemoryProvenance provenance,
        bool tainted,
        double importance,
        CancellationToken ct = default,
        bool computeEmbedding = false)
    {
        var now = _clock.GetUtcNow();
        var effectiveTainted = tainted || ProvenancePolicy.IsExternal(provenance);
        // ADR-006 建议第 2 条：周期写记忆默认先入 FTS5 索引，且与情节写入合并在单事务中（原子且减少一次 fsync），不阻塞周期定闹钟与睡眠
        if (!computeEmbedding)
        {
            _db.InTransaction(() =>
            {
                _db.Exec("""
                    INSERT INTO memory_episodes(cycle_id, source, scope, summary, transcript_json, provenance, tainted, importance, reflected, created_at)
                    VALUES($cid, $s, $sc, $sum, $tr, $p, $t, $im, 0, $at)
                    ON CONFLICT(cycle_id) DO UPDATE SET summary=excluded.summary, transcript_json=excluded.transcript_json,
                      tainted=MAX(memory_episodes.tainted, excluded.tainted), importance=excluded.importance
                    """,
                    ("$cid", cycleId), ("$s", source), ("$sc", scope), ("$sum", summary), ("$tr", transcriptJson),
                    ("$p", provenance.ToString()), ("$t", effectiveTainted ? 1 : 0), ("$im", Math.Clamp(importance, 0.0, 10.0)), ("$at", CoreDb.Ts(now)));
                _search.UpsertDocWithoutEmbeddingInCurrentTx("episode:" + cycleId, "episode", cycleId, summary, provenance, effectiveTainted, importance, now);
                return 0;
            });
            return new MemoryEpisode(cycleId, source, scope, summary, transcriptJson, provenance, effectiveTainted, importance, false, now);
        }

        _db.Exec("""
            INSERT INTO memory_episodes(cycle_id, source, scope, summary, transcript_json, provenance, tainted, importance, reflected, created_at)
            VALUES($cid, $s, $sc, $sum, $tr, $p, $t, $im, 0, $at)
            ON CONFLICT(cycle_id) DO UPDATE SET summary=excluded.summary, transcript_json=excluded.transcript_json,
              tainted=MAX(memory_episodes.tainted, excluded.tainted), importance=excluded.importance
            """,
            ("$cid", cycleId), ("$s", source), ("$sc", scope), ("$sum", summary), ("$tr", transcriptJson),
            ("$p", provenance.ToString()), ("$t", effectiveTainted ? 1 : 0), ("$im", Math.Clamp(importance, 0.0, 10.0)), ("$at", CoreDb.Ts(now)));

        await _search.IndexAsync("episode:" + cycleId, "episode", cycleId, summary, provenance, effectiveTainted, importance, now, computeEmbedding: true, ct: ct).ConfigureAwait(false);
        return new MemoryEpisode(cycleId, source, scope, summary, transcriptJson, provenance, effectiveTainted, importance, false, now);
    }

    public IReadOnlyList<MemoryEpisode> RecentEpisodes(int limit = 10) =>
        _db.Query("SELECT cycle_id,source,scope,summary,transcript_json,provenance,tainted,importance,reflected,created_at FROM memory_episodes ORDER BY created_at DESC LIMIT $l", MapEpisode, ("$l", limit));

    public IReadOnlyList<MemoryEpisode> UnreflectedEpisodes() =>
        _db.Query("SELECT cycle_id,source,scope,summary,transcript_json,provenance,tainted,importance,reflected,created_at FROM memory_episodes WHERE reflected=0 ORDER BY created_at ASC", MapEpisode);

    public double UnreflectedImportanceSum()
    {
        var val = _db.Scalar("SELECT COALESCE(SUM(importance), 0) FROM memory_episodes WHERE reflected=0");
        return val is null or DBNull ? 0.0 : Convert.ToDouble(val, CultureInfo.InvariantCulture);
    }

    public void MarkEpisodesReflected(IEnumerable<string> cycleIds)
    {
        _db.InTransaction(() =>
        {
            foreach (var cid in cycleIds)
            {
                _db.Exec("UPDATE memory_episodes SET reflected=1 WHERE cycle_id=$c", ("$c", cid));
            }

            return 0;
        });
    }

    // ------------------------------------------------------------------ 5. 暂存区（等待主人在控制台人工审核升格）

    private const string StagedSelectColumns =
        "id,target_layer,content,evidence,provenance,tainted,source_cycle_id,reason,status,created_at,resolved_at,category,raw_tainted_text,platform,sender_id,source_timestamp,risk_keywords_json,resolution_reason,approved_commit";

    private static readonly JsonSerializerOptions RelaxedJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private const string ExternalSocialSqlCondition =
        "(provenance = 'ExternalPlatform' OR (target_layer = 'social_memory' AND LOWER(COALESCE(TRIM(platform), '')) NOT IN ('', 'local', 'external', 'external_web', 'model_inference', 'unknown')))";

    public string StagePromotion(string targetLayer, string content, string? evidence, MemoryProvenance provenance, bool tainted, string? sourceCycleId, string reason)
    {
        var id = NewId("S");
        var risks = StagedMemoryFilter.DetectRiskKeywords(string.Join('\n', new[] { content, evidence }.Where(s => !string.IsNullOrWhiteSpace(s))));
        var risksJson = SerializeStringList(risks);
        _db.Exec("""
            INSERT INTO memory_staged_promotions(id, target_layer, content, evidence, provenance, tainted, source_cycle_id, reason, status, created_at, risk_keywords_json)
            VALUES($id, $tl, $c, $ev, $p, $t, $cid, $r, 'pending_approval', $at, $rk)
            """,
            ("$id", id), ("$tl", targetLayer), ("$c", content), ("$ev", evidence), ("$p", provenance.ToString()),
            ("$t", tainted ? 1 : 0), ("$cid", sourceCycleId), ("$r", reason), ("$at", CoreDb.Ts(_clock.GetUtcNow())), ("$rk", risksJson));
        return id;
    }

    /// <summary>
    /// M9 Phase 1：受污染外部见闻入队暂存（先过 Schema 白名单与规则硬过滤、低价值运维噪音过滤与相似度去重，命中攻击直接丢弃）。
    /// </summary>
    public StagedObservationEnqueueResult StageExternalObservation(
        string? category,
        string content,
        string? rawTaintedText,
        string? platform,
        string? senderId,
        DateTimeOffset? sourceTimestamp,
        string? evidence,
        MemoryProvenance provenance,
        string? sourceCycleId,
        string reason = "tainted_external_observation_staged")
    {
        var eval = StagedMemoryFilter.Evaluate(category, content, rawTaintedText, evidence);
        if (!eval.Allowed || eval.NormalizedCategory == null)
        {
            return new StagedObservationEnqueueResult(false, null, eval.DropReason ?? "filtered_out", eval.RiskKeywords);
        }

        var normalizedPlatform = !string.IsNullOrWhiteSpace(platform)
            ? platform.Trim()
            : provenance == MemoryProvenance.ExternalPlatform ? "bilibili" : "external_web";
        var effectiveProv = ProvenancePolicy.IsExternal(provenance)
            ? provenance
            : (StagedMemoryFilter.IsExternalSocialOrigin(provenance, normalizedPlatform)
                ? MemoryProvenance.ExternalPlatform
                : MemoryProvenance.ExternalWeb);

        var noise = StagedMemoryFilter.CheckOperationalNoise(content, rawTaintedText, evidence, effectiveProv, normalizedPlatform);
        if (noise.IsNoise)
        {
            return new StagedObservationEnqueueResult(false, null, "filtered:" + noise.Reason, eval.RiskKeywords);
        }

        if (HasSimilarStagedOrActiveMemory(content, senderId))
        {
            return new StagedObservationEnqueueResult(false, null, "filtered:duplicate", eval.RiskKeywords);
        }

        var id = NewId("S");
        var now = _clock.GetUtcNow();
        var risksJson = SerializeStringList(eval.RiskKeywords);
        var srcTs = sourceTimestamp.HasValue ? CoreDb.Ts(sourceTimestamp.Value) : CoreDb.Ts(now);

        _db.Exec("""
            INSERT INTO memory_staged_promotions(
              id, target_layer, content, evidence, provenance, tainted, source_cycle_id, reason, status, created_at,
              category, raw_tainted_text, platform, sender_id, source_timestamp, risk_keywords_json)
            VALUES(
              $id, 'social_memory', $c, $ev, $p, 1, $cid, $r, 'pending_approval', $at,
              $cat, $raw, $plat, $sid, $sts, $rk)
            """,
            ("$id", id), ("$c", content.Trim()), ("$ev", evidence), ("$p", effectiveProv.ToString()),
            ("$cid", sourceCycleId), ("$r", reason), ("$at", CoreDb.Ts(now)),
            ("$cat", eval.NormalizedCategory), ("$raw", rawTaintedText), ("$plat", normalizedPlatform),
            ("$sid", senderId), ("$sts", srcTs), ("$rk", risksJson));

        return new StagedObservationEnqueueResult(true, id, null, eval.RiskKeywords);
    }

    public IReadOnlyList<StagedPromotion> PendingPromotions() =>
        _db.Query($"SELECT {StagedSelectColumns} FROM memory_staged_promotions WHERE status='pending_approval' ORDER BY created_at ASC", MapStaged);

    public IReadOnlyList<StagedPromotion> ListStagedPromotions(
        int limit = 50,
        string? status = "pending_approval",
        string? platform = null,
        string? origin = null)
    {
        var clamped = Math.Clamp(limit, 1, 100);
        var where = new List<string>();
        var args = new List<(string, object?)>();
        if (!string.IsNullOrWhiteSpace(status) && !string.Equals(status, "all", StringComparison.OrdinalIgnoreCase))
        {
            where.Add("status=$st");
            args.Add(("$st", status.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(platform))
        {
            where.Add("platform=$pl");
            args.Add(("$pl", platform.Trim()));
        }

        if (string.Equals(origin, "external_social", StringComparison.OrdinalIgnoreCase))
        {
            where.Add(ExternalSocialSqlCondition);
        }
        else if (string.Equals(origin, "local_reflection", StringComparison.OrdinalIgnoreCase))
        {
            where.Add($"NOT ({ExternalSocialSqlCondition})");
        }

        args.Add(("$lim", clamped));
        var whereSql = where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : string.Empty;
        return _db.Query(
            $"SELECT {StagedSelectColumns} FROM memory_staged_promotions {whereSql} ORDER BY CASE WHEN {ExternalSocialSqlCondition} THEN 0 ELSE 1 END ASC, created_at DESC LIMIT $lim",
            MapStaged,
            [.. args]);
    }

    private bool HasSimilarStagedOrActiveMemory(string candidateContent, string? senderId)
    {
        var existingStaged = _db.Query(
            $"SELECT {StagedSelectColumns} FROM memory_staged_promotions WHERE status IN ('pending_approval', 'approved', 'rejected') ORDER BY created_at DESC LIMIT 200",
            MapStaged);
        foreach (var existing in existingStaged)
        {
            if (StagedMemoryFilter.IsDuplicateStagedCandidate(candidateContent, senderId, existing))
            {
                return true;
            }
        }

        var activeLessons = _db.Query("SELECT lesson FROM memory_lessons WHERE status='active' ORDER BY created_at DESC LIMIT 200", r => r.GetString(0));
        foreach (var lesson in activeLessons)
        {
            if (StagedMemoryFilter.AreSimilar(candidateContent, lesson))
            {
                return true;
            }
        }

        var activeFacts = _db.Query("SELECT fact FROM memory_facts WHERE status='active' ORDER BY updated_at DESC LIMIT 200", r => r.GetString(0));
        foreach (var fact in activeFacts)
        {
            if (StagedMemoryFilter.AreSimilar(candidateContent, fact))
            {
                return true;
            }
        }

        if (_coreMemory != null)
        {
            foreach (var line in ExtractCorePreferenceLines(_coreMemory.ReadAll()))
            {
                if (StagedMemoryFilter.AreSimilar(candidateContent, line))
                {
                    return true;
                }
            }

            foreach (var line in ExtractSocialMemoryContentLines(_coreMemory.ReadSocialMemory()))
            {
                if (StagedMemoryFilter.AreSimilar(candidateContent, line))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static IEnumerable<string> ExtractCorePreferenceLines(string coreMarkdown)
    {
        if (string.IsNullOrWhiteSpace(coreMarkdown))
        {
            yield break;
        }

        const string header = "## 偏好与行为准则";
        var idx = coreMarkdown.IndexOf(header, StringComparison.Ordinal);
        if (idx < 0)
        {
            yield break;
        }

        var section = coreMarkdown[(idx + header.Length)..];
        foreach (var rawLine in section.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.StartsWith("- ", StringComparison.Ordinal))
            {
                var body = trimmed[2..].Trim();
                if (!string.IsNullOrEmpty(body))
                {
                    yield return body;
                }
            }
        }
    }

    private static IEnumerable<string> ExtractSocialMemoryContentLines(string socialMarkdown)
    {
        if (string.IsNullOrWhiteSpace(socialMarkdown))
        {
            yield break;
        }

        foreach (var rawLine in socialMarkdown.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (!trimmed.StartsWith("- ", StringComparison.Ordinal))
            {
                continue;
            }

            var body = trimmed[2..].Trim();
            // Strip "[timestamp] [category] [platform/sender] " prefix and " (staged: ...)" suffix
            for (var i = 0; i < 3 && body.StartsWith("[", StringComparison.Ordinal); i++)
            {
                var closeIdx = body.IndexOf(']');
                if (closeIdx < 0)
                {
                    break;
                }

                body = body[(closeIdx + 1)..].TrimStart();
            }

            var stagedIdx = body.LastIndexOf(" (staged:", StringComparison.Ordinal);
            if (stagedIdx > 0)
            {
                body = body[..stagedIdx].TrimEnd();
            }

            if (!string.IsNullOrEmpty(body))
            {
                yield return body;
            }
        }
    }

    /// <summary>
    /// M9 Phase 1：主人逐条批准暂存条目，写入独立低信任 <c>SOCIAL_MEMORY.md</c> 并生成独立 Git Commit 供随时回滚（绝不污染 <c>CORE.md</c>）。
    /// </summary>
    public StagedSocialApproveResult ApproveStagedPromotionToSocialMemory(string stagedId, string? reason = null)
    {
        if (string.IsNullOrWhiteSpace(stagedId))
        {
            return new StagedSocialApproveResult(false, null, "invalid_id");
        }

        var item = _db.Query(
            $"SELECT {StagedSelectColumns} FROM memory_staged_promotions WHERE id=$id AND status='pending_approval'",
            MapStaged, ("$id", stagedId)).FirstOrDefault();
        if (item == null)
        {
            return new StagedSocialApproveResult(false, null, "not_found");
        }

        var combined = string.Join('\n', new[] { item.Content, item.RawTaintedText, item.Evidence }.Where(s => !string.IsNullOrWhiteSpace(s)));
        var hardBlocked = StagedMemoryFilter.MatchHardBlockRule(combined);
        if (hardBlocked != null)
        {
            return new StagedSocialApproveResult(false, null, "hard_blocked:" + hardBlocked);
        }

        if (_coreMemory == null)
        {
            return new StagedSocialApproveResult(false, null, "social_memory_store_unavailable");
        }

        var category = !string.IsNullOrWhiteSpace(item.Category) && StagedMemoryCategory.TryNormalize(item.Category, out var normCat)
            ? normCat
            : StagedMemoryCategory.ExternalObservation;
        var platform = !string.IsNullOrWhiteSpace(item.Platform)
            ? item.Platform
            : item.Provenance == MemoryProvenance.ExternalPlatform ? "bilibili" : "external";

        var commitHash = _coreMemory.AppendSocialMemoryEntry(
            item.Id,
            category,
            item.Content,
            platform,
            item.SenderId,
            item.SourceTimestamp ?? item.CreatedAt,
            reason);

        _db.Exec(
            "UPDATE memory_staged_promotions SET status='approved', resolved_at=$at, resolution_reason=$rr, approved_commit=$ac WHERE id=$id",
            ("$at", CoreDb.Ts(_clock.GetUtcNow())), ("$rr", reason), ("$ac", commitHash), ("$id", stagedId));
        return new StagedSocialApproveResult(true, commitHash, null);
    }

    /// <summary>主人手动批准一条暂存的记忆升格（兼容旧版调用）。</summary>
    public async Task<bool> ApproveStagedPromotionAsync(string stagedId, CancellationToken ct = default)
    {
        var item = _db.Query(
            $"SELECT {StagedSelectColumns} FROM memory_staged_promotions WHERE id=$id AND status='pending_approval'",
            MapStaged, ("$id", stagedId)).FirstOrDefault();
        if (item == null)
        {
            return false;
        }

        if (string.Equals(item.TargetLayer, "social_memory", StringComparison.OrdinalIgnoreCase))
        {
            return ApproveStagedPromotionToSocialMemory(stagedId).Ok;
        }

        if (item.TargetLayer == "lesson")
        {
            await InsertActiveLessonAsync(item.Content, item.Evidence ?? "user_approved:" + stagedId, null, MemoryProvenance.UserSaid, false, 7.0, computeEmbedding: false, ct).ConfigureAwait(false);
        }
        else if (item.TargetLayer == "core_memory" && _coreMemory != null)
        {
            var res = ProposeCoreMemoryUpdate(item.Content, item.Evidence, MemoryProvenance.UserSaid, tainted: false, item.SourceCycleId);
            if (!res.AutoPromoted)
            {
                return false;
            }

            _coreMemory.Commit("approve_staged: " + stagedId);
        }

        _db.Exec("UPDATE memory_staged_promotions SET status='approved', resolved_at=$at WHERE id=$id",
            ("$at", CoreDb.Ts(_clock.GetUtcNow())), ("$id", stagedId));
        return true;
    }

    public bool RejectStagedPromotion(string stagedId, string? reason = null) =>
        _db.Exec("UPDATE memory_staged_promotions SET status='rejected', resolved_at=$at, resolution_reason=$rr WHERE id=$id AND status='pending_approval'",
            ("$at", CoreDb.Ts(_clock.GetUtcNow())), ("$rr", reason), ("$id", stagedId)) > 0;

    private static string SerializeStringList(IReadOnlyList<string> items)
    {
        var arr = new JsonArray();
        foreach (var item in items)
        {
            arr.Add(item);
        }

        return arr.ToJsonString(RelaxedJsonOptions);
    }

    private static IReadOnlyList<string> DeserializeStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            if (JsonNode.Parse(json) is JsonArray arr)
            {
                var list = new List<string>(arr.Count);
                foreach (var n in arr)
                {
                    if (n is JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s))
                    {
                        list.Add(s);
                    }
                }

                return list;
            }
        }
        catch (JsonException)
        {
        }

        return [];
    }

    private static string NewId(string prefix) => prefix + Guid.NewGuid().ToString("N")[..12];

    private static EnvironmentFact MapFact(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetDouble(3),
        ProvenancePolicy.ParseProvenance(r.GetString(4)), r.GetInt32(5) != 0,
        r.IsDBNull(6) ? null : r.GetString(6), r.GetDouble(7),
        CoreDb.ParseTs(r.GetString(8)), CoreDb.ParseTs(r.GetString(9)),
        r.IsDBNull(10) ? null : r.GetString(10), r.GetString(11));

    private static MemoryProject MapProject(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        ProvenancePolicy.ParseProvenance(r.GetString(5)), r.GetInt32(6) != 0, r.GetDouble(7),
        CoreDb.ParseTs(r.GetString(8)), CoreDb.ParseTs(r.GetString(9)));

    private static MemoryLesson MapLesson(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetInt64(3),
        ProvenancePolicy.ParseProvenance(r.GetString(4)), r.GetInt32(5) != 0, r.GetDouble(6),
        CoreDb.ParseTs(r.GetString(7)), r.GetString(8));

    private static MemoryEpisode MapEpisode(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        ProvenancePolicy.ParseProvenance(r.GetString(5)), r.GetInt32(6) != 0, r.GetDouble(7),
        r.GetInt32(8) != 0, CoreDb.ParseTs(r.GetString(9)));

    private static StagedPromotion MapStaged(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3),
        ProvenancePolicy.ParseProvenance(r.GetString(4)), r.GetInt32(5) != 0,
        r.IsDBNull(6) ? null : r.GetString(6), r.GetString(7), r.GetString(8),
        CoreDb.ParseTs(r.GetString(9)), r.IsDBNull(10) ? null : CoreDb.ParseTs(r.GetString(10)),
        r.IsDBNull(11) ? null : r.GetString(11),
        r.IsDBNull(12) ? null : r.GetString(12),
        r.IsDBNull(13) ? null : r.GetString(13),
        r.IsDBNull(14) ? null : r.GetString(14),
        r.IsDBNull(15) ? null : CoreDb.ParseTs(r.GetString(15)),
        r.IsDBNull(16) ? [] : DeserializeStringList(r.GetString(16)),
        r.IsDBNull(17) ? null : r.GetString(17),
        r.IsDBNull(18) ? null : r.GetString(18));
}
