using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Xiansi.Core.Memory;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Skills;

/// <summary>
/// 技能存储与污点审批门禁（M6-2，总方案第 9 节）：
/// <list type="bullet">
/// <item>渐进式加载：<see cref="ListActiveIndex"/> 只返回轻量描述索引，<see cref="LoadActive"/> 按需读取激活版本正文；</item>
/// <item>污点隔离：受污染周期（<c>tainted == true</c>）或外部来源产出的技能强制进入 <c>pending_approval</c>，绝不自动激活；</item>
/// <item>防洗白：当同名技能存在未处理的 <c>pending_approval</c> 版本时，后续提交同名技能同样落入 <c>pending_approval</c>，不能绕过人工审批；</item>
/// <item>只追加账本：所有状态变更追加至 <c>skill_ledger</c>，修订激活时旧版本归档为 <c>archived</c>，绝不物理删除。</item>
/// </list>
/// </summary>
public sealed partial class SkillStore
{
    private static readonly Regex SkillNameRx = SkillNameRegex();

    private readonly CoreDb _db;
    private readonly TimeProvider _clock;
    private readonly SkillStoreOptions _options;

    public SkillStore(CoreDb db, TimeProvider clock, SkillStoreOptions? options = null)
    {
        _db = db;
        _clock = clock;
        _options = options ?? new SkillStoreOptions();
    }

    public SkillStoreOptions Options => _options;

    /// <summary>校验技能名是否合法（防路径穿越、控制字符与保留符号）。</summary>
    public static bool IsValidSkillName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        if (name.Length is < 1 or > 64)
        {
            return false;
        }

        if (name.Contains("..", StringComparison.Ordinal)
            || name.Contains('/', StringComparison.Ordinal)
            || name.Contains('\\', StringComparison.Ordinal)
            || name.Contains(':', StringComparison.Ordinal)
            || name.StartsWith('.')
            || name.EndsWith('.'))
        {
            return false;
        }

        return SkillNameRx.IsMatch(name);
    }

    /// <summary>提议创建或修订技能。受污染周期或外部来源强制落入 <c>pending_approval</c>。</summary>
    public SkillOperationResult Propose(
        string name,
        string summary,
        string content,
        string reason,
        IReadOnlyList<string>? tags,
        string? cycleId,
        bool cycleTainted,
        MemoryProvenance provenance,
        IReadOnlyList<TaintSourceEvent>? taintSources = null,
        string actor = "brain")
    {
        var trimmedName = name?.Trim() ?? string.Empty;
        if (!IsValidSkillName(trimmedName))
        {
            return SkillOperationResult.Failure("invalid_skill_name", "技能名只允许 1–64 位字母、数字、中文、下划线、连字符或单点号，且不得包含路径字符");
        }

        var trimmedSummary = summary?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(trimmedSummary) || trimmedSummary.Length > _options.MaxSummaryLength || ContainsControlChars(trimmedSummary, allowNewlines: false))
        {
            return SkillOperationResult.Failure("invalid_summary", $"技能描述不能为空、不得含控制字符，且不超过 {_options.MaxSummaryLength} 字");
        }

        var normalizedContent = content?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(normalizedContent) || normalizedContent.Length > _options.MaxContentLength)
        {
            return SkillOperationResult.Failure("invalid_content", $"技能正文不能为空，且不超过 {_options.MaxContentLength} 字符");
        }

        var trimmedReason = reason?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(trimmedReason) || trimmedReason.Length > _options.MaxReasonLength || ContainsControlChars(trimmedReason, allowNewlines: false))
        {
            return SkillOperationResult.Failure("invalid_reason", $"提议理由不能为空、不得含控制字符，且不超过 {_options.MaxReasonLength} 字");
        }

        var cleanTags = new List<string>();
        if (tags != null)
        {
            if (tags.Count > _options.MaxTags)
            {
                return SkillOperationResult.Failure("invalid_tags", $"标签数量不能超过 {_options.MaxTags} 个");
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawTag in tags)
            {
                var t = rawTag?.Trim() ?? string.Empty;
                if (string.IsNullOrEmpty(t) || t.Length > _options.MaxTagLength || ContainsControlChars(t, allowNewlines: false))
                {
                    return SkillOperationResult.Failure("invalid_tags", $"每个标签必须为 1–{_options.MaxTagLength} 字且不含控制字符");
                }

                if (seen.Add(t))
                {
                    cleanTags.Add(t);
                }
            }
        }

        var effectiveTainted = cycleTainted || ProvenancePolicy.IsExternal(provenance);
        var taintSourceList = BuildTaintSourceLabels(taintSources, effectiveTainted, provenance);
        var tagsJson = JsonSerializer.Serialize(cleanTags);
        var taintSourcesJson = taintSourceList.Count > 0 ? JsonSerializer.Serialize(taintSourceList) : null;
        var sha256 = ComputeSha256Hex(normalizedContent);
        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);
        var skillId = "SK" + Guid.NewGuid().ToString("N")[..12];

        var record = _db.InTransaction(() =>
        {
            var canonicalName = _db.Scalar(
                "SELECT name FROM skills WHERE LOWER(name)=LOWER($n) ORDER BY version DESC LIMIT 1",
                ("$n", trimmedName)) as string ?? trimmedName;

            var maxVerObj = _db.Scalar(
                "SELECT COALESCE(MAX(version), 0) FROM skills WHERE LOWER(name)=LOWER($n)",
                ("$n", canonicalName));
            var nextVersion = Convert.ToInt32(maxVerObj ?? 0, CultureInfo.InvariantCulture) + 1;

            var hasPendingForName = _db.Scalar(
                "SELECT 1 FROM skills WHERE LOWER(name)=LOWER($n) AND status=$st LIMIT 1",
                ("$n", canonicalName), ("$st", SkillStatus.PendingApproval)) != null;

            var mustStage = effectiveTainted || _options.RequireApprovalForCleanProposals || hasPendingForName;
            var targetStatus = mustStage ? SkillStatus.PendingApproval : SkillStatus.Active;

            if (targetStatus == SkillStatus.Active)
            {
                ArchiveExistingActiveInTx(canonicalName, actor, cycleId, nowStr, $"superseded_by:{skillId}@v{nextVersion}");
            }

            _db.Exec("""
                INSERT INTO skills(
                  skill_id, name, version, summary, content, content_sha256, status,
                  tags_json, provenance, tainted, taint_sources_json, source_cycle_id,
                  reason, created_at, updated_at, resolved_at, resolution_reason)
                VALUES(
                  $id, $name, $ver, $sum, $content, $sha, $st,
                  $tags, $prov, $tainted, $tsrc, $cid,
                  $reason, $at, $at, NULL, NULL)
                """,
                ("$id", skillId), ("$name", canonicalName), ("$ver", nextVersion),
                ("$sum", trimmedSummary), ("$content", normalizedContent), ("$sha", sha256), ("$st", targetStatus),
                ("$tags", tagsJson), ("$prov", provenance.ToString()), ("$tainted", effectiveTainted ? 1 : 0),
                ("$tsrc", taintSourcesJson), ("$cid", cycleId), ("$reason", trimmedReason), ("$at", nowStr));

            var ledgerAction = targetStatus == SkillStatus.Active ? SkillLedgerAction.Activated : SkillLedgerAction.Proposed;
            var ledgerReason = hasPendingForName && !effectiveTainted
                ? $"{trimmedReason} [staged:existing_pending_approval]"
                : trimmedReason;

            AppendLedgerInTx(
                skillId, canonicalName, nextVersion, ledgerAction, actor,
                fromStatus: null, toStatus: targetStatus, cycleId, effectiveTainted,
                provenance, sha256, ledgerReason, nowStr);

            return new SkillRecord(
                skillId, canonicalName, nextVersion, trimmedSummary, normalizedContent, sha256, targetStatus,
                cleanTags, provenance, effectiveTainted, taintSourceList, cycleId, trimmedReason,
                now, now, null, null);
        });

        return SkillOperationResult.Success(record);
    }

    /// <summary>RECALL 阶段专用：仅返回 <c>active</c> 技能的轻量索引（不含正文）。</summary>
    public IReadOnlyList<SkillIndexEntry> ListActiveIndex(int? limit = null)
    {
        var take = Math.Clamp(limit ?? _options.MaxRecallIndexCount, 1, 200);
        return _db.Query("""
            SELECT skill_id, name, version, summary, status, tags_json, provenance, tainted, source_cycle_id, created_at, updated_at
            FROM skills
            WHERE status = $st
            ORDER BY name ASC, version DESC
            LIMIT $lim
            """,
            MapIndex,
            ("$st", SkillStatus.Active), ("$lim", take));
    }

    /// <summary>按需加载激活版本技能正文；对 <c>pending_approval</c> 或 <c>archived</c> 技能绝不返回。</summary>
    public SkillRecord? LoadActive(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        return _db.Query("""
            SELECT skill_id, name, version, summary, content, content_sha256, status,
                   tags_json, provenance, tainted, taint_sources_json, source_cycle_id,
                   reason, created_at, updated_at, resolved_at, resolution_reason
            FROM skills
            WHERE LOWER(name) = LOWER($n) AND status = $st
            ORDER BY version DESC
            LIMIT 1
            """,
            MapRecord,
            ("$n", name.Trim()), ("$st", SkillStatus.Active)).FirstOrDefault();
    }

    /// <summary>按技能 ID 查询完整记录（供控制接口审查）。</summary>
    public SkillRecord? GetById(string skillId)
    {
        if (string.IsNullOrWhiteSpace(skillId))
        {
            return null;
        }

        return _db.Query("""
            SELECT skill_id, name, version, summary, content, content_sha256, status,
                   tags_json, provenance, tainted, taint_sources_json, source_cycle_id,
                   reason, created_at, updated_at, resolved_at, resolution_reason
            FROM skills
            WHERE skill_id = $id
            """,
            MapRecord,
            ("$id", skillId.Trim())).FirstOrDefault();
    }

    /// <summary>按状态与可选名称筛选技能索引列表。</summary>
    public IReadOnlyList<SkillIndexEntry> List(string? statusFilter = null, string? nameFilter = null, int limit = 50)
    {
        var take = Math.Clamp(limit, 1, 200);
        var where = new List<string>();
        var args = new List<(string, object?)>();

        if (!string.IsNullOrWhiteSpace(statusFilter))
        {
            where.Add("status = $st");
            args.Add(("$st", statusFilter.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(nameFilter))
        {
            where.Add("LOWER(name) = LOWER($n)");
            args.Add(("$n", nameFilter.Trim()));
        }

        args.Add(("$lim", take));
        var whereSql = where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : string.Empty;
        var sql = $"""
            SELECT skill_id, name, version, summary, status, tags_json, provenance, tainted, source_cycle_id, created_at, updated_at
            FROM skills
            {whereSql}
            ORDER BY updated_at DESC, version DESC
            LIMIT $lim
            """;

        return _db.Query(sql, MapIndex, [.. args]);
    }

    /// <summary>用户显式批准 <c>pending_approval</c> 技能：归档旧活跃版本，将该版本转为 <c>active</c> 并写只追加账本。</summary>
    public SkillOperationResult Approve(string skillId, string? reason = null, string actor = "user")
    {
        var id = skillId?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(id))
        {
            return SkillOperationResult.Failure("invalid_params", "skill_id 不能为空");
        }

        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? "approved_by_user" : reason.Trim();
        if (trimmedReason.Length > _options.MaxReasonLength || ContainsControlChars(trimmedReason, allowNewlines: false))
        {
            return SkillOperationResult.Failure("invalid_reason", $"审批理由不得含控制字符且不超过 {_options.MaxReasonLength} 字");
        }

        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);

        return _db.InTransaction(() =>
        {
            var current = GetById(id);
            if (current == null)
            {
                return SkillOperationResult.Failure("not_found", "未找到指定技能");
            }

            if (!string.Equals(current.Status, SkillStatus.PendingApproval, StringComparison.Ordinal))
            {
                return SkillOperationResult.Failure("invalid_state", $"当前状态为 {current.Status}，只有 pending_approval 可以批准");
            }

            ArchiveExistingActiveInTx(current.Name, actor, current.SourceCycleId, nowStr, $"superseded_by_approval:{current.SkillId}@v{current.Version}");

            _db.Exec("""
                UPDATE skills
                SET status = $st, updated_at = $at, resolved_at = $at, resolution_reason = $r
                WHERE skill_id = $id
                """,
                ("$st", SkillStatus.Active), ("$at", nowStr), ("$r", trimmedReason), ("$id", id));

            AppendLedgerInTx(
                current.SkillId, current.Name, current.Version, SkillLedgerAction.Approved, actor,
                fromStatus: SkillStatus.PendingApproval, toStatus: SkillStatus.Active,
                current.SourceCycleId, current.Tainted, current.Provenance, current.ContentSha256, trimmedReason, nowStr);

            return SkillOperationResult.Success(current with
            {
                Status = SkillStatus.Active,
                UpdatedAt = now,
                ResolvedAt = now,
                ResolutionReason = trimmedReason,
            });
        });
    }

    /// <summary>用户显式拒绝 <c>pending_approval</c> 技能：归档记录原因，绝不激活。</summary>
    public SkillOperationResult Reject(string skillId, string? reason = null, string actor = "user")
    {
        var id = skillId?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(id))
        {
            return SkillOperationResult.Failure("invalid_params", "skill_id 不能为空");
        }

        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? "rejected_by_user" : reason.Trim();
        if (trimmedReason.Length > _options.MaxReasonLength || ContainsControlChars(trimmedReason, allowNewlines: false))
        {
            return SkillOperationResult.Failure("invalid_reason", $"拒绝理由不得含控制字符且不超过 {_options.MaxReasonLength} 字");
        }

        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);

        return _db.InTransaction(() =>
        {
            var current = GetById(id);
            if (current == null)
            {
                return SkillOperationResult.Failure("not_found", "未找到指定技能");
            }

            if (!string.Equals(current.Status, SkillStatus.PendingApproval, StringComparison.Ordinal))
            {
                return SkillOperationResult.Failure("invalid_state", $"当前状态为 {current.Status}，只有 pending_approval 可以拒绝");
            }

            _db.Exec("""
                UPDATE skills
                SET status = $st, updated_at = $at, resolved_at = $at, resolution_reason = $r
                WHERE skill_id = $id
                """,
                ("$st", SkillStatus.Archived), ("$at", nowStr), ("$r", trimmedReason), ("$id", id));

            AppendLedgerInTx(
                current.SkillId, current.Name, current.Version, SkillLedgerAction.Rejected, actor,
                fromStatus: SkillStatus.PendingApproval, toStatus: SkillStatus.Archived,
                current.SourceCycleId, current.Tainted, current.Provenance, current.ContentSha256, trimmedReason, nowStr);

            return SkillOperationResult.Success(current with
            {
                Status = SkillStatus.Archived,
                UpdatedAt = now,
                ResolvedAt = now,
                ResolutionReason = trimmedReason,
            });
        });
    }

    /// <summary>归档已有技能版本（不物理删除，可从账本与历史版本追溯）。</summary>
    public SkillOperationResult Archive(string skillId, string? reason = null, string actor = "user")
    {
        var id = skillId?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(id))
        {
            return SkillOperationResult.Failure("invalid_params", "skill_id 不能为空");
        }

        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? "archived_by_user" : reason.Trim();
        if (trimmedReason.Length > _options.MaxReasonLength || ContainsControlChars(trimmedReason, allowNewlines: false))
        {
            return SkillOperationResult.Failure("invalid_reason", $"归档理由不得含控制字符且不超过 {_options.MaxReasonLength} 字");
        }

        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);

        return _db.InTransaction(() =>
        {
            var current = GetById(id);
            if (current == null)
            {
                return SkillOperationResult.Failure("not_found", "未找到指定技能");
            }

            if (string.Equals(current.Status, SkillStatus.Archived, StringComparison.Ordinal))
            {
                return SkillOperationResult.Failure("invalid_state", "技能已经处于 archived 状态");
            }

            _db.Exec("""
                UPDATE skills
                SET status = $st, updated_at = $at, resolved_at = COALESCE(resolved_at, $at), resolution_reason = $r
                WHERE skill_id = $id
                """,
                ("$st", SkillStatus.Archived), ("$at", nowStr), ("$r", trimmedReason), ("$id", id));

            AppendLedgerInTx(
                current.SkillId, current.Name, current.Version, SkillLedgerAction.Archived, actor,
                fromStatus: current.Status, toStatus: SkillStatus.Archived,
                current.SourceCycleId, current.Tainted, current.Provenance, current.ContentSha256, trimmedReason, nowStr);

            return SkillOperationResult.Success(current with
            {
                Status = SkillStatus.Archived,
                UpdatedAt = now,
                ResolvedAt = current.ResolvedAt ?? now,
                ResolutionReason = trimmedReason,
            });
        });
    }

    /// <summary>查询只追加技能审计账本。</summary>
    public IReadOnlyList<SkillLedgerEntry> ListLedger(string? skillId = null, string? name = null, int limit = 50)
    {
        var take = Math.Clamp(limit, 1, 200);
        var where = new List<string>();
        var args = new List<(string, object?)>();

        if (!string.IsNullOrWhiteSpace(skillId))
        {
            where.Add("skill_id = $id");
            args.Add(("$id", skillId.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(name))
        {
            where.Add("LOWER(name) = LOWER($n)");
            args.Add(("$n", name.Trim()));
        }

        args.Add(("$lim", take));
        var whereSql = where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : string.Empty;
        var sql = $"""
            SELECT seq, skill_id, name, version, action, actor, from_status, to_status,
                   cycle_id, tainted, provenance, content_sha256, reason, at
            FROM skill_ledger
            {whereSql}
            ORDER BY seq DESC
            LIMIT $lim
            """;

        return _db.Query(sql, MapLedger, [.. args]);
    }

    private void ArchiveExistingActiveInTx(string canonicalName, string actor, string? cycleId, string nowStr, string archiveReason)
    {
        var existingActives = _db.Query("""
            SELECT skill_id, name, version, content_sha256, provenance, tainted
            FROM skills
            WHERE LOWER(name) = LOWER($n) AND status = $st
            """,
            r => (
                SkillId: r.GetString(0),
                Name: r.GetString(1),
                Version: r.GetInt32(2),
                Sha: r.GetString(3),
                Prov: ProvenancePolicy.ParseProvenance(r.GetString(4)),
                Tainted: r.GetInt32(5) != 0),
            ("$n", canonicalName), ("$st", SkillStatus.Active));

        foreach (var old in existingActives)
        {
            _db.Exec("""
                UPDATE skills
                SET status = $st, updated_at = $at, resolution_reason = $r
                WHERE skill_id = $id
                """,
                ("$st", SkillStatus.Archived), ("$at", nowStr), ("$r", archiveReason), ("$id", old.SkillId));

            AppendLedgerInTx(
                old.SkillId, old.Name, old.Version, SkillLedgerAction.Archived, actor,
                fromStatus: SkillStatus.Active, toStatus: SkillStatus.Archived,
                cycleId, old.Tainted, old.Prov, old.Sha, archiveReason, nowStr);
        }
    }

    private void AppendLedgerInTx(
        string skillId,
        string name,
        int version,
        string action,
        string actor,
        string? fromStatus,
        string toStatus,
        string? cycleId,
        bool tainted,
        MemoryProvenance provenance,
        string contentSha256,
        string? reason,
        string at)
    {
        _db.Exec("""
            INSERT INTO skill_ledger(
              skill_id, name, version, action, actor, from_status, to_status,
              cycle_id, tainted, provenance, content_sha256, reason, at)
            VALUES(
              $id, $name, $ver, $act, $actor, $from, $to,
              $cid, $tainted, $prov, $sha, $reason, $at)
            """,
            ("$id", skillId), ("$name", name), ("$ver", version), ("$act", action), ("$actor", actor),
            ("$from", fromStatus), ("$to", toStatus), ("$cid", cycleId), ("$tainted", tainted ? 1 : 0),
            ("$prov", provenance.ToString()), ("$sha", contentSha256), ("$reason", reason), ("$at", at));
    }

    private static SkillIndexEntry MapIndex(SqliteDataReader r) => new(
        r.GetString(0),
        r.GetString(1),
        r.GetInt32(2),
        r.GetString(3),
        r.GetString(4),
        DeserializeStringList(r.GetString(5)),
        ProvenancePolicy.ParseProvenance(r.GetString(6)),
        r.GetInt32(7) != 0,
        r.IsDBNull(8) ? null : r.GetString(8),
        CoreDb.ParseTs(r.GetString(9)),
        CoreDb.ParseTs(r.GetString(10)));

    private static SkillRecord MapRecord(SqliteDataReader r) => new(
        r.GetString(0),
        r.GetString(1),
        r.GetInt32(2),
        r.GetString(3),
        r.GetString(4),
        r.GetString(5),
        r.GetString(6),
        DeserializeStringList(r.GetString(7)),
        ProvenancePolicy.ParseProvenance(r.GetString(8)),
        r.GetInt32(9) != 0,
        r.IsDBNull(10) ? [] : DeserializeStringList(r.GetString(10)),
        r.IsDBNull(11) ? null : r.GetString(11),
        r.GetString(12),
        CoreDb.ParseTs(r.GetString(13)),
        CoreDb.ParseTs(r.GetString(14)),
        r.IsDBNull(15) ? null : CoreDb.ParseTs(r.GetString(15)),
        r.IsDBNull(16) ? null : r.GetString(16));

    private static SkillLedgerEntry MapLedger(SqliteDataReader r) => new(
        r.GetInt64(0),
        r.GetString(1),
        r.GetString(2),
        r.GetInt32(3),
        r.GetString(4),
        r.GetString(5),
        r.IsDBNull(6) ? null : r.GetString(6),
        r.GetString(7),
        r.IsDBNull(8) ? null : r.GetString(8),
        r.GetInt32(9) != 0,
        ProvenancePolicy.ParseProvenance(r.GetString(10)),
        r.GetString(11),
        r.IsDBNull(12) ? null : r.GetString(12),
        CoreDb.ParseTs(r.GetString(13)));

    private static IReadOnlyList<string> BuildTaintSourceLabels(IReadOnlyList<TaintSourceEvent>? sources, bool effectiveTainted, MemoryProvenance provenance)
    {
        var list = new List<string>();
        if (sources != null)
        {
            foreach (var s in sources)
            {
                var label = string.IsNullOrWhiteSpace(s.Detail)
                    ? $"{s.ToolName}:{s.Provenance}"
                    : $"{s.ToolName}:{s.Provenance}({s.Detail})";
                if (!list.Contains(label, StringComparer.Ordinal))
                {
                    list.Add(label);
                }
            }
        }

        if (list.Count == 0 && effectiveTainted)
        {
            list.Add($"cycle_tainted:{provenance}");
        }

        return list;
    }

    private static IReadOnlyList<string> DeserializeStringList(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static string ComputeSha256Hex(string content)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(content));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static bool ContainsControlChars(string s, bool allowNewlines)
    {
        foreach (var c in s)
        {
            if (char.IsControl(c))
            {
                if (allowNewlines && c is '\r' or '\n' or '\t')
                {
                    continue;
                }

                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"^[A-Za-z0-9\u4E00-\u9FFF][A-Za-z0-9_\-\.\u4E00-\u9FFF]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SkillNameRegex();
}
