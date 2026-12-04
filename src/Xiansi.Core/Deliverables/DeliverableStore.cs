using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Core.Memory;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Deliverables;

/// <summary>
/// 成果交付存储与安全复制引擎（M6-2，总方案第 9 节）：
/// <list type="bullet">
/// <item>提议阶段校验所有源文件位于自由区（playground）内、真实存在、非重解析点、硬链接数 ≤ 1，记录 SHA-256 与大小；</item>
/// <item>生成非阻塞 <c>pending</c> 成果卡片，若来源周期受污染则在卡片上显式标记与提示；</item>
/// <item>用户批准时先全量复核每个源文件的 SHA-256 与重解析点/硬链接状态，不一致立即作废卡片（<c>invalidated</c>）并拒绝复制；</item>
/// <item>采用 <see cref="FileMode.CreateNew"/> 绝不覆盖已有文件：冲突时自动生成 <c>name (2).ext</c> 递增名；</item>
/// <item>所有状态变更与落地哈希/路径写入只追加账本 <c>deliverable_ledger</c>。</item>
/// </list>
/// </summary>
public sealed class DeliverableStore
{
    private static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private static readonly char[] InvalidFileNameChars = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

    private readonly CoreDb _db;
    private readonly TimeProvider _clock;
    private readonly DeliverableOptions _options;
    private readonly IFileSafetyInspector _inspector;

    public DeliverableStore(
        CoreDb db,
        TimeProvider clock,
        DeliverableOptions? options = null,
        IFileSafetyInspector? inspector = null)
    {
        _db = db;
        _clock = clock;
        _options = options ?? new DeliverableOptions();
        _inspector = inspector ?? new PlatformFileSafetyInspector();
    }

    public DeliverableOptions Options => _options;

    /// <summary>校验可选目标子目录（必须为安全相对路径，不含盘符、路径穿越或保留设备名）。</summary>
    public static bool TryNormalizeTargetSubdir(string? raw, out string? normalized)
    {
        normalized = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > 120)
        {
            return false;
        }

        if (Path.IsPathRooted(trimmed)
            || trimmed.StartsWith('/')
            || trimmed.StartsWith('\\')
            || trimmed.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        var parts = trimmed.Split(['/', '\\'], StringSplitOptions.None);
        var cleanParts = new List<string>(parts.Length);
        foreach (var rawPart in parts)
        {
            var part = rawPart.Trim();
            if (string.IsNullOrEmpty(part) || part is "." or ".." || part.EndsWith('.'))
            {
                return false;
            }

            if (part.Any(c => char.IsControl(c) || InvalidFileNameChars.Contains(c)))
            {
                return false;
            }

            var stem = Path.GetFileNameWithoutExtension(part);
            if (WindowsReservedNames.Contains(part) || WindowsReservedNames.Contains(stem))
            {
                return false;
            }

            cleanParts.Add(part);
        }

        normalized = string.Join(Path.DirectorySeparatorChar, cleanParts);
        return true;
    }

    /// <summary>大脑提议成果卡片（非阻塞，持久化为 <c>pending</c> 状态）。</summary>
    public DeliverableOperationResult Propose(
        string title,
        string summary,
        IReadOnlyList<string> sourcePaths,
        string? targetSubdir,
        string? cycleId,
        bool cycleTainted,
        IReadOnlyList<TaintSourceEvent>? taintSources = null,
        string actor = "brain")
    {
        var trimmedTitle = title?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(trimmedTitle) || trimmedTitle.Length > _options.MaxTitleLength || ContainsControlChars(trimmedTitle, allowNewlines: false))
        {
            return DeliverableOperationResult.Failure("invalid_title", $"成果标题不能为空、不得含控制字符且不超过 {_options.MaxTitleLength} 字");
        }

        var trimmedSummary = summary?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(trimmedSummary) || trimmedSummary.Length > _options.MaxSummaryLength || ContainsControlChars(trimmedSummary, allowNewlines: true))
        {
            return DeliverableOperationResult.Failure("invalid_summary", $"成果摘要不能为空、不得含非法控制字符且不超过 {_options.MaxSummaryLength} 字");
        }

        if (!TryNormalizeTargetSubdir(targetSubdir, out var cleanSubdir))
        {
            return DeliverableOperationResult.Failure("invalid_target_subdir", "target_subdir 必须是合法的相对子目录路径，不得含路径穿越或非法字符");
        }

        if (sourcePaths == null || sourcePaths.Count == 0)
        {
            return DeliverableOperationResult.Failure("invalid_source_paths", "至少需要提供一个源文件");
        }

        if (sourcePaths.Count > _options.MaxFilesPerDeliverable)
        {
            return DeliverableOperationResult.Failure("too_many_files", $"单次成果交付文件数不能超过 {_options.MaxFilesPerDeliverable}");
        }

        var playgroundFull = PlatformFileSafetyInspector.EnsureTrailingSeparator(Path.GetFullPath(_options.PlaygroundRoot));
        IEqualityComparer<string> pathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var seenPaths = new HashSet<string>(pathComparer);
        var inspectedItems = new List<(string SourcePath, string RelativePath, string Sha256, long SizeBytes)>();
        long totalBytes = 0;

        foreach (var rawPath in sourcePaths)
        {
            var res = _inspector.InspectSourceFile(_options.PlaygroundRoot, rawPath, _options.MaxFileSizeBytes);
            if (!res.Ok || res.NormalizedPath == null || res.Sha256 == null)
            {
                return DeliverableOperationResult.Failure(res.ErrorCode ?? "invalid_source", res.ErrorMessage ?? "源文件校验失败");
            }

            if (!seenPaths.Add(res.NormalizedPath))
            {
                continue;
            }

            totalBytes += res.SizeBytes;
            if (totalBytes > _options.MaxTotalSizeBytes)
            {
                return DeliverableOperationResult.Failure("total_size_exceeded", $"成果总大小超过上限 {_options.MaxTotalSizeBytes} 字节");
            }

            var rel = res.NormalizedPath[playgroundFull.Length..];
            inspectedItems.Add((res.NormalizedPath, rel, res.Sha256, res.SizeBytes));
        }

        if (inspectedItems.Count == 0)
        {
            return DeliverableOperationResult.Failure("invalid_source_paths", "未发现有效源文件");
        }

        var taintLabels = BuildTaintLabels(taintSources, cycleTainted);
        var taintJson = taintLabels.Count > 0 ? JsonSerializer.Serialize(taintLabels) : null;
        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);
        var deliverableId = "DLV" + Guid.NewGuid().ToString("N")[..12];

        var card = _db.InTransaction(() =>
        {
            _db.Exec("""
                INSERT INTO deliverables(
                  deliverable_id, title, summary, target_subdir, status, source_cycle_id,
                  tainted, taint_sources_json, created_at, updated_at, resolved_at, resolution_reason)
                VALUES(
                  $id, $title, $sum, $sub, $st, $cid,
                  $tainted, $tsrc, $at, $at, NULL, NULL)
                """,
                ("$id", deliverableId), ("$title", trimmedTitle), ("$sum", trimmedSummary),
                ("$sub", cleanSubdir), ("$st", DeliverableStatus.Pending), ("$cid", cycleId),
                ("$tainted", cycleTainted ? 1 : 0), ("$tsrc", taintJson), ("$at", nowStr));

            var items = new List<DeliverableItem>(inspectedItems.Count);
            foreach (var item in inspectedItems)
            {
                _db.Exec("""
                    INSERT INTO deliverable_items(
                      deliverable_id, source_path, relative_path, sha256, size_bytes, delivered_path, delivered_sha256)
                    VALUES($did, $sp, $rp, $sha, $sz, NULL, NULL)
                    """,
                    ("$did", deliverableId), ("$sp", item.SourcePath), ("$rp", item.RelativePath),
                    ("$sha", item.Sha256), ("$sz", item.SizeBytes));
                var rowId = Convert.ToInt64(_db.Scalar("SELECT last_insert_rowid()") ?? 0L, CultureInfo.InvariantCulture);
                items.Add(new DeliverableItem(rowId, item.SourcePath, item.RelativePath, item.Sha256, item.SizeBytes, null, null));
            }

            var detailObj = new JsonObject
            {
                ["title"] = trimmedTitle,
                ["target_subdir"] = cleanSubdir,
                ["items"] = BuildItemsAuditJson(items),
            };
            AppendLedgerInTx(
                deliverableId, DeliverableLedgerAction.Proposed, actor,
                fromStatus: null, toStatus: DeliverableStatus.Pending,
                cycleId, cycleTainted, detailObj.ToJsonString(), nowStr);

            return new DeliverableCard(
                deliverableId, trimmedTitle, trimmedSummary, cleanSubdir, DeliverableStatus.Pending,
                cycleId, cycleTainted, taintLabels, BuildTaintWarning(cycleTainted),
                items, now, now, null, null);
        });

        return DeliverableOperationResult.Success(card);
    }

    /// <summary>
    /// 用户批准成果交付：
    /// 1. 先全量复核每个源文件的 SHA-256、重解析点与硬链接状态（不匹配立即作废卡片，绝不复制）；
    /// 2. 不覆盖复制到目标交付目录（冲突时自动生成不冲突文件名），并在复制流中二次核验 SHA-256；
    /// 3. 将源哈希与落地路径写入只追加账本。
    /// </summary>
    public DeliverableOperationResult Approve(string deliverableId, string? reason = null, string actor = "user")
    {
        var id = deliverableId?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(id))
        {
            return DeliverableOperationResult.Failure("invalid_params", "deliverable_id 不能为空");
        }

        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? "approved_by_user" : reason.Trim();
        if (trimmedReason.Length > _options.MaxReasonLength || ContainsControlChars(trimmedReason, allowNewlines: false))
        {
            return DeliverableOperationResult.Failure("invalid_reason", $"审批理由不得含控制字符且不超过 {_options.MaxReasonLength} 字");
        }

        var card = GetById(id);
        if (card == null)
        {
            return DeliverableOperationResult.Failure("not_found", "未找到指定成果卡片");
        }

        if (!string.Equals(card.Status, DeliverableStatus.Pending, StringComparison.Ordinal))
        {
            return DeliverableOperationResult.Failure("invalid_state", $"当前状态为 {card.Status}，只有 pending 卡片可以批准", card);
        }

        foreach (var item in card.Items)
        {
            var check = _inspector.InspectSourceFile(_options.PlaygroundRoot, item.SourcePath, _options.MaxFileSizeBytes);
            if (!check.Ok || check.Sha256 == null)
            {
                var why = $"source_verification_failed:{check.ErrorCode}:{item.RelativePath}";
                var inv = InvalidateCard(card, why, actor);
                return DeliverableOperationResult.Failure(check.ErrorCode ?? "source_invalid", $"源文件复核失败（{check.ErrorMessage}），卡片已作废", inv);
            }

            if (!string.Equals(check.Sha256, item.Sha256, StringComparison.OrdinalIgnoreCase) || check.SizeBytes != item.SizeBytes)
            {
                var why = $"sha256_mismatch:{item.RelativePath} expected={item.Sha256} actual={check.Sha256}";
                var inv = InvalidateCard(card, why, actor);
                return DeliverableOperationResult.Failure("source_tampered", "源文件在审批后发生改动（SHA-256 不一致），已拒绝交付并作废卡片", inv);
            }
        }

        var destRootFull = Path.GetFullPath(_options.DeliverablesRoot);
        var destDir = string.IsNullOrWhiteSpace(card.TargetSubdir)
            ? destRootFull
            : Path.GetFullPath(Path.Combine(destRootFull, card.TargetSubdir));

        var destRootWithSep = PlatformFileSafetyInspector.EnsureTrailingSeparator(destRootFull);
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!string.Equals(destDir, destRootFull, cmp) && !destDir.StartsWith(destRootWithSep, cmp))
        {
            return DeliverableOperationResult.Failure("invalid_target_subdir", "目标交付目录越界");
        }

        if (_inspector.HasReparsePointInPath(destRootFull, destDir))
        {
            return DeliverableOperationResult.Failure("target_reparse_point_denied", "目标交付目录包含重解析点/符号链接，拒绝写入");
        }

        Directory.CreateDirectory(destDir);
        if (_inspector.HasReparsePointInPath(destRootFull, destDir))
        {
            return DeliverableOperationResult.Failure("target_reparse_point_denied", "目标交付目录包含重解析点/符号链接，拒绝写入");
        }

        var copiedFiles = new List<(DeliverableItem Item, string DestPath, string CopiedSha256)>();
        try
        {
            foreach (var item in card.Items)
            {
                var fileName = Path.GetFileName(item.SourcePath);
                if (string.IsNullOrWhiteSpace(fileName))
                {
                    throw new InvalidOperationException("empty_file_name");
                }

                var (destPath, copiedSha) = CopyWithoutOverwriteAndHash(item.SourcePath, destDir, fileName);
                copiedFiles.Add((item, destPath, copiedSha));

                if (!string.Equals(copiedSha, item.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    CleanupNewFilesOnly(copiedFiles.Select(c => c.DestPath));
                    var why = $"toctou_sha256_mismatch:{item.RelativePath} expected={item.Sha256} copied={copiedSha}";
                    var inv = InvalidateCard(card, why, actor);
                    return DeliverableOperationResult.Failure("source_tampered", "复制过程中源文件发生篡改（SHA-256 不一致），已撤销本次新文件并作废卡片", inv);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            CleanupNewFilesOnly(copiedFiles.Select(c => c.DestPath));
            return DeliverableOperationResult.Failure("copy_failed", "成果复制到目标目录失败，未覆盖任何已有文件");
        }

        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);
        var updatedCard = _db.InTransaction(() =>
        {
            var updatedItems = new List<DeliverableItem>(copiedFiles.Count);
            foreach (var (item, destPath, copiedSha) in copiedFiles)
            {
                _db.Exec("""
                    UPDATE deliverable_items
                    SET delivered_path = $dp, delivered_sha256 = $ds
                    WHERE id = $id
                    """,
                    ("$dp", destPath), ("$ds", copiedSha), ("$id", item.Id));
                updatedItems.Add(item with { DeliveredPath = destPath, DeliveredSha256 = copiedSha });
            }

            _db.Exec("""
                UPDATE deliverables
                SET status = $st, updated_at = $at, resolved_at = $at, resolution_reason = $r
                WHERE deliverable_id = $id
                """,
                ("$st", DeliverableStatus.Delivered), ("$at", nowStr), ("$r", trimmedReason), ("$id", card.DeliverableId));

            var detailObj = new JsonObject
            {
                ["reason"] = trimmedReason,
                ["items"] = BuildItemsAuditJson(updatedItems),
            };
            AppendLedgerInTx(
                card.DeliverableId, DeliverableLedgerAction.Delivered, actor,
                fromStatus: DeliverableStatus.Pending, toStatus: DeliverableStatus.Delivered,
                card.SourceCycleId, card.Tainted, detailObj.ToJsonString(), nowStr);

            return card with
            {
                Status = DeliverableStatus.Delivered,
                Items = updatedItems,
                UpdatedAt = now,
                ResolvedAt = now,
                ResolutionReason = trimmedReason,
            };
        });

        return DeliverableOperationResult.Success(updatedCard);
    }

    /// <summary>用户拒绝成果卡片。</summary>
    public DeliverableOperationResult Reject(string deliverableId, string? reason = null, string actor = "user")
    {
        var id = deliverableId?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(id))
        {
            return DeliverableOperationResult.Failure("invalid_params", "deliverable_id 不能为空");
        }

        var trimmedReason = string.IsNullOrWhiteSpace(reason) ? "rejected_by_user" : reason.Trim();
        if (trimmedReason.Length > _options.MaxReasonLength || ContainsControlChars(trimmedReason, allowNewlines: false))
        {
            return DeliverableOperationResult.Failure("invalid_reason", $"拒绝理由不得含控制字符且不超过 {_options.MaxReasonLength} 字");
        }

        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);

        return _db.InTransaction(() =>
        {
            var current = GetById(id);
            if (current == null)
            {
                return DeliverableOperationResult.Failure("not_found", "未找到指定成果卡片");
            }

            if (!string.Equals(current.Status, DeliverableStatus.Pending, StringComparison.Ordinal))
            {
                return DeliverableOperationResult.Failure("invalid_state", $"当前状态为 {current.Status}，只有 pending 卡片可以拒绝", current);
            }

            _db.Exec("""
                UPDATE deliverables
                SET status = $st, updated_at = $at, resolved_at = $at, resolution_reason = $r
                WHERE deliverable_id = $id
                """,
                ("$st", DeliverableStatus.Rejected), ("$at", nowStr), ("$r", trimmedReason), ("$id", id));

            var detail = new JsonObject { ["reason"] = trimmedReason }.ToJsonString();
            AppendLedgerInTx(
                current.DeliverableId, DeliverableLedgerAction.Rejected, actor,
                fromStatus: DeliverableStatus.Pending, toStatus: DeliverableStatus.Rejected,
                current.SourceCycleId, current.Tainted, detail, nowStr);

            return DeliverableOperationResult.Success(current with
            {
                Status = DeliverableStatus.Rejected,
                UpdatedAt = now,
                ResolvedAt = now,
                ResolutionReason = trimmedReason,
            });
        });
    }

    public DeliverableCard? GetById(string deliverableId)
    {
        if (string.IsNullOrWhiteSpace(deliverableId))
        {
            return null;
        }

        var row = _db.Query("""
            SELECT deliverable_id, title, summary, target_subdir, status, source_cycle_id,
                   tainted, taint_sources_json, created_at, updated_at, resolved_at, resolution_reason
            FROM deliverables
            WHERE deliverable_id = $id
            """,
            MapCardShell,
            ("$id", deliverableId.Trim())).FirstOrDefault();

        if (row == null)
        {
            return null;
        }

        var items = LoadItems(row.DeliverableId);
        return row with { Items = items };
    }

    public IReadOnlyList<DeliverableCard> List(string? statusFilter = null, int limit = 50)
    {
        var take = Math.Clamp(limit, 1, 100);
        var whereSql = string.IsNullOrWhiteSpace(statusFilter) ? string.Empty : "WHERE status = $st";
        var args = string.IsNullOrWhiteSpace(statusFilter)
            ? new (string, object?)[] { ("$lim", take) }
            : [("$st", statusFilter.Trim()), ("$lim", take)];

        var shells = _db.Query($"""
            SELECT deliverable_id, title, summary, target_subdir, status, source_cycle_id,
                   tainted, taint_sources_json, created_at, updated_at, resolved_at, resolution_reason
            FROM deliverables
            {whereSql}
            ORDER BY created_at DESC, rowid DESC
            LIMIT $lim
            """,
            MapCardShell,
            args);

        var result = new List<DeliverableCard>(shells.Count);
        foreach (var s in shells)
        {
            result.Add(s with { Items = LoadItems(s.DeliverableId) });
        }

        return result;
    }

    public IReadOnlyList<DeliverableLedgerEntry> ListLedger(string? deliverableId = null, int limit = 50)
    {
        var take = Math.Clamp(limit, 1, 200);
        var whereSql = string.IsNullOrWhiteSpace(deliverableId) ? string.Empty : "WHERE deliverable_id = $did";
        var args = string.IsNullOrWhiteSpace(deliverableId)
            ? new (string, object?)[] { ("$lim", take) }
            : [("$did", deliverableId.Trim()), ("$lim", take)];

        return _db.Query($"""
            SELECT seq, deliverable_id, action, actor, from_status, to_status, cycle_id, tainted, detail_json, at
            FROM deliverable_ledger
            {whereSql}
            ORDER BY seq DESC
            LIMIT $lim
            """,
            r => new DeliverableLedgerEntry(
                r.GetInt64(0),
                r.GetString(1),
                r.GetString(2),
                r.GetString(3),
                r.IsDBNull(4) ? null : r.GetString(4),
                r.GetString(5),
                r.IsDBNull(6) ? null : r.GetString(6),
                r.GetInt32(7) != 0,
                r.IsDBNull(8) ? null : r.GetString(8),
                CoreDb.ParseTs(r.GetString(9))),
            args);
    }

    private DeliverableCard InvalidateCard(DeliverableCard card, string reason, string actor)
    {
        var now = _clock.GetUtcNow();
        var nowStr = CoreDb.Ts(now);
        return _db.InTransaction(() =>
        {
            _db.Exec("""
                UPDATE deliverables
                SET status = $st, updated_at = $at, resolved_at = $at, resolution_reason = $r
                WHERE deliverable_id = $id
                """,
                ("$st", DeliverableStatus.Invalidated), ("$at", nowStr), ("$r", reason), ("$id", card.DeliverableId));

            var detail = new JsonObject { ["reason"] = reason }.ToJsonString();
            AppendLedgerInTx(
                card.DeliverableId, DeliverableLedgerAction.Invalidated, actor,
                fromStatus: DeliverableStatus.Pending, toStatus: DeliverableStatus.Invalidated,
                card.SourceCycleId, card.Tainted, detail, nowStr);

            return card with
            {
                Status = DeliverableStatus.Invalidated,
                UpdatedAt = now,
                ResolvedAt = now,
                ResolutionReason = reason,
            };
        });
    }

    private static (string DestPath, string Sha256) CopyWithoutOverwriteAndHash(string sourcePath, string destDir, string fileName)
    {
        var stem = Path.GetFileNameWithoutExtension(fileName);
        var ext = Path.GetExtension(fileName);

        FileStream? destStream = null;
        string? chosenPath = null;

        for (var attempt = 1; attempt <= 9999; attempt++)
        {
            var candidateName = attempt == 1 ? fileName : $"{stem} ({attempt}){ext}";
            var candidatePath = Path.Combine(destDir, candidateName);
            try
            {
                destStream = new FileStream(candidatePath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                chosenPath = candidatePath;
                break;
            }
            catch (IOException) when (File.Exists(candidatePath))
            {
                continue;
            }
        }

        if (destStream == null || chosenPath == null)
        {
            var fallbackName = $"{stem} ({DateTimeOffset.UtcNow:yyyyMMddHHmmss}_{Guid.NewGuid().ToString("N")[..4]}){ext}";
            chosenPath = Path.Combine(destDir, fallbackName);
            destStream = new FileStream(chosenPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        }

        using (destStream)
        using (var srcStream = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            var buffer = new byte[81_920];
            int read;
            while ((read = srcStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                hasher.AppendData(buffer, 0, read);
                destStream.Write(buffer, 0, read);
            }

            destStream.Flush(flushToDisk: true);
            var sha = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            return (chosenPath, sha);
        }
    }

    private static void CleanupNewFilesOnly(IEnumerable<string> paths)
    {
        foreach (var p in paths)
        {
            try
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }
            catch
            {
            }
        }
    }

    private IReadOnlyList<DeliverableItem> LoadItems(string deliverableId) =>
        _db.Query("""
            SELECT id, source_path, relative_path, sha256, size_bytes, delivered_path, delivered_sha256
            FROM deliverable_items
            WHERE deliverable_id = $did
            ORDER BY id ASC
            """,
            r => new DeliverableItem(
                r.GetInt64(0),
                r.GetString(1),
                r.GetString(2),
                r.GetString(3),
                r.GetInt64(4),
                r.IsDBNull(5) ? null : r.GetString(5),
                r.IsDBNull(6) ? null : r.GetString(6)),
            ("$did", deliverableId));

    private void AppendLedgerInTx(
        string deliverableId,
        string action,
        string actor,
        string? fromStatus,
        string toStatus,
        string? cycleId,
        bool tainted,
        string? detailJson,
        string at)
    {
        _db.Exec("""
            INSERT INTO deliverable_ledger(
              deliverable_id, action, actor, from_status, to_status, cycle_id, tainted, detail_json, at)
            VALUES($did, $act, $actor, $from, $to, $cid, $tainted, $detail, $at)
            """,
            ("$did", deliverableId), ("$act", action), ("$actor", actor),
            ("$from", fromStatus), ("$to", toStatus), ("$cid", cycleId),
            ("$tainted", tainted ? 1 : 0), ("$detail", detailJson), ("$at", at));
    }

    private static DeliverableCard MapCardShell(SqliteDataReader r)
    {
        var tainted = r.GetInt32(6) != 0;
        var sources = r.IsDBNull(7) ? [] : DeserializeStringList(r.GetString(7));
        return new DeliverableCard(
            r.GetString(0),
            r.GetString(1),
            r.GetString(2),
            r.IsDBNull(3) ? null : r.GetString(3),
            r.GetString(4),
            r.IsDBNull(5) ? null : r.GetString(5),
            tainted,
            sources,
            BuildTaintWarning(tainted),
            [],
            CoreDb.ParseTs(r.GetString(8)),
            CoreDb.ParseTs(r.GetString(9)),
            r.IsDBNull(10) ? null : CoreDb.ParseTs(r.GetString(10)),
            r.IsDBNull(11) ? null : r.GetString(11));
    }

    private static JsonArray BuildItemsAuditJson(IEnumerable<DeliverableItem> items)
    {
        var arr = new JsonArray();
        foreach (var i in items)
        {
            arr.Add(new JsonObject
            {
                ["source_path"] = i.SourcePath,
                ["relative_path"] = i.RelativePath,
                ["sha256"] = i.Sha256,
                ["size_bytes"] = i.SizeBytes,
                ["delivered_path"] = i.DeliveredPath,
                ["delivered_sha256"] = i.DeliveredSha256,
            });
        }

        return arr;
    }

    private static IReadOnlyList<string> BuildTaintLabels(IReadOnlyList<TaintSourceEvent>? sources, bool cycleTainted)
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

        if (list.Count == 0 && cycleTainted)
        {
            list.Add("cycle_tainted");
        }

        return list;
    }

    private static string? BuildTaintWarning(bool tainted) =>
        tainted ? "注意：本成果产出周期曾接触外部不可信内容（已标污），请在批准交付前核对文件内容。" : null;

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
}
