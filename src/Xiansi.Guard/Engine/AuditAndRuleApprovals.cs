using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private const int AuditDetailSummaryMaxChars = 256;

    private static readonly Regex Iso8601Pattern = new(
        @"^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,7})?)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex SecretValuePattern = new(
        @"(?i)(?:sk-[a-z0-9_\-]{8,}|ghp_[a-z0-9]{10,}|github_pat_[a-z0-9_]{10,}|xox[baprs]-[a-z0-9\-]{8,}|AIza[0-9A-Za-z\-_]{16,}|Bearer\s+[A-Za-z0-9\-._~+/]+=*|-----BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----|https?://[^/\s:@]+:[^/\s@]+@)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    // ------------------------------------------------------------------ audit.list（M8-1 只读契约）

    private ToolOutcome ApAuditList(ToolArgs a)
    {
        var limit = (int)(a.OptInt("limit") ?? 50);
        var offset = (int)(a.OptInt("offset") ?? 0);
        var action = a.OptStr("action");
        var outcomeFilter = a.OptStr("outcome");
        var sinceRaw = a.OptStr("since");

        string? sinceUtc = null;
        if (sinceRaw != null)
        {
            if (!TryParseIso8601Utc(sinceRaw, out sinceUtc))
            {
                return ToolOutcome.Denied("invalid_args", "invalid_since_iso8601");
            }
        }

        var whereParts = new List<string>();
        var sqlArgs = new List<(string, object?)>();
        if (action != null)
        {
            whereParts.Add("kind = $action");
            sqlArgs.Add(("$action", action));
        }

        if (sinceUtc != null)
        {
            whereParts.Add("at >= $since");
            sqlArgs.Add(("$since", sinceUtc));
        }

        var whereSql = whereParts.Count == 0 ? string.Empty : " WHERE " + string.Join(" AND ", whereParts);
        var rows = _db.Query(
            "SELECT seq, at, kind, actor, payload, hash FROM audit" + whereSql + " ORDER BY seq DESC",
            r => (
                Seq: r.GetInt64(0),
                At: r.GetString(1),
                Kind: r.GetString(2),
                Actor: r.GetString(3),
                Payload: r.GetString(4),
                Hash: r.GetString(5)),
            null,
            [.. sqlArgs]);

        var matched = new List<(long Seq, string At, string Kind, string Actor, string Payload, string Hash, string Outcome)>(rows.Count);
        foreach (var row in rows)
        {
            var rowOutcome = ExtractAuditOutcome(row.Kind, row.Payload);
            if (outcomeFilter != null && !string.Equals(rowOutcome, outcomeFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            matched.Add((row.Seq, row.At, row.Kind, row.Actor, row.Payload, row.Hash, rowOutcome));
        }

        var items = new JsonArray();
        foreach (var row in matched.Skip(offset).Take(limit))
        {
            items.Add(new JsonObject
            {
                ["seq"] = row.Seq,
                ["timestamp"] = row.At,
                ["actor"] = row.Actor,
                ["action"] = row.Kind,
                ["outcome"] = row.Outcome,
                ["detail_summary"] = BuildSafeAuditDetailSummary(row.Payload),
                ["entry_hash"] = row.Hash,
            });
        }

        var (headSeq, headHash) = _audit.Head();
        var chainIntact = _audit.Verify(AuditFrom()) == null;
        return ToolOutcome.Ok(new JsonObject
        {
            ["total"] = matched.Count,
            ["chain_head_seq"] = headSeq,
            ["chain_head_hash"] = headHash,
            ["chain_intact"] = chainIntact,
            ["items"] = items,
        });
    }

    private static bool TryParseIso8601Utc(string raw, out string utcTs)
    {
        utcTs = string.Empty;
        var trimmed = raw.Trim();
        if (!Iso8601Pattern.IsMatch(trimmed))
        {
            return false;
        }

        if (!DateTimeOffset.TryParse(
                trimmed,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var dto))
        {
            return false;
        }

        utcTs = GuardDb.Ts(dto);
        return true;
    }

    private static string ExtractAuditOutcome(string kind, string payloadJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(payloadJson);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var root = doc.RootElement;
                if (root.TryGetProperty("code", out var codeEl)
                    && codeEl.ValueKind == JsonValueKind.String
                    && !string.IsNullOrWhiteSpace(codeEl.GetString()))
                {
                    return codeEl.GetString()!;
                }

                if (root.TryGetProperty("outcome", out var outEl)
                    && outEl.ValueKind == JsonValueKind.String
                    && !string.IsNullOrWhiteSpace(outEl.GetString()))
                {
                    return outEl.GetString()!;
                }

                if (root.TryGetProperty("ok", out var okEl)
                    && okEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    return okEl.GetBoolean() ? "ok" : "denied";
                }
            }
        }
        catch (JsonException)
        {
        }

        return kind switch
        {
            "integrity_locked" => "locked",
            "breaker_tripped" => "tripped",
            "forged_witness_detected" or "remote_witness_unreachable_24h" => "alert",
            _ => "ok",
        };
    }

    private static bool IsAuditSensitiveKey(string key) =>
        IsSensitiveArgName(key)
        || key.Contains("token", StringComparison.OrdinalIgnoreCase)
        || key.Contains("credential", StringComparison.OrdinalIgnoreCase)
        || key.Contains("cookie", StringComparison.OrdinalIgnoreCase)
        || key.Contains("authorization", StringComparison.OrdinalIgnoreCase)
        || key.Contains("nonce", StringComparison.OrdinalIgnoreCase)
        || key.Equals("proxy_url", StringComparison.OrdinalIgnoreCase);

    private static string RedactSecretPatterns(string input)
    {
        var masked = SecretValuePattern.Replace(input, "[REDACTED]");
        return DisplaySanitizer.SanitizeReason(masked, out _);
    }

    private static JsonNode? SanitizeAuditJsonNode(JsonNode? node)
    {
        switch (node)
        {
            case null:
                return null;
            case JsonObject obj:
                var safeObj = new JsonObject();
                foreach (var kv in obj)
                {
                    safeObj[kv.Key] = IsAuditSensitiveKey(kv.Key)
                        ? JsonValue.Create("[REDACTED]")
                        : SanitizeAuditJsonNode(kv.Value);
                }

                return safeObj;
            case JsonArray arr:
                var safeArr = new JsonArray();
                foreach (var item in arr)
                {
                    safeArr.Add(SanitizeAuditJsonNode(item));
                }

                return safeArr;
            case JsonValue val when val.TryGetValue<string>(out var s):
                return JsonValue.Create(RedactSecretPatterns(s));
            default:
                return node.DeepClone();
        }
    }

    private static string BuildSafeAuditDetailSummary(string payloadJson)
    {
        string text;
        try
        {
            var parsed = JsonNode.Parse(payloadJson);
            var safe = SanitizeAuditJsonNode(parsed);
            text = safe?.ToJsonString(RelaxedJsonOptions) ?? string.Empty;
        }
        catch (JsonException)
        {
            text = RedactSecretPatterns(payloadJson);
        }

        text = RedactSecretPatterns(text);
        return text.Length <= AuditDetailSummaryMaxChars
            ? text
            : text[..AuditDetailSummaryMaxChars] + "…";
    }

    // ------------------------------------------------------------------ rules.list / rules.set_enabled / rules.delete（M8-1 契约）

    private ToolOutcome ApListRules()
    {
        var rows = _db.Query(
            "SELECT id, json, created_at, enabled, hit_count, last_hit_at FROM auto_rules ORDER BY created_at, id",
            r => (
                Id: r.GetString(0),
                Json: r.GetString(1),
                CreatedAt: r.GetString(2),
                Enabled: r.GetInt64(3) != 0,
                HitCount: r.GetInt64(4),
                LastHitAt: r.IsDBNull(5) ? null : r.GetString(5)));

        var items = new JsonArray();
        foreach (var row in rows)
        {
            var rule = JsonSerializer.Deserialize<AutoRule>(row.Json);
            items.Add(new JsonObject
            {
                ["rule_id"] = row.Id,
                ["name"] = FormatRuleName(row.Id, rule),
                ["tool"] = "request_delete_file",
                ["scope"] = FormatRuleScope(rule),
                ["enabled"] = row.Enabled,
                ["created_at"] = row.CreatedAt,
                ["hit_count"] = row.HitCount,
                ["last_hit_at"] = row.LastHitAt,
            });
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["items"] = items,
            // 保留既有字段以兼容既有单测与旧消费端
            ["rules"] = JsonSerializer.SerializeToNode(LoadRules()),
        });
    }

    private static string FormatRuleName(string id, AutoRule? rule)
    {
        if (rule == null)
        {
            return "自动回收规则 " + id;
        }

        if (rule.Extensions.Count > 0)
        {
            return "自动回收 (" + string.Join(", ", rule.Extensions) + ")";
        }

        if (rule.MinAgeDays > 0)
        {
            return $"自动回收 (>={rule.MinAgeDays}天)";
        }

        if (rule.MaxSizeBytes is { } maxBytes)
        {
            return $"自动回收 (<={maxBytes}B)";
        }

        return "自动回收规则 " + id;
    }

    private static string FormatRuleScope(AutoRule? rule)
    {
        if (rule == null)
        {
            return nameof(Zone.Z2Managed);
        }

        var parts = new List<string>
        {
            string.Join(",", rule.Zones.Select(z => z.ToString())),
        };
        if (rule.Extensions.Count > 0)
        {
            parts.Add("ext=" + string.Join(",", rule.Extensions));
        }

        if (rule.MinAgeDays > 0)
        {
            parts.Add($"min_age={rule.MinAgeDays}d");
        }

        if (rule.MaxSizeBytes is { } maxBytes)
        {
            parts.Add($"max_size={maxBytes}B");
        }

        return string.Join("; ", parts);
    }

    private void RecordRuleHit(string ruleId)
    {
        _db.Exec(
            "UPDATE auto_rules SET hit_count = hit_count + 1, last_hit_at = $t WHERE id = $i",
            null,
            ("$t", GuardDb.Ts(Now)),
            ("$i", ruleId));
    }

    private ToolOutcome ApSetRuleEnabled(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite(null, out _) is { } integrityDeny)
        {
            return integrityDeny;
        }

        var id = a.Str("rule_id");
        var enabled = a.OptBool("enabled") == true;
        var summary = (enabled ? "启用自动确认规则 " : "停用自动确认规则 ") + id;
        if (CheckElevatedConfirmation("rules.set_enabled", summary, actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("rules.set_enabled", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var existingJson = _db.Scalar("SELECT json FROM auto_rules WHERE id=$i", null, ("$i", id)) as string;
        if (existingJson == null)
        {
            return ToolOutcome.Denied("rule_not_found");
        }

        var updatedRule = (JsonSerializer.Deserialize<AutoRule>(existingJson) ?? new AutoRule { Id = id }) with { Enabled = enabled };
        var updatedAt = GuardDb.Ts(Now);
        using (var tx = _db.Begin())
        {
            _db.Exec(
                "UPDATE auto_rules SET enabled=$e, json=$j, updated_at=$u WHERE id=$i",
                tx,
                ("$e", enabled ? 1 : 0),
                ("$j", JsonSerializer.Serialize(updatedRule)),
                ("$u", updatedAt),
                ("$i", id));
            _audit.Append(tx, "rule_enabled_changed", ShellActor, new { rule_id = id, enabled, updated_at = updatedAt });
            tx.Commit();
            _audit.FlushAnchor();
        }

        EmitCheckpoint("rules.set_enabled", flushRemoteImmediately: false);
        return ToolOutcome.Ok(new JsonObject
        {
            ["rule_id"] = id,
            ["enabled"] = enabled,
            ["updated_at"] = updatedAt,
        });
    }

    private ToolOutcome ApDeleteRule(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite(null, out _) is { } integrityDeny)
        {
            return integrityDeny;
        }

        var id = a.Str("rule_id");
        if (CheckElevatedConfirmation("rules.delete", "删除自动确认规则 " + id, actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("rules.delete", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var exists = _db.Scalar("SELECT 1 FROM auto_rules WHERE id=$i", null, ("$i", id));
        if (exists == null)
        {
            return ToolOutcome.Denied("rule_not_found");
        }

        var updatedAt = GuardDb.Ts(Now);
        using (var tx = _db.Begin())
        {
            _db.Exec("DELETE FROM auto_rules WHERE id=$i", tx, ("$i", id));
            _audit.Append(tx, "rule_deleted", ShellActor, new { rule_id = id, deleted = true, updated_at = updatedAt });
            tx.Commit();
            _audit.FlushAnchor();
        }

        EmitCheckpoint("rules.delete", flushRemoteImmediately: false);
        return ToolOutcome.Ok(new JsonObject
        {
            ["rule_id"] = id,
            ["deleted"] = true,
            ["updated_at"] = updatedAt,
        });
    }
}
