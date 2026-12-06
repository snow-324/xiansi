using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Xiansi.Core.Memory;

namespace Xiansi.Core.Qq;

public sealed record AstrBotMigrationReport(
    int ProfilesImported,
    int FactsImported,
    int SkippedRows,
    int StagedPromotions,
    IReadOnlyList<string> Warnings);

/// <summary>
/// 通用旧 astrbot_plugin_id_memory profiles.db 只读离线迁移导入器（ADR-048 第 6.6 节）：
/// - 严格以 SqliteOpenMode.ReadOnly 打开源库，绝不修改源文件；
/// - 动态探测常见表结构（profiles / user_profiles / users 及独立 facts / profile_facts / memories 表）；
/// - 全部导入条目强制标污（tainted=true），保留 wary 标记（只降信不提权）；
/// - 可选将提炼摘要送入 memory_staged_promotions 等待主人审核升格。
/// </summary>
public static class AstrBotProfileMigrator
{
    private static readonly string[] ProfileTableCandidates = ["profiles", "user_profiles", "users", "id_profiles"];
    private static readonly string[] FactTableCandidates = ["profile_facts", "facts", "user_facts", "memories"];

    public static AstrBotMigrationReport ImportReadOnly(
        string sourceProfilesDbPath,
        QqProfileStore targetStore,
        MemoryStore? stageIntoMemory = null)
    {
        if (string.IsNullOrWhiteSpace(sourceProfilesDbPath) || !File.Exists(sourceProfilesDbPath))
        {
            throw new FileNotFoundException("Source profiles.db not found", sourceProfilesDbPath);
        }

        var warnings = new List<string>();
        var profilesImported = 0;
        var factsImported = 0;
        var skipped = 0;
        var staged = 0;

        var connStr = new SqliteConnectionStringBuilder
        {
            DataSource = sourceProfilesDbPath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString();

        using var conn = new SqliteConnection(connStr);
        conn.Open();

        var tables = ListTables(conn);
        var profileTable = ProfileTableCandidates.FirstOrDefault(t => tables.Contains(t));
        if (profileTable == null)
        {
            warnings.Add("no_profile_table_found");
            return new AstrBotMigrationReport(0, 0, 0, 0, warnings);
        }

        var cols = GetTableColumns(conn, profileTable);
        var qqCol = PickColumn(cols, "qq_id", "user_id", "qq", "uid", "id");
        if (qqCol == null)
        {
            warnings.Add($"missing_qq_id_column_in_{profileTable}");
            return new AstrBotMigrationReport(0, 0, 0, 0, warnings);
        }

        var nickCol = PickColumn(cols, "nickname", "name", "nick", "card", "display_name");
        var impCol = PickColumn(cols, "impression", "summary", "persona", "notes", "description");
        var memesCol = PickColumn(cols, "memes_json", "memes", "jokes", "tags");
        var factsCol = PickColumn(cols, "facts_json", "facts");
        var waryCol = PickColumn(cols, "wary", "is_wary", "suspicious", "cautious");

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT * FROM \"{profileTable}\"";
            using var reader = cmd.ExecuteReader();
            var ordMap = BuildOrdinalMap(reader);

            while (reader.Read())
            {
                if (!TryReadQqId(reader, ordMap[qqCol], out var qqId) || qqId <= 0)
                {
                    skipped++;
                    continue;
                }

                var nickname = nickCol != null ? ReadString(reader, ordMap[nickCol]) : string.Empty;
                var impression = impCol != null ? ReadString(reader, ordMap[impCol]) : string.Empty;
                var memesRaw = memesCol != null ? ReadString(reader, ordMap[memesCol]) : string.Empty;
                var factsRaw = factsCol != null ? ReadString(reader, ordMap[factsCol]) : string.Empty;
                var wary = waryCol != null && ReadBool(reader, ordMap[waryCol]);

                var memes = ParseStringList(memesRaw);
                targetStore.UpsertProfile(qqId, nickname, impression, memes, wary);
                profilesImported++;

                foreach (var fact in ParseStringList(factsRaw))
                {
                    if (targetStore.AddFact(qqId, fact))
                    {
                        factsImported++;
                    }
                }

                if (stageIntoMemory != null && !string.IsNullOrWhiteSpace(impression))
                {
                    var label = string.IsNullOrWhiteSpace(nickname) ? qqId.ToString(CultureInfo.InvariantCulture) : nickname;
                    var content = $"QQ 群友 {label}（{qqId}）历史印象迁移：{impression}";
                    var st = targetStore.StageSocialObservation(stageIntoMemory, qqId, content, rawTaintedText: impression, evidence: $"migrated:profiles.db:{profileTable}");
                    if (st.Enqueued)
                    {
                        staged++;
                    }
                }
            }
        }

        // 若存在独立 facts / profile_facts 表，继续导入
        var factTable = FactTableCandidates.FirstOrDefault(t => tables.Contains(t) && !string.Equals(t, profileTable, StringComparison.OrdinalIgnoreCase));
        if (factTable != null)
        {
            var fCols = GetTableColumns(conn, factTable);
            var fQqCol = PickColumn(fCols, "qq_id", "user_id", "qq", "uid");
            var fTextCol = PickColumn(fCols, "fact", "content", "text", "memory");
            var fGroupCol = PickColumn(fCols, "group_id", "source_group_id");
            if (fQqCol != null && fTextCol != null)
            {
                using var fCmd = conn.CreateCommand();
                fCmd.CommandText = $"SELECT * FROM \"{factTable}\"";
                using var fr = fCmd.ExecuteReader();
                var fOrd = BuildOrdinalMap(fr);
                while (fr.Read())
                {
                    if (!TryReadQqId(fr, fOrd[fQqCol], out var qqId) || qqId <= 0)
                    {
                        skipped++;
                        continue;
                    }

                    var factText = ReadString(fr, fOrd[fTextCol]);
                    if (string.IsNullOrWhiteSpace(factText))
                    {
                        skipped++;
                        continue;
                    }

                    long? gid = null;
                    if (fGroupCol != null && TryReadQqId(fr, fOrd[fGroupCol], out var parsedGid) && parsedGid > 0)
                    {
                        gid = parsedGid;
                    }

                    if (targetStore.AddFact(qqId, factText, gid))
                    {
                        factsImported++;
                    }
                }
            }
        }

        return new AstrBotMigrationReport(profilesImported, factsImported, skipped, staged, warnings);
    }

    private static HashSet<string> ListTables(SqliteConnection conn)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table'";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            set.Add(r.GetString(0));
        }

        return set;
    }

    private static HashSet<string> GetTableColumns(SqliteConnection conn, string table)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info(\"{table}\")";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            set.Add(r.GetString(1));
        }

        return set;
    }

    private static string? PickColumn(HashSet<string> cols, params string[] candidates)
    {
        foreach (var c in candidates)
        {
            if (cols.TryGetValue(c, out var actual))
            {
                return actual;
            }
        }

        return null;
    }

    private static Dictionary<string, int> BuildOrdinalMap(SqliteDataReader reader)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < reader.FieldCount; i++)
        {
            map[reader.GetName(i)] = i;
        }

        return map;
    }

    private static bool TryReadQqId(SqliteDataReader r, int ordinal, out long value)
    {
        value = 0;
        if (r.IsDBNull(ordinal))
        {
            return false;
        }

        var raw = r.GetValue(ordinal);
        if (raw is long l)
        {
            value = l;
            return true;
        }

        if (raw is int i)
        {
            value = i;
            return true;
        }

        var s = Convert.ToString(raw, CultureInfo.InvariantCulture)?.Trim();
        return long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static string ReadString(SqliteDataReader r, int ordinal) =>
        r.IsDBNull(ordinal) ? string.Empty : Convert.ToString(r.GetValue(ordinal), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;

    private static bool ReadBool(SqliteDataReader r, int ordinal)
    {
        if (r.IsDBNull(ordinal))
        {
            return false;
        }

        var raw = r.GetValue(ordinal);
        if (raw is long l)
        {
            return l != 0;
        }

        if (raw is int i)
        {
            return i != 0;
        }

        var s = Convert.ToString(raw, CultureInfo.InvariantCulture)?.Trim();
        return string.Equals(s, "1", StringComparison.Ordinal)
            || string.Equals(s, "true", StringComparison.OrdinalIgnoreCase)
            || string.Equals(s, "yes", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> ParseStringList(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith('['))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<List<string>>(trimmed);
                if (parsed != null)
                {
                    return [.. parsed.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim())];
                }
            }
            catch (JsonException)
            {
            }
        }

        return [.. trimmed
            .Split(['\r', '\n', ';', '；'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(s => s.Length > 0)];
    }
}
