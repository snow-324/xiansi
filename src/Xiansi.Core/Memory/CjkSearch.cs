using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Memory;

/// <summary>
/// 中日韩两字切分器（ADR-006）：
/// CJK 连续段切成重叠的两字组（单字段保留单字）；其他字母数字按词、转小写。
/// </summary>
public static class CjkTokenizer
{
    public static bool IsCjk(char c) =>
        c is (>= '\u4E00' and <= '\u9FFF')
            or (>= '\u3400' and <= '\u4DBF')
            or (>= '\uF900' and <= '\uFAFF')
            or (>= '\u3040' and <= '\u30FF')
            or (>= '\uAC00' and <= '\uD7AF');

    public static IReadOnlyList<string> Tokens(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return [];
        }

        var list = new List<string>();
        var cjk = new StringBuilder();
        var word = new StringBuilder();

        void FlushCjk()
        {
            if (cjk.Length == 1)
            {
                list.Add(cjk.ToString());
            }
            else if (cjk.Length > 1)
            {
                for (var i = 0; i + 1 < cjk.Length; i++)
                {
                    list.Add(cjk.ToString(i, 2));
                }
            }

            cjk.Clear();
        }

        void FlushWord()
        {
            if (word.Length > 0)
            {
                list.Add(word.ToString().ToLowerInvariant());
                word.Clear();
            }
        }

        foreach (var ch in text)
        {
            if (IsCjk(ch))
            {
                FlushWord();
                cjk.Append(ch);
            }
            else
            {
                FlushCjk();
                if (char.IsLetterOrDigit(ch))
                {
                    word.Append(ch);
                }
                else
                {
                    FlushWord();
                }
            }
        }

        FlushCjk();
        FlushWord();
        return list;
    }

    public static string ToFtsIndexText(string text) => string.Join(' ', Tokens(text));
}

/// <summary>向量嵌入提供者抽象；返回 null 表示当前不可用（自动降级为纯 FTS 检索）。</summary>
public interface IEmbeddingProvider
{
    int Dimensions { get; }

    Task<float[][]?> EmbedBatchAsync(IReadOnlyList<string> texts, CancellationToken ct = default);
}

/// <summary>
/// 本机 Ollama bge-m3 嵌入提供者（ADR-006、总方案第 21 节第 29 条）：
/// <b>强制只用 CPU</b>（请求体显式携带 <c>options.num_gpu = 0</c>），绝不占用游戏显存；
/// 不走系统代理；Ollama 未运行或超时时返回 null，由检索层无感降级为纯 FTS5。
/// </summary>
public sealed class OllamaEmbeddingProvider : IEmbeddingProvider, IDisposable
{
    private readonly HttpClient _http;
    private readonly string _model;
    private readonly bool _ownsClient;

    public OllamaEmbeddingProvider(
        string baseUrl = "http://127.0.0.1:11434",
        string model = "bge-m3",
        TimeSpan? timeout = null,
        HttpMessageHandler? handler = null)
    {
        _model = model;
        var h = handler ?? new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(3),
        };
        _http = new HttpClient(h, disposeHandler: handler == null)
        {
            BaseAddress = new Uri(baseUrl),
            Timeout = timeout ?? TimeSpan.FromSeconds(90),
        };
        _ownsClient = true;
    }

    public int Dimensions => 1024;

    /// <summary>构造严格 CPU-only 的请求负载（供测试校验 num_gpu == 0）。</summary>
    public static JsonObject BuildEmbedPayload(string model, IReadOnlyList<string> texts) => new()
    {
        ["model"] = model,
        ["input"] = new JsonArray([.. texts.Select(t => (JsonNode)t)]),
        ["options"] = new JsonObject
        {
            ["num_gpu"] = 0,
        },
    };

    public async Task<float[][]?> EmbedBatchAsync(IReadOnlyList<string> texts, CancellationToken ct = default)
    {
        if (texts.Count == 0)
        {
            return [];
        }

        try
        {
            var payload = BuildEmbedPayload(_model, texts);
            using var content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync("/api/embed", content, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var root = JsonNode.Parse(raw) as JsonObject;
            if (root?["embeddings"] is not JsonArray arr || arr.Count != texts.Count)
            {
                return null;
            }

            var result = new float[arr.Count][];
            for (var i = 0; i < arr.Count; i++)
            {
                var vecArr = arr[i]?.AsArray();
                if (vecArr == null)
                {
                    return null;
                }

                var vec = new float[vecArr.Count];
                for (var j = 0; j < vecArr.Count; j++)
                {
                    vec[j] = vecArr[j]!.GetValue<float>();
                }

                result[i] = vec;
            }

            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Ollama 未运行、超时或返回异常：降级为仅用 FTS
            return null;
        }
    }

    public void Dispose()
    {
        if (_ownsClient)
        {
            _http.Dispose();
        }
    }
}

public sealed record MemorySearchHit(
    string DocId,
    string Layer,
    string RefId,
    string Text,
    MemoryProvenance Provenance,
    bool Tainted,
    double Importance,
    DateTimeOffset CreatedAt,
    double Score,
    double RelevanceScore,
    double RecencyScore,
    double ImportanceScore);

public sealed record MemorySearchOptions
{
    public int TopK { get; init; } = 5;
    public int CandidatePool { get; init; } = 15;
    /// <summary>ADR-006 加权 RRF 权重：向量 1.0，字面 0.5。</summary>
    public double VectorWeight { get; init; } = 1.0;
    public double LexicalWeight { get; init; } = 0.5;
    public double RrfK { get; init; } = 60.0;
    /// <summary>三项融合评分：相关度 + 新近度 + 重要度（总方案第 7 节）。</summary>
    public double RelevanceFactor { get; init; } = 0.60;
    public double RecencyFactor { get; init; } = 0.20;
    public double ImportanceFactor { get; init; } = 0.20;
    /// <summary>新近度半衰期（小时）。</summary>
    public double RecencyHalfLifeHours { get; init; } = 168.0;
    /// <summary>打游戏时跳过向量嵌入，仅走字面检索（ADR-006 建议第 2 条）。</summary>
    public bool LexicalOnly { get; init; }
    /// <summary>ADR-048 第 5.4 节单向隐私墙：为群聊或非主人私聊召回时硬排除一切来源为主人私聊（channel=qq 且 trust=owner）的记忆。</summary>
    public bool ExcludeOwnerPrivateQq { get; init; }

    /// <summary>纯相关度模式（用于 ADR-006 Recall@5 回归基准）。</summary>
    public static MemorySearchOptions PureRelevance(int topK = 5) => new()
    {
        TopK = topK,
        CandidatePool = 10,
        RelevanceFactor = 1.0,
        RecencyFactor = 0.0,
        ImportanceFactor = 0.0,
    };
}

/// <summary>
/// 中文混合记忆检索引擎（ADR-006）：
/// - 两字切分 + FTS5 unicode61 + 单字 LIKE 兜底；
/// - sqlite-vec（vec0，float32 BLOB 传参）+ bge-m3（CPU-only）向量余弦 KNN；若 vec0 不可用则无缝退回到内存余弦计算；
/// - 加权 RRF 融合（向量 1.0 / 字面 0.5）；
/// - 最终评分 = 相关度 + 新近度 + 重要度；
/// - Ollama 不可用时自动降级为纯 FTS5 检索。
/// </summary>
public sealed class MemorySearchEngine
{
    private readonly CoreDb _db;
    private readonly IEmbeddingProvider? _embedder;
    private readonly TimeProvider _clock;
    private readonly int _dims;
    private bool _vecTableReady;

    public MemorySearchEngine(CoreDb db, IEmbeddingProvider? embedder = null, TimeProvider? clock = null)
    {
        _db = db;
        _embedder = embedder;
        _clock = clock ?? TimeProvider.System;
        _dims = embedder?.Dimensions ?? 1024;
        EnsurePrivacyTagTable();
        TryInitVecTable();
    }

    private void EnsurePrivacyTagTable()
    {
        _db.Exec("""
            CREATE TABLE IF NOT EXISTS memory_privacy_tags(
                doc_id TEXT PRIMARY KEY,
                channel TEXT NOT NULL,
                trust TEXT NOT NULL,
                session_key TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_memory_privacy_channel_trust ON memory_privacy_tags(channel, trust);
            """);
    }

    /// <summary>为检索文档打上渠道与信任来源标签（用于 ADR-048 第 5.4 节主人私聊单向隐私墙硬排除）。</summary>
    public void TagPrivacyOrigin(string docId, string channel, string trust, string? sessionKey = null)
    {
        if (string.IsNullOrWhiteSpace(docId) || string.IsNullOrWhiteSpace(channel) || string.IsNullOrWhiteSpace(trust))
        {
            return;
        }

        _db.Exec("""
            INSERT INTO memory_privacy_tags(doc_id, channel, trust, session_key)
            VALUES($d, $c, $t, $sk)
            ON CONFLICT(doc_id) DO UPDATE SET channel=excluded.channel, trust=excluded.trust, session_key=excluded.session_key
            """,
            ("$d", docId),
            ("$c", channel.Trim().ToLowerInvariant()),
            ("$t", trust.Trim().ToLowerInvariant()),
            ("$sk", sessionKey));
    }

    private bool IsOwnerPrivateQqDoc(string docId, string layer, string refId, string text)
    {
        var tagged = _db.Scalar(
            "SELECT 1 FROM memory_privacy_tags WHERE doc_id=$d AND channel='qq' AND trust='owner'",
            ("$d", docId));
        if (tagged != null)
        {
            return true;
        }

        if (string.Equals(layer, "episode", StringComparison.Ordinal))
        {
            var epScope = _db.Scalar(
                "SELECT scope FROM memory_episodes WHERE cycle_id=$c",
                ("$c", refId)) as string;
            if (!string.IsNullOrEmpty(epScope)
                && (epScope.Contains("owner_private", StringComparison.OrdinalIgnoreCase)
                    || epScope.Equals("qq:owner", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return text.Contains("【QQ 主人私聊】", StringComparison.Ordinal)
            || text.Contains("【QQ 睡醒补读】这些是你睡着时收到的主人私聊", StringComparison.Ordinal);
    }

    public bool IsSqliteVecActive => _vecTableReady;

    private void TryInitVecTable()
    {
        if (!_db.TryLoadVecExtension())
        {
            _vecTableReady = false;
            return;
        }

        try
        {
            _db.Exec($"CREATE VIRTUAL TABLE IF NOT EXISTS memory_vec USING vec0(rid INTEGER PRIMARY KEY, emb float[{_dims}] distance_metric=cosine)");
            _vecTableReady = true;
        }
        catch
        {
            _vecTableReady = false;
        }
    }

    public async Task IndexAsync(
        string docId,
        string layer,
        string refId,
        string text,
        MemoryProvenance provenance,
        bool tainted,
        double importance,
        DateTimeOffset? createdAt = null,
        bool computeEmbedding = true,
        CancellationToken ct = default)
    {
        float[]? emb = null;
        if (computeEmbedding && _embedder != null && !string.IsNullOrWhiteSpace(text))
        {
            var batch = await _embedder.EmbedBatchAsync([text], ct).ConfigureAwait(false);
            if (batch is { Length: 1 })
            {
                emb = batch[0];
            }
        }

        UpsertDoc(docId, layer, refId, text, provenance, tainted, importance, createdAt ?? _clock.GetUtcNow(), emb);
    }

    public async Task IndexBatchAsync(
        IReadOnlyList<(string DocId, string Layer, string RefId, string Text, MemoryProvenance Provenance, bool Tainted, double Importance, DateTimeOffset CreatedAt)> items,
        bool computeEmbedding = true,
        CancellationToken ct = default)
    {
        if (items.Count == 0)
        {
            return;
        }

        float[][]? embs = null;
        if (computeEmbedding && _embedder != null)
        {
            embs = await _embedder.EmbedBatchAsync([.. items.Select(i => i.Text)], ct).ConfigureAwait(false);
        }

        _db.InTransaction(() =>
        {
            for (var i = 0; i < items.Count; i++)
            {
                var it = items[i];
                var vec = embs != null && i < embs.Length ? embs[i] : null;
                UpsertDocCore(it.DocId, it.Layer, it.RefId, it.Text, it.Provenance, it.Tainted, it.Importance, it.CreatedAt, vec);
            }

            return 0;
        });
    }

    internal void UpsertDocWithoutEmbeddingInCurrentTx(string docId, string layer, string refId, string text, MemoryProvenance provenance, bool tainted, double importance, DateTimeOffset createdAt) =>
        UpsertDocCore(docId, layer, refId, text, provenance, tainted, importance, createdAt, null);

    private void UpsertDoc(string docId, string layer, string refId, string text, MemoryProvenance provenance, bool tainted, double importance, DateTimeOffset createdAt, float[]? embedding)
    {
        _db.InTransaction(() =>
        {
            UpsertDocCore(docId, layer, refId, text, provenance, tainted, importance, createdAt, embedding);
            return 0;
        });
    }

    private void UpsertDocCore(string docId, string layer, string refId, string text, MemoryProvenance provenance, bool tainted, double importance, DateTimeOffset createdAt, float[]? embedding)
    {
        byte[]? blob = embedding != null && embedding.Length == _dims ? ToFloat32Blob(embedding) : null;
        var existingRid = _db.Scalar("SELECT rid FROM memory_search_docs WHERE doc_id=$d", ("$d", docId));
        long rid;
        if (existingRid != null)
        {
            rid = Convert.ToInt64(existingRid, System.Globalization.CultureInfo.InvariantCulture);
            _db.Exec("""
                UPDATE memory_search_docs
                SET layer=$l, ref_id=$r, text=$t, provenance=$p, tainted=$tn, importance=$im, created_at=$c, embedding=COALESCE($e, embedding)
                WHERE rid=$rid
                """,
                ("$l", layer), ("$r", refId), ("$t", text), ("$p", provenance.ToString()), ("$tn", tainted ? 1 : 0),
                ("$im", Math.Clamp(importance, 0.0, 10.0)), ("$c", CoreDb.Ts(createdAt)), ("$e", blob), ("$rid", rid));
            _db.Exec("DELETE FROM memory_fts WHERE doc_id=$d", ("$d", docId));
            if (_vecTableReady && blob != null)
            {
                _db.Exec("DELETE FROM memory_vec WHERE rid=$rid", ("$rid", rid));
            }
        }
        else
        {
            _db.Exec("""
                INSERT INTO memory_search_docs(doc_id, layer, ref_id, text, provenance, tainted, importance, created_at, embedding)
                VALUES($d, $l, $r, $t, $p, $tn, $im, $c, $e)
                """,
                ("$d", docId), ("$l", layer), ("$r", refId), ("$t", text), ("$p", provenance.ToString()),
                ("$tn", tainted ? 1 : 0), ("$im", Math.Clamp(importance, 0.0, 10.0)), ("$c", CoreDb.Ts(createdAt)), ("$e", blob));
            rid = Convert.ToInt64(_db.Scalar("SELECT last_insert_rowid()")!, System.Globalization.CultureInfo.InvariantCulture);
        }

        _db.Exec("INSERT INTO memory_fts(doc_id, toks) VALUES($d, $toks)", ("$d", docId), ("$toks", CjkTokenizer.ToFtsIndexText(text)));
        if (_vecTableReady && blob != null)
        {
            _db.Exec("INSERT INTO memory_vec(rid, emb) VALUES($rid, $e)", ("$rid", rid), ("$e", blob));
        }
    }

    public async Task<IReadOnlyList<MemorySearchHit>> SearchAsync(string query, MemorySearchOptions? options = null, CancellationToken ct = default)
    {
        var opts = options ?? new MemorySearchOptions();
        if (string.IsNullOrWhiteSpace(query))
        {
            return [];
        }

        var lexical = SearchLexical(query, opts.CandidatePool);
        List<string> vector = [];
        if (!opts.LexicalOnly && _embedder != null)
        {
            var batch = await _embedder.EmbedBatchAsync([query], ct).ConfigureAwait(false);
            if (batch is { Length: 1 } && batch[0].Length == _dims)
            {
                vector = SearchVector(batch[0], opts.CandidatePool);
            }
        }

        // 加权 RRF 融合（ADR-006：向量 1.0，字面 0.5）
        var rrfScores = new Dictionary<string, double>(StringComparer.Ordinal);
        if (lexical.Count > 0)
        {
            for (var i = 0; i < lexical.Count; i++)
            {
                rrfScores[lexical[i]] = rrfScores.GetValueOrDefault(lexical[i]) + (opts.LexicalWeight / (opts.RrfK + i + 1));
            }
        }

        if (vector.Count > 0)
        {
            for (var i = 0; i < vector.Count; i++)
            {
                rrfScores[vector[i]] = rrfScores.GetValueOrDefault(vector[i]) + (opts.VectorWeight / (opts.RrfK + i + 1));
            }
        }

        if (rrfScores.Count == 0)
        {
            return [];
        }

        var maxRrf = rrfScores.Values.Max();
        var now = _clock.GetUtcNow();
        var hits = new List<MemorySearchHit>(rrfScores.Count);
        foreach (var (docId, rrf) in rrfScores)
        {
            var meta = _db.Query(
                "SELECT layer, ref_id, text, provenance, tainted, importance, created_at FROM memory_search_docs WHERE doc_id=$d",
                r => (
                    Layer: r.GetString(0),
                    RefId: r.GetString(1),
                    Text: r.GetString(2),
                    Provenance: ProvenancePolicy.ParseProvenance(r.GetString(3)),
                    Tainted: r.GetInt32(4) != 0,
                    Importance: r.GetDouble(5),
                    CreatedAt: CoreDb.ParseTs(r.GetString(6))),
                ("$d", docId)).FirstOrDefault();
            if (meta.Text == null)
            {
                continue;
            }

            if (opts.ExcludeOwnerPrivateQq && IsOwnerPrivateQqDoc(docId, meta.Layer, meta.RefId, meta.Text))
            {
                continue;
            }

            var relScore = maxRrf > 0 ? rrf / maxRrf : 0.0;
            var ageHours = Math.Max(0.0, (now - meta.CreatedAt).TotalHours);
            var recScore = Math.Pow(0.5, ageHours / Math.Max(1.0, opts.RecencyHalfLifeHours));
            var impScore = Math.Clamp(meta.Importance / 10.0, 0.0, 1.0);
            var total = (opts.RelevanceFactor * relScore) + (opts.RecencyFactor * recScore) + (opts.ImportanceFactor * impScore);

            hits.Add(new MemorySearchHit(
                docId, meta.Layer, meta.RefId, meta.Text, meta.Provenance, meta.Tainted, meta.Importance, meta.CreatedAt,
                total, relScore, recScore, impScore));
        }

        return [.. hits.OrderByDescending(h => h.Score).ThenByDescending(h => h.RelevanceScore).Take(opts.TopK)];
    }

    private List<string> SearchLexical(string query, int limit)
    {
        var toks = CjkTokenizer.Tokens(query).Distinct(StringComparer.Ordinal).ToList();
        var singleCjk = toks.Where(t => t.Length == 1 && CjkTokenizer.IsCjk(t[0])).ToList();
        var multi = toks.Except(singleCjk).ToList();

        var results = new List<string>();
        if (multi.Count > 0)
        {
            var matchExpr = string.Join(" OR ", multi.Select(t => "\"" + t.Replace("\"", string.Empty) + "\""));
            results = _db.Query(
                "SELECT doc_id FROM memory_fts WHERE memory_fts MATCH $q ORDER BY rank LIMIT $lim",
                r => r.GetString(0),
                ("$q", matchExpr), ("$lim", limit));
        }

        // 单字查询走 LIKE 兜底（ADR-006）
        foreach (var ch in singleCjk)
        {
            var likeHits = _db.Query(
                "SELECT doc_id FROM memory_search_docs WHERE text LIKE $p LIMIT $lim",
                r => r.GetString(0),
                ("$p", "%" + ch + "%"), ("$lim", limit));
            foreach (var id in likeHits)
            {
                if (!results.Contains(id, StringComparer.Ordinal))
                {
                    results.Add(id);
                }
            }
        }

        return results;
    }

    private List<string> SearchVector(float[] queryVec, int limit)
    {
        var blob = ToFloat32Blob(queryVec);
        if (_vecTableReady)
        {
            try
            {
                return _db.Query(
                    "SELECT m.doc_id FROM memory_vec v JOIN memory_search_docs m ON m.rid = v.rid WHERE v.emb MATCH $e AND k = $k ORDER BY v.distance",
                    r => r.GetString(0),
                    ("$e", blob), ("$k", limit));
            }
            catch
            {
                // vec0 运行时失败时回退到内存余弦计算
            }
        }

        // 兜底：内存中暴力余弦相似度（ADR-006 建议第 3 条）
        var all = _db.Query(
            "SELECT doc_id, embedding FROM memory_search_docs WHERE embedding IS NOT NULL",
            r => (DocId: r.GetString(0), Emb: (byte[])r.GetValue(1)));
        var scored = new List<(string DocId, double Sim)>(all.Count);
        foreach (var (docId, bytes) in all)
        {
            var vec = FromFloat32Blob(bytes);
            if (vec.Length == queryVec.Length)
            {
                scored.Add((docId, CosineSimilarity(queryVec, vec)));
            }
        }

        return [.. scored.OrderByDescending(x => x.Sim).Take(limit).Select(x => x.DocId)];
    }

    public static byte[] ToFloat32Blob(float[] vec) => MemoryMarshal.AsBytes(vec.AsSpan()).ToArray();

    public static float[] FromFloat32Blob(byte[] blob) => MemoryMarshal.Cast<byte, float>(blob.AsSpan()).ToArray();

    public static double CosineSimilarity(ReadOnlySpan<float> a, ReadOnlySpan<float> b)
    {
        double dot = 0, na = 0, nb = 0;
        for (var i = 0; i < a.Length; i++)
        {
            dot += a[i] * (double)b[i];
            na += a[i] * (double)a[i];
            nb += b[i] * (double)b[i];
        }

        var denom = Math.Sqrt(na) * Math.Sqrt(nb);
        return denom > 0 ? dot / denom : 0.0;
    }
}
