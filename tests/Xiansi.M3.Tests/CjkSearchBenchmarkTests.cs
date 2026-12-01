using System.Text.Json.Nodes;
using Xiansi.Core.Memory;
using Xiansi.Core.Storage;
using Xiansi.M2.Testing;

namespace Xiansi.M3.Tests;

public sealed class CjkSearchBenchmarkTests : IDisposable
{
    private readonly M3Temp _t = new("cjk");

    public void Dispose() => _t.Dispose();

    [Fact]
    public void Ollama_embed_payload_always_forces_CPU_only_with_num_gpu_zero()
    {
        var payload = OllamaEmbeddingProvider.BuildEmbedPayload("bge-m3", ["测试文本"]);
        Assert.Equal("bge-m3", payload["model"]!.GetValue<string>());
        Assert.Equal(0, payload["options"]!["num_gpu"]!.GetValue<int>());
    }

    [Fact]
    public async Task When_Ollama_is_unavailable_search_degrades_gracefully_to_FTS_and_single_char_LIKE()
    {
        using var db = new CoreDb(_t.File("core.db"));
        var clock = new ManualTimeProvider();
        // 指向不可达的本地端口：必须静默降级为纯 FTS5，绝不抛异常
        using var unreachableOllama = new OllamaEmbeddingProvider("http://127.0.0.1:1", timeout: TimeSpan.FromMilliseconds(500));
        var engine = new MemorySearchEngine(db, unreachableOllama, clock);

        await engine.IndexAsync("d1", "fact", "f1", "桌面堆了很多未整理的安装包", MemoryProvenance.LocalObservation, false, 7.0, clock.GetUtcNow(), ct: TestContext.Current.CancellationToken);
        await engine.IndexAsync("d2", "fact", "f2", "用户最喜欢的猫是橘猫", MemoryProvenance.UserSaid, false, 9.0, clock.GetUtcNow(), ct: TestContext.Current.CancellationToken);

        // 两字词检索（trigram 曾失败，两字切分必须命中）
        var twoChar = await engine.SearchAsync("桌面", ct: TestContext.Current.CancellationToken);
        Assert.Contains(twoChar, h => h.DocId == "d1");

        // 单字检索（走 LIKE 兜底）
        var oneChar = await engine.SearchAsync("猫", ct: TestContext.Current.CancellationToken);
        Assert.Contains(oneChar, h => h.DocId == "d2");
    }

    [Fact]
    public async Task Scoring_combines_relevance_recency_and_importance()
    {
        using var db = new CoreDb(_t.File("score.db"));
        var clock = new ManualTimeProvider();
        var engine = new MemorySearchEngine(db, embedder: null, clock);

        // 两条字面相关度完全一致的文档：一条更旧且低重要度，一条更新且高重要度
        await engine.IndexAsync("old_low", "fact", "1", "桌面整理规范记录", MemoryProvenance.LocalObservation, false, importance: 2.0, createdAt: clock.GetUtcNow() - TimeSpan.FromDays(30), ct: TestContext.Current.CancellationToken);
        await engine.IndexAsync("new_high", "fact", "2", "桌面整理规范记录", MemoryProvenance.LocalObservation, false, importance: 9.0, createdAt: clock.GetUtcNow(), ct: TestContext.Current.CancellationToken);

        var hits = await engine.SearchAsync("桌面整理", ct: TestContext.Current.CancellationToken);
        Assert.Equal(2, hits.Count);
        Assert.Equal("new_high", hits[0].DocId);
        Assert.True(hits[0].RecencyScore > hits[1].RecencyScore);
        Assert.True(hits[0].ImportanceScore > hits[1].ImportanceScore);
        Assert.True(hits[0].Score > hits[1].Score);
    }

    [Fact]
    public async Task Adr006_dataset_hybrid_Recall_at_5_is_at_least_97_3_percent()
    {
        var datasetPath = FindDatasetPath();
        Assert.True(File.Exists(datasetPath), $"ADR-006 dataset not found: {datasetPath}");

        var ds = JsonNode.Parse(File.ReadAllText(datasetPath))!;
        var docs = ds["docs"]!.AsObject().Select(kv => (Id: kv.Key, Text: kv.Value!.GetValue<string>())).ToList();
        var queries = ds["queries"]!.AsArray().Select(q => (
            Id: q!["id"]!.GetValue<string>(),
            Kind: q["kind"]!.GetValue<string>(),
            Query: q["q"]!.GetValue<string>(),
            Rel: q["rel"]!.AsArray().Select(x => x!.GetValue<string>()).ToHashSet(StringComparer.Ordinal))).ToList();

        using var db = new CoreDb(_t.File("bench.db"));
        var clock = new ManualTimeProvider();
        using var ollama = new OllamaEmbeddingProvider("http://127.0.0.1:11434", "bge-m3", timeout: TimeSpan.FromSeconds(120));

        // 确认本机 Ollama bge-m3 可用且 CPU-only 正常工作
        var probe = await ollama.EmbedBatchAsync(["预热"], TestContext.Current.CancellationToken);
        Assert.NotNull(probe);
        Assert.Equal(1024, probe![0].Length);

        var engine = new MemorySearchEngine(db, ollama, clock);
        Assert.True(engine.IsSqliteVecActive, "sqlite-vec vec0 extension should be loaded");

        var now = clock.GetUtcNow();
        await engine.IndexBatchAsync(
            [.. docs.Select(d => (d.Id, "benchmark", d.Id, d.Text, MemoryProvenance.LocalObservation, false, 5.0, now))],
            computeEmbedding: true,
            ct: TestContext.Current.CancellationToken);

        const int K = 5;
        var recalls = new List<double>(queries.Count);
        foreach (var q in queries)
        {
            var hits = await engine.SearchAsync(q.Query, MemorySearchOptions.PureRelevance(K), TestContext.Current.CancellationToken);
            var hitCount = hits.Take(K).Count(h => q.Rel.Contains(h.DocId));
            recalls.Add(hitCount / (double)Math.Min(q.Rel.Count, K));
        }

        var avgRecall = recalls.Average();
        Assert.True(avgRecall >= 0.973 - 1e-6, $"ADR-006 Recall@5 dropped below 97.3%: got {avgRecall:P2}");
    }

    private static string FindDatasetPath()
    {
        var dir = AppContext.BaseDirectory;
        for (var i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "spikes", "06-cjk-search", "dataset.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = Directory.GetParent(dir)?.FullName ?? dir;
        }

        return @"D:\ai work\闲思\.claude\worktrees\m3-brain\spikes\06-cjk-search\dataset.json";
    }
}
