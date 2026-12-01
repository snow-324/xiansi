using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using Xiansi.Llm;

namespace Xiansi.Core.Memory;

public sealed record DreamCandidate(string TargetLayer, string Content, string Evidence, MemoryProvenance ClaimedProvenance);

public sealed record DreamOutcome(
    bool Triggered,
    int EpisodesProcessed,
    bool TaintedDream,
    string? PreCommitHash,
    string? PostCommitHash,
    int AutoPromotedCount,
    int StagedCount);

/// <summary>
/// 反思与整合引擎（「做梦」，总方案第 7 节、M3 简报第 4 项）：
/// - 未反思情节的重要度累计达到阈值时触发；
/// - 整合前后各做一次 git 提交，可随时按提交哈希回滚；
/// - <b>防洗白污点传播</b>：只要参与本次反思的任何情节是受污染的（或来自外部网页/平台），
///   即便模型在反思里把内容彻底换种说法改写，也一律强制标为受污染，绝不自动升格为核心记忆或经验教训，全部进暂存区等待主人批准；
/// - 整合期间「主人红线区」只读。
/// </summary>
public sealed class DreamEngine
{
    private readonly MemoryStore _memory;
    private readonly CoreMemoryGitStore _coreMemory;
    private readonly LlmRouter? _llm;
    private readonly double _importanceThreshold;

    public DreamEngine(
        MemoryStore memory,
        CoreMemoryGitStore coreMemory,
        LlmRouter? llm = null,
        double importanceThreshold = 15.0)
    {
        _memory = memory;
        _coreMemory = coreMemory;
        _llm = llm;
        _importanceThreshold = importanceThreshold;
    }

    public double ImportanceThreshold => _importanceThreshold;

    public bool ShouldDream() => _memory.UnreflectedImportanceSum() >= _importanceThreshold;

    public async Task<DreamOutcome> RunIfDueAsync(CancellationToken ct = default)
    {
        if (!ShouldDream())
        {
            return new DreamOutcome(false, 0, false, null, null, 0, 0);
        }

        return await RunNowAsync(ct).ConfigureAwait(false);
    }

    public async Task<DreamOutcome> RunNowAsync(CancellationToken ct = default)
    {
        var episodes = _memory.UnreflectedEpisodes();
        if (episodes.Count == 0)
        {
            return new DreamOutcome(false, 0, false, null, null, 0, 0);
        }

        // 整合前先做一次 git 提交，确保任意异常或误整合都能无损回滚
        var preHash = _coreMemory.Commit($"pre-dream: {episodes.Count} episodes");

        // 污点传播核心不变量：只要有一条输入情节受污染或来自外部来源，本次做梦的全部产出都受污染（防借反思改写洗白）
        var dreamTainted = episodes.Any(e => e.Tainted || ProvenancePolicy.IsExternal(e.Provenance));
        var sourceCycleId = episodes[^1].CycleId;

        var candidates = await GenerateCandidatesAsync(episodes, ct).ConfigureAwait(false);

        var promoted = 0;
        var staged = 0;
        foreach (var cand in candidates)
        {
            // 模型不能给自己抬高来源：最高只认 ModelInference；若模型自报更严的外部来源（ExternalWeb/ExternalPlatform）则采纳并强制污点
            var effectiveProv = ProvenancePolicy.ClampModelClaimedProvenance(cand.ClaimedProvenance);
            var effectiveTainted = dreamTainted || ProvenancePolicy.IsExternal(effectiveProv);

            if (string.Equals(cand.TargetLayer, "core_memory", StringComparison.OrdinalIgnoreCase))
            {
                var res = _memory.ProposeCoreMemoryUpdate(cand.Content, cand.Evidence, effectiveProv, effectiveTainted, sourceCycleId);
                if (res.AutoPromoted)
                {
                    promoted++;
                }
                else if (res.StagedId != null)
                {
                    staged++;
                }
            }
            else
            {
                var res = await _memory.ProposeLessonAsync(
                    cand.Content,
                    string.IsNullOrWhiteSpace(cand.Evidence) ? $"dream:{sourceCycleId}" : cand.Evidence,
                    effectiveProv,
                    effectiveTainted,
                    sourceCycleId,
                    importance: 6.5,
                    ct: ct).ConfigureAwait(false);
                if (res.AutoPromoted)
                {
                    promoted++;
                }
                else if (res.StagedId != null)
                {
                    staged++;
                }
            }
        }

        _memory.MarkEpisodesReflected(episodes.Select(e => e.CycleId));
        var postHash = _coreMemory.Commit($"post-dream: promoted={promoted} staged={staged} tainted={dreamTainted}");
        return new DreamOutcome(true, episodes.Count, dreamTainted, preHash, postHash, promoted, staged);
    }

    public void RollbackTo(string commitHash) => _coreMemory.RollbackTo(commitHash);

    private async Task<IReadOnlyList<DreamCandidate>> GenerateCandidatesAsync(IReadOnlyList<MemoryEpisode> episodes, CancellationToken ct)
    {
        if (_llm != null && _llm.IsConfigured(ModelTier.Main))
        {
            var epBlock = string.Join('\n', episodes.Select(e => $"- [{e.CycleId}][source={e.Source}][tainted={e.Tainted}] {e.Summary}"));
            List<ChatMessage> msgs =
            [
                new(ChatRole.System, """
                    你是闲思的记忆反思整合模块。根据最近的情节日志提炼可复用的经验教训或核心记忆建议。
                    不要修改「主人红线区」。只输出 JSON 数组：
                    [{"target_layer":"lesson"|"core_memory","content":"...","evidence":"..."}]
                    """),
                new(ChatRole.User, $"以下为待整合情节：\n{epBlock}\n请输出 JSON 数组。"),
            ];
            var call = await _llm.CompleteAsync(ModelTier.Main, msgs, new ChatOptions { Temperature = 0.2f }, cycleId: "dream", ct: ct).ConfigureAwait(false);
            if (call.Succeeded && call.Response?.Text is { } text)
            {
                var parsed = ParseCandidates(text, episodes[^1].CycleId);
                if (parsed.Count > 0)
                {
                    return parsed;
                }
            }
        }

        // 规则兜底反思：没有配置模型或调用失败时，生成一条确定性的摘要候选
        var combinedSummary = string.Join("；", episodes.TakeLast(3).Select(e => e.Summary));
        var evidence = string.Join(",", episodes.Select(e => e.CycleId));
        return
        [
            new DreamCandidate("lesson", $"周期整合反思：{combinedSummary}", $"episodes:{evidence}", MemoryProvenance.ModelInference),
        ];
    }

    private static List<DreamCandidate> ParseCandidates(string text, string fallbackCycleId)
    {
        var trimmed = text.Trim();
        if (trimmed.StartsWith("```", StringComparison.Ordinal))
        {
            var nl = trimmed.IndexOf('\n');
            var end = trimmed.LastIndexOf("```", StringComparison.Ordinal);
            if (nl >= 0 && end > nl)
            {
                trimmed = trimmed[(nl + 1)..end].Trim();
            }
        }

        var list = new List<DreamCandidate>();
        try
        {
            if (JsonNode.Parse(trimmed) is JsonArray arr)
            {
                foreach (var item in arr.OfType<JsonObject>())
                {
                    var layer = item["target_layer"]?.GetValue<string>() ?? "lesson";
                    var content = item["content"]?.GetValue<string>();
                    if (string.IsNullOrWhiteSpace(content))
                    {
                        continue;
                    }

                    var evidence = item["evidence"]?.GetValue<string>() ?? $"dream:{fallbackCycleId}";
                    var rawProv = item["provenance"]?.GetValue<string>();
                    var claimed = string.IsNullOrWhiteSpace(rawProv)
                        ? MemoryProvenance.ModelInference
                        : ProvenancePolicy.ParseProvenance(rawProv, MemoryProvenance.ExternalWeb);
                    list.Add(new DreamCandidate(layer, content.Trim(), evidence.Trim(), claimed));
                }
            }
        }
        catch (JsonException)
        {
        }

        return list;
    }
}
