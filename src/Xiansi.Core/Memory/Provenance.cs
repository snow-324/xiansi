using System.Text.Json;
using System.Text.Json.Nodes;

namespace Xiansi.Core.Memory;

/// <summary>
/// 记忆来源五类标记（总方案第 7 节）：
/// 用户说的、本机观测、外部网页、外部平台、模型推断。
/// </summary>
public enum MemoryProvenance
{
    UserSaid = 0,
    LocalObservation = 1,
    ExternalWeb = 2,
    ExternalPlatform = 3,
    ModelInference = 4,
}

public static class ProvenancePolicy
{
    /// <summary>外部网页与外部平台均属外部不可信来源。</summary>
    public static bool IsExternal(MemoryProvenance provenance) =>
        provenance is MemoryProvenance.ExternalWeb or MemoryProvenance.ExternalPlatform;

    /// <summary>外部来源或受污染内容绝不能自动升格为核心记忆或经验教训（必须先暂存待主人批准）。</summary>
    public static bool CanAutoPromote(MemoryProvenance provenance, bool tainted) =>
        !tainted && !IsExternal(provenance);

    /// <summary>
    /// 不可信程度排序（数值越大越不可信）：
    /// UserSaid(0) &lt; LocalObservation(1) &lt; ModelInference(2) &lt; ExternalPlatform(3) &lt; ExternalWeb(4)。
    /// </summary>
    public static int UntrustRank(MemoryProvenance provenance) => provenance switch
    {
        MemoryProvenance.UserSaid => 0,
        MemoryProvenance.LocalObservation => 1,
        MemoryProvenance.ModelInference => 2,
        MemoryProvenance.ExternalPlatform => 3,
        MemoryProvenance.ExternalWeb => 4,
        _ => 4,
    };

    /// <summary>单调降级合并：只取更不可信的一方，绝不允许反向洗白或抬高可信等级。</summary>
    public static MemoryProvenance MostUntrusted(MemoryProvenance a, MemoryProvenance b) =>
        UntrustRank(b) > UntrustRank(a) ? b : a;

    /// <summary>
    /// 模型自报来源钳制（ADR-031）：
    /// 模型产出最高只认 <see cref="MemoryProvenance.ModelInference"/>；
    /// 若模型自报更严的外部来源（ExternalWeb / ExternalPlatform），予以采纳；
    /// 绝不接受模型自称 UserSaid 或 LocalObservation。
    /// </summary>
    public static MemoryProvenance ClampModelClaimedProvenance(MemoryProvenance claimed) =>
        IsExternal(claimed) ? claimed : MemoryProvenance.ModelInference;

    /// <summary>
    /// 解析来源字符串；当 <paramref name="raw"/> 非空但不可识别时，默认采用失败即关闭的 <paramref name="unknownFallback"/>（默认 ExternalWeb）。
    /// </summary>
    public static MemoryProvenance ParseProvenance(string? raw, MemoryProvenance unknownFallback = MemoryProvenance.ExternalWeb)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return unknownFallback;
        }

        return raw.Trim().ToLowerInvariant() switch
        {
            "user" or "usersaid" or "user_said" => MemoryProvenance.UserSaid,
            "local" or "file" or "localobservation" or "local_observation" => MemoryProvenance.LocalObservation,
            "web" or "external_web" or "externalweb" or "browser" => MemoryProvenance.ExternalWeb,
            "platform" or "external_platform" or "externalplatform" or "qq" or "bilibili" => MemoryProvenance.ExternalPlatform,
            "model" or "inference" or "modelinference" or "model_inference" => MemoryProvenance.ModelInference,
            _ => Enum.TryParse<MemoryProvenance>(raw, ignoreCase: true, out var parsed) ? parsed : unknownFallback,
        };
    }
}

/// <summary>
/// 显式「工具 → 来源」登记表（失败即关闭，ADR-031）：
/// <ul>
/// <li>Guard 现有工具与 Core 自带 <c>set_alarm</c> 逐个显式登记；</li>
/// <li>不再按工具名子串猜测来源；</li>
/// <li><b>任何不在登记表里的工具，一律按 <see cref="MemoryProvenance.ExternalWeb"/> 处理，并把整个周期标为受污染。</b></li>
/// </ul>
/// </summary>
public sealed class ToolProvenanceRegistry
{
    private readonly Dictionary<string, MemoryProvenance> _map = new(StringComparer.Ordinal);

    private ToolProvenanceRegistry()
    {
    }

    public static ToolProvenanceRegistry CreateDefault()
    {
        var r = new ToolProvenanceRegistry();
        // Guard 已登记的本机工具（逐个显式登记）
        r.Register("guard_status", MemoryProvenance.LocalObservation);
        r.Register("list_dir", MemoryProvenance.LocalObservation);
        r.Register("stat", MemoryProvenance.LocalObservation);
        r.Register("read_text", MemoryProvenance.LocalObservation);
        r.Register("create_new_file", MemoryProvenance.LocalObservation);
        r.Register("create_dir", MemoryProvenance.LocalObservation);
        r.Register("write_text", MemoryProvenance.LocalObservation);
        r.Register("move", MemoryProvenance.LocalObservation);
        r.Register("request_delete_file", MemoryProvenance.LocalObservation);
        r.Register("card_status", MemoryProvenance.LocalObservation);
        // 第 54 条（M7-3）：run_command 输出一律按外部不可信来源处理，不设纯本机例外
        r.Register("run_command", MemoryProvenance.ExternalWeb);
        // Core 自己的内置工具（定闹钟、技能按需加载/提议、成果交付提议）
        r.Register("set_alarm", MemoryProvenance.LocalObservation);
        // M6-2：skill_load 仅允许加载已激活技能，不错误标污；受污染周期仍由单调棘轮保持受污染
        r.Register("skill_load", MemoryProvenance.LocalObservation);
        r.Register("skill_propose", MemoryProvenance.ModelInference);
        r.Register("deliverable_propose", MemoryProvenance.LocalObservation);
        // M9 Phase 1：B 站渠道工具（只读拉取的视频简介、评论、动态及所有平台交互均按外部平台标污）
        r.Register("bili_status", MemoryProvenance.LocalObservation);
        r.Register("bili_get_video", MemoryProvenance.ExternalPlatform);
        r.Register("bili_read_feed", MemoryProvenance.ExternalPlatform);
        r.Register("bili_like", MemoryProvenance.ExternalPlatform);
        r.Register("bili_follow", MemoryProvenance.ExternalPlatform);
        r.Register("bili_post_comment", MemoryProvenance.ExternalPlatform);
        r.Register("bili_post_dynamic", MemoryProvenance.ExternalPlatform);
        r.Register("bili_prepare_video_draft", MemoryProvenance.ExternalPlatform);
        r.Register("bili_publish_video", MemoryProvenance.ExternalPlatform);
        // M9 Phase 2：QQ 渠道工具（只读消息与发送按外部平台标污，开关属本机状态）
        r.Register("qq_recent_messages", MemoryProvenance.ExternalPlatform);
        r.Register("qq_send_private", MemoryProvenance.ExternalPlatform);
        r.Register("qq_send_group", MemoryProvenance.ExternalPlatform);
        r.Register("qq_toggle", MemoryProvenance.LocalObservation);
        return r;
    }

    public ToolProvenanceRegistry Register(string toolName, MemoryProvenance provenance)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            throw new ArgumentException("Tool name cannot be empty", nameof(toolName));
        }

        _map[toolName] = provenance;
        return this;
    }

    public bool IsRegistered(string toolName) => _map.ContainsKey(toolName);

    /// <summary>查询工具的基准来源；未登记的工具一律按 ExternalWeb（失败即关闭）。</summary>
    public MemoryProvenance Resolve(string toolName) =>
        _map.TryGetValue(toolName, out var prov) ? prov : MemoryProvenance.ExternalWeb;
}

public sealed record TaintSourceEvent(string ToolName, MemoryProvenance Provenance, string? Detail);

/// <summary>
/// 周期级污点传播跟踪器（总方案第 7 节、防借反思洗白、ADR-031）：
/// <ul>
/// <li>工具基准来源严格查 <see cref="ToolProvenanceRegistry"/>，未登记工具一律视为 <see cref="MemoryProvenance.ExternalWeb"/> 并污染周期；</li>
/// <li>工具返回体里的来源字段只能把来源往更不可信的方向单调降级（或标受污染），绝不能把外部工具洗成本机观测或用户说的，也不能清掉污点；</li>
/// <li>一旦周期受污染，单调棘轮不可清除，该周期产出的所有推断、事实、总结、反思均自动标为受污染。</li>
/// </ul>
/// </summary>
public sealed class CycleTaintTracker
{
    private readonly ToolProvenanceRegistry _registry;
    private readonly List<TaintSourceEvent> _sources = [];
    private bool _tainted;

    public CycleTaintTracker(ToolProvenanceRegistry? registry = null) =>
        _registry = registry ?? ToolProvenanceRegistry.CreateDefault();

    public bool IsTainted => _tainted;

    public IReadOnlyList<TaintSourceEvent> TaintSources => _sources;

    /// <summary>观察一次工具调用结果，结合显式登记表与结果字段做单调降级判定。</summary>
    public MemoryProvenance ObserveToolResult(string toolName, string resultJson)
    {
        var registered = _registry.IsRegistered(toolName);
        var provenance = _registry.Resolve(toolName);
        var explicitTainted = !registered;
        string? detail = registered ? null : "unregistered_tool";

        try
        {
            if (JsonNode.Parse(resultJson) is JsonObject root)
            {
                InspectProvenanceObject(root["provenance"] as JsonObject, ref provenance, ref explicitTainted, ref detail);

                if (root["tainted"] is JsonValue rtv && rtv.TryGetValue<bool>(out var rtb) && rtb)
                {
                    explicitTainted = true;
                }

                // 越权卡片执行后的嵌套 result 也检查来源（同样只能单调降级）
                if (root["result"] is JsonObject nested)
                {
                    InspectProvenanceObject(nested["provenance"] as JsonObject, ref provenance, ref explicitTainted, ref detail);
                    if (nested["tainted"] is JsonValue ntv && ntv.TryGetValue<bool>(out var ntb) && ntb)
                    {
                        explicitTainted = true;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // 非 JSON 结果：保留登记表基准来源（未登记已标为 ExternalWeb + tainted）
        }

        if (explicitTainted || ProvenancePolicy.IsExternal(provenance))
        {
            MarkTainted(toolName, ProvenancePolicy.IsExternal(provenance) ? provenance : MemoryProvenance.ExternalWeb, detail);
        }

        return provenance;
    }

    public void MarkTainted(string toolName, MemoryProvenance provenance, string? detail = null)
    {
        _tainted = true;
        _sources.Add(new TaintSourceEvent(toolName, provenance, detail));
    }

    private static void InspectProvenanceObject(JsonObject? prov, ref MemoryProvenance current, ref bool explicitTainted, ref string? detail)
    {
        if (prov == null)
        {
            return;
        }

        if (prov["source"]?.GetValue<string>() is { } src && !string.IsNullOrWhiteSpace(src))
        {
            // 不可识别的 source 字符串按 ExternalWeb（失败即关闭）；已知字符串也只能往更不可信的方向单调降级
            var reported = ProvenancePolicy.ParseProvenance(src, MemoryProvenance.ExternalWeb);
            current = ProvenancePolicy.MostUntrusted(current, reported);
        }

        if (prov["tainted"] is JsonValue tv && tv.TryGetValue<bool>(out var tb) && tb)
        {
            explicitTainted = true;
        }

        detail ??= prov["url"]?.GetValue<string>() ?? prov["path"]?.GetValue<string>() ?? prov["platform"]?.GetValue<string>();
    }
}
