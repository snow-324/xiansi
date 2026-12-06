using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Xiansi.Common.Protocol;

/// <summary>
/// Supervisor 与 Core / Shell 之间的线路协议（ADR-020）：每行一个 JSON 对象，字段 <c>t</c> 是消息类型。
/// Supervisor → 子进程走子进程的标准输入（继承的匿名管道，别的进程写不进去）；
/// 子进程 → Supervisor 走子进程的标准输出。令牌只经这两条管道，不落盘。
/// </summary>
public static class Wire
{
    public const int MaxLine = 1024 * 1024;

    // Supervisor → Core / Shell
    public const string Hello = "hello";
    public const string GuardReady = "guard_ready";
    public const string GuardDown = "guard_down";
    public const string Status = "status";
    public const string UserCommand = "user_command";
    public const string EmergencyStop = "emergency_stop";
    public const string Resume = "resume";
    public const string SetMode = "set_mode";
    public const string Notice = "notice";
    public const string Shutdown = "shutdown";

    // Core / Shell ↔ Supervisor（控制台桥接请求/响应与日志推送）
    public const string CoreRequest = "core_request";
    public const string CoreResponse = "core_response";
    public const string JournalAppended = "journal_appended";
    public const string CycleStream = "cycle_stream";

    // Core / Shell → Supervisor
    public const string CoreStatus = "core_status";
    public const string Quit = "quit";
    public const string LeaveSafeMode = "leave_safe_mode";

    public static string Line(string type, params (string Key, object? Value)[] props)
    {
        var o = new JsonObject { ["t"] = type };
        foreach (var (k, v) in props)
        {
            o[k] = v switch
            {
                null => null,
                JsonNode n => n.DeepClone(),
                string s => s,
                bool b => b,
                int i => i,
                long l => l,
                double d => d,
                decimal m => m,
                _ => JsonSerializer.SerializeToNode(v),
            };
        }

        return o.ToJsonString(RelaxedJsonOptions);
    }

    public static readonly JsonSerializerOptions RelaxedJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>解析一行；不是 JSON 对象或没有字符串类型 <c>t</c> 时返回 null。</summary>
    public static JsonObject? TryParse(string line)
    {
        try
        {
            return JsonNode.Parse(line) is JsonObject o && o["t"] is JsonValue v && v.TryGetValue<string>(out _) ? o : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static string? Type(JsonObject o) => o["t"]?.GetValue<string>();
}
