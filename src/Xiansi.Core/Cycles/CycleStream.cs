using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;

namespace Xiansi.Core.Cycles;

/// <summary>
/// 周期实时流式事件包（CoreHost → Supervisor → ShellHost → ConsoleBridge → WebView2）。
/// Kind 取值：<c>reasoning</c>、<c>text</c>、<c>tool_start</c>、<c>tool_end</c>、<c>done</c>。
/// </summary>
public sealed record CycleStreamPacket(
    string CycleId,
    long Seq,
    string Kind,
    string? Delta = null,
    string? Tool = null,
    string? ArgsSummary = null,
    bool? Ok = null,
    string? ResultCode = null,
    string? ResultSummary = null,
    string? CardId = null,
    int Turn = 0,
    string? At = null)
{
    public JsonObject ToPayloadJson()
    {
        var obj = new JsonObject
        {
            ["cycle_id"] = CycleId,
            ["seq"] = Seq,
            ["kind"] = Kind,
            ["turn"] = Turn,
        };
        if (Delta != null) obj["delta"] = Delta;
        if (Tool != null) obj["tool"] = Tool;
        if (ArgsSummary != null) obj["args_summary"] = ArgsSummary;
        if (Ok.HasValue) obj["ok"] = Ok.Value;
        if (ResultCode != null) obj["result_code"] = ResultCode;
        if (ResultSummary != null) obj["result_summary"] = ResultSummary;
        if (CardId != null) obj["card_id"] = CardId;
        if (At != null) obj["at"] = At;
        return obj;
    }
}

/// <summary>
/// 流式事件节流与分块器：
/// - 对高频逐 token 的 <c>reasoning</c> / <c>text</c> 增量按时间窗（默认 50ms）与字符上限（256 字符）合并推送，防止 IPC 洪峰；
/// - 单帧严格分块（≤4096 字符），远离 <see cref="Wire.MaxLine"/> 上限；
/// - 遇到类型切换或 <c>tool_start</c> / <c>tool_end</c> / <c>done</c> 时立即先冲刷缓冲，保证严格因果顺序。
/// </summary>
public sealed class CycleStreamThrottler : IDisposable
{
    private const int DefaultCoalesceChars = 256;
    private const int MaxChunkChars = 4096;

    private readonly Action<CycleStreamPacket> _sink;
    private readonly TimeSpan _flushInterval;
    private readonly int _coalesceChars;
    private readonly object _lock = new();
    private readonly Timer _timer;
    private readonly StringBuilder _buffer = new();

    private string? _bufCycleId;
    private string? _bufKind;
    private int _bufTurn;
    private string? _bufAt;
    private long _seq;
    private bool _disposed;

    public CycleStreamThrottler(
        Action<CycleStreamPacket> sink,
        TimeSpan? flushInterval = null,
        int coalesceChars = DefaultCoalesceChars)
    {
        _sink = sink ?? throw new ArgumentNullException(nameof(sink));
        _flushInterval = flushInterval ?? TimeSpan.FromMilliseconds(50);
        _coalesceChars = Math.Clamp(coalesceChars, 16, MaxChunkChars);
        _timer = new Timer(_ => Flush(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public void Push(CycleStreamPacket packet)
    {
        List<CycleStreamPacket>? toEmit = null;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            if (packet.Kind is "reasoning" or "text")
            {
                if (string.IsNullOrEmpty(packet.Delta))
                {
                    return;
                }

                // 若当前缓冲属于不同周期/类型/轮次，先冲刷旧缓冲
                if (_buffer.Length > 0 && (_bufCycleId != packet.CycleId || _bufKind != packet.Kind || _bufTurn != packet.Turn))
                {
                    toEmit = DrainBufferLocked();
                }

                if (_buffer.Length == 0)
                {
                    _bufCycleId = packet.CycleId;
                    _bufKind = packet.Kind;
                    _bufTurn = packet.Turn;
                    _bufAt = packet.At;
                }

                _buffer.Append(packet.Delta);
                if (_buffer.Length >= _coalesceChars)
                {
                    var drained = DrainBufferLocked();
                    if (toEmit == null)
                    {
                        toEmit = drained;
                    }
                    else
                    {
                        toEmit.AddRange(drained);
                    }
                }
                else
                {
                    _timer.Change(_flushInterval, Timeout.InfiniteTimeSpan);
                }
            }
            else
            {
                toEmit = DrainBufferLocked();
                var seq = Interlocked.Increment(ref _seq);
                toEmit.Add(packet with { Seq = seq });
            }
        }

        EmitBatch(toEmit);
    }

    public void Flush()
    {
        List<CycleStreamPacket>? toEmit;
        lock (_lock)
        {
            if (_disposed || _buffer.Length == 0)
            {
                return;
            }

            toEmit = DrainBufferLocked();
        }

        EmitBatch(toEmit);
    }

    private List<CycleStreamPacket> DrainBufferLocked()
    {
        _timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        var list = new List<CycleStreamPacket>();
        if (_buffer.Length == 0 || _bufCycleId == null || _bufKind == null)
        {
            _buffer.Clear();
            return list;
        }

        var full = _buffer.ToString();
        _buffer.Clear();
        var cycleId = _bufCycleId;
        var kind = _bufKind;
        var turn = _bufTurn;
        var at = _bufAt;
        _bufCycleId = null;
        _bufKind = null;
        _bufAt = null;

        for (var offset = 0; offset < full.Length; offset += MaxChunkChars)
        {
            var len = Math.Min(MaxChunkChars, full.Length - offset);
            var slice = full.Substring(offset, len);
            var seq = Interlocked.Increment(ref _seq);
            list.Add(new CycleStreamPacket(cycleId, seq, kind, Delta: slice, Turn: turn, At: at));
        }

        return list;
    }

    private void EmitBatch(List<CycleStreamPacket>? batch)
    {
        if (batch == null || batch.Count == 0)
        {
            return;
        }

        foreach (var pkt in batch)
        {
            _sink(pkt);
        }
    }

    public void Dispose()
    {
        List<CycleStreamPacket>? remaining;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            remaining = DrainBufferLocked();
            _disposed = true;
            _timer.Dispose();
        }

        EmitBatch(remaining);
    }
}

/// <summary>工具调用人话摘要器：避免在实时推送表面倾倒完整原始 JSON。</summary>
public static class ToolHumanizer
{
    public static string DescribeToolStart(string toolName, JsonObject? argsObj)
    {
        var target = ExtractShortTarget(argsObj);
        return toolName switch
        {
            "guard_status" => "检查安全状态",
            "card_status" => string.IsNullOrEmpty(target) ? "检查待确认卡片" : $"检查卡片 {target}",
            "read_text" => string.IsNullOrEmpty(target) ? "读取文件" : $"读取 {target}",
            "list_dir" => string.IsNullOrEmpty(target) ? "列出目录" : $"列出 {target}",
            "stat" => string.IsNullOrEmpty(target) ? "查看文件信息" : $"查看 {target} 信息",
            "write_text" => string.IsNullOrEmpty(target) ? "写入文件" : $"写入 {target}",
            "create_new_file" => string.IsNullOrEmpty(target) ? "新建文件" : $"新建 {target}",
            "create_dir" => string.IsNullOrEmpty(target) ? "新建目录" : $"新建目录 {target}",
            "move" => string.IsNullOrEmpty(target) ? "移动文件" : $"移动 {target}",
            "request_delete_file" => string.IsNullOrEmpty(target) ? "申请删除文件" : $"申请删除 {target}",
            "run_sandbox" => "执行沙箱命令",
            "run_command" => "执行宿主机命令",
            "browser_navigate" => string.IsNullOrEmpty(target) ? "打开网页" : $"访问 {target}",
            "browser_extract" => "提取网页内容",
            "browser_screenshot" => "截取网页画面",
            "browser_close" => "关闭浏览器",
            "vd_launch" => "启动虚拟桌面程序",
            "vd_snapshot" => "获取虚拟桌面画面",
            "vd_uia_tree" => "读取界面控件树",
            "vd_uia_action" => "执行界面控件操作",
            "vd_close" => "关闭虚拟桌面",
            "skill_load" => string.IsNullOrEmpty(target) ? "加载技能" : $"加载技能 {target}",
            "skill_propose" => string.IsNullOrEmpty(target) ? "提议新技能" : $"提议技能 {target}",
            "deliverable_propose" => string.IsNullOrEmpty(target) ? "提交成果交付" : $"提交成果 {target}",
            "bili_status" or "bili.status" => "检查 B 站状态",
            "bili_get_video" or "bili.get_video" => string.IsNullOrEmpty(target) ? "查看 B 站视频" : $"查看视频 {target}",
            "bili_read_feed" or "bili.read_feed" => "读取 B 站动态流",
            _ => $"调用 {toolName}",
        };
    }

    public static (string ResultCode, string? CardId, string ShortSummary) SummarizeToolResult(bool ok, string rawSummary)
    {
        var code = ok ? "ok" : "error";
        string? cardId = null;
        if (!string.IsNullOrWhiteSpace(rawSummary) && rawSummary.TrimStart().StartsWith('{'))
        {
            try
            {
                if (JsonNode.Parse(rawSummary) is JsonObject parsed)
                {
                    if (parsed["code"] is JsonValue cv && cv.TryGetValue<string>(out var c) && !string.IsNullOrWhiteSpace(c))
                    {
                        code = c;
                    }

                    if (parsed["card_id"] is JsonValue cidv && cidv.TryGetValue<string>(out var cid) && !string.IsNullOrWhiteSpace(cid))
                    {
                        cardId = cid;
                    }
                }
            }
            catch (JsonException)
            {
            }
        }

        var trimmed = rawSummary.Length <= 200 ? rawSummary : rawSummary[..200] + "…";
        return (code, cardId, trimmed);
    }

    private static string ExtractShortTarget(JsonObject? argsObj)
    {
        if (argsObj == null || argsObj.Count == 0)
        {
            return string.Empty;
        }

        var pathKeys = new[] { "path", "source", "destination", "working_dir" };
        foreach (var k in pathKeys)
        {
            if (argsObj[k] is JsonValue v && v.TryGetValue<string>(out var raw) && !string.IsNullOrWhiteSpace(raw))
            {
                var trimmed = raw.Trim().TrimEnd('\\', '/');
                var sep = trimmed.LastIndexOfAny(['\\', '/']);
                var name = sep >= 0 && sep < trimmed.Length - 1 ? trimmed[(sep + 1)..] : trimmed;
                return name.Length <= 40 ? name : name[..40] + "…";
            }
        }

        var otherKeys = new[] { "name", "title", "card_id", "bvid", "url" };
        foreach (var k in otherKeys)
        {
            if (argsObj[k] is JsonValue v && v.TryGetValue<string>(out var raw) && !string.IsNullOrWhiteSpace(raw))
            {
                var s = raw.Trim();
                return s.Length <= 40 ? s : s[..40] + "…";
            }
        }

        return string.Empty;
    }
}
