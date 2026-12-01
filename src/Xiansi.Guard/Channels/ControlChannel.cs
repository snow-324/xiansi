using System.Text.Json;
using Xiansi.Common.Protocol;
using Xiansi.Guard.Engine;

namespace Xiansi.Guard.Channels;

/// <summary>一条已通过格式校验的控制消息。</summary>
public sealed record ControlMessage(long Seq, string Op, PeerRole? Role, int? Pid, string? Token);

/// <summary>
/// 控制消息的严格解析（ADR-021）。一行一条 JSON 对象，最长 <see cref="ControlChannel.MaxLine"/> 字节：
/// <code>
/// {"v":1,"seq":1,"op":"register","role":"brain|shell","pid":1234,"token":"（32-128 位十六进制）"}
/// {"v":1,"seq":2,"op":"unregister","role":"brain|shell"}
/// {"v":1,"seq":3,"op":"ping"}
/// </code>
/// 不允许其他字段、重复字段；字段类型必须精确；格式不对一律拒绝（并写审计），不尝试修复。
/// </summary>
public static class ControlParser
{
    private static readonly HashSet<string> Allowed = new(StringComparer.Ordinal) { "v", "seq", "op", "role", "pid", "token" };

    public static (ControlMessage? Msg, string? Error) Parse(string line)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 4 });
        }
        catch (JsonException)
        {
            return (null, "not_json");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return (null, "not_object");
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            JsonElement v = default, seq = default, op = default, role = default, pid = default, token = default;
            foreach (var p in root.EnumerateObject())
            {
                if (!Allowed.Contains(p.Name))
                {
                    return (null, "unexpected_field");
                }

                if (!seen.Add(p.Name))
                {
                    return (null, "duplicate_field");
                }

                switch (p.Name)
                {
                    case "v": v = p.Value; break;
                    case "seq": seq = p.Value; break;
                    case "op": op = p.Value; break;
                    case "role": role = p.Value; break;
                    case "pid": pid = p.Value; break;
                    default: token = p.Value; break;
                }
            }

            if (!seen.Contains("v") || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out var ver) || ver != 1)
            {
                return (null, "bad_version");
            }

            if (!seen.Contains("seq") || seq.ValueKind != JsonValueKind.Number || !seq.TryGetInt64(out var s) || s < 0)
            {
                return (null, "bad_seq");
            }

            if (!seen.Contains("op") || op.ValueKind != JsonValueKind.String)
            {
                return (null, "bad_op");
            }

            var opName = op.GetString()!;
            switch (opName)
            {
                case "ping":
                    return seen.Count == 3 ? (new ControlMessage(s, opName, null, null, null), null) : (null, "unexpected_field");
                case "unregister":
                    if (seen.Count != 4 || !seen.Contains("role"))
                    {
                        return (null, "bad_fields");
                    }

                    return ParseRole(role) is { } r1 ? (new ControlMessage(s, opName, r1, null, null), null) : (null, "bad_role");
                case "register":
                    if (seen.Count != 6 || !seen.Contains("role") || !seen.Contains("pid") || !seen.Contains("token"))
                    {
                        return (null, "bad_fields");
                    }

                    if (ParseRole(role) is not { } r2)
                    {
                        return (null, "bad_role");
                    }

                    if (pid.ValueKind != JsonValueKind.Number || !pid.TryGetInt32(out var pidValue) || pidValue <= 4)
                    {
                        return (null, "bad_pid");
                    }

                    if (token.ValueKind != JsonValueKind.String || !IsHexToken(token.GetString()!))
                    {
                        return (null, "bad_token");
                    }

                    return (new ControlMessage(s, opName, r2, pidValue, token.GetString()), null);
                default:
                    return (null, "unknown_op");
            }
        }
    }

    private static PeerRole? ParseRole(JsonElement e) => e.ValueKind == JsonValueKind.String
        ? e.GetString() switch { "brain" => PeerRole.Brain, "shell" => PeerRole.Shell, _ => null }
        : null;

    /// <summary>令牌：32–128 位十六进制字符（Supervisor 用 32 字节随机数生成，64 位十六进制）。</summary>
    internal static bool IsHexToken(string s) => s.Length is >= 32 and <= 128 && s.All(Uri.IsHexDigit);
}

/// <summary>
/// 控制通道（ADR-021）：Guard 标准输入第一行之后的每一行。标准输入是继承的匿名管道，只有 Supervisor 持有写端，别的进程写不进去；
/// 命名管道上没有任何控制方法（审批管道的方法清单里也没有）。每次登记（含拒绝）都写入 Guard 的审计，
/// 并在标准输出上回一行确认：<c>{"ctl_ack":seq,"ok":true,"code":"registered"}</c>。
/// </summary>
public sealed class ControlChannel
{
    public const int MaxLine = 4096;

    private readonly GuardChannels _channels;
    private readonly GuardEngine _engine;
    private readonly TextWriter _ack;
    private long _lastSeq = -1;

    public ControlChannel(GuardChannels channels, GuardEngine engine, TextWriter ack)
    {
        _channels = channels;
        _engine = engine;
        _ack = ack;
    }

    /// <summary>读到标准输入关闭为止（Supervisor 消失）。</summary>
    public async Task RunAsync(BoundedLineReader reader, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var r = await reader.ReadAsync(ct).ConfigureAwait(false);
            switch (r.Kind)
            {
                case LineKind.Eof:
                    return;
                case LineKind.TooLong:
                    Reject(null, "line_too_long", $"{r.DiscardedBytes} bytes");
                    break;
                default:
                    HandleLine(r.Text);
                    break;
            }
        }
    }

    public ControlResult HandleLine(string line)
    {
        var (msg, error) = ControlParser.Parse(line);
        if (msg == null)
        {
            return Reject(null, error!, null);
        }

        if (msg.Seq <= _lastSeq)
        {
            return Reject(msg.Seq, "seq_not_increasing", null);
        }

        _lastSeq = msg.Seq;
        ControlResult result;
        switch (msg.Op)
        {
            case "register":
                result = _channels.RegisterPeer(msg.Role!.Value, msg.Pid!.Value, System.Text.Encoding.UTF8.GetBytes(msg.Token!));
                _engine.RecordChannelEvent("control", msg.Pid.Value, null, result.Ok,
                    result.Ok ? $"registered:{msg.Role} old_pid={result.OldPid?.ToString() ?? "-"} dropped={result.Dropped}" : $"rejected:{result.Code}:{msg.Role}");
                break;
            case "unregister":
                result = _channels.UnregisterPeer(msg.Role!.Value);
                _engine.RecordChannelEvent("control", result.OldPid ?? 0, null, true, $"unregistered:{msg.Role} dropped={result.Dropped}");
                break;
            default:
                result = new ControlResult(true, "pong");
                break;
        }

        Ack(msg.Seq, result);
        return result;
    }

    private ControlResult Reject(long? seq, string code, string? detail)
    {
        var result = new ControlResult(false, code);
        _engine.RecordChannelEvent("control", 0, null, false, "rejected:" + code + (detail == null ? string.Empty : " " + detail));
        Ack(seq, result);
        return result;
    }

    private void Ack(long? seq, ControlResult r)
    {
        var line = JsonSerializer.Serialize(new { ctl_ack = seq, ok = r.Ok, code = r.Code, dropped = r.Dropped });
        lock (_ack)
        {
            _ack.WriteLine(line);
            _ack.Flush();
        }
    }
}
