using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Common.Pipes;

namespace Xiansi.Confirm;

public sealed record ConfirmActionSummary(
    string ActionId,
    string Action,
    string Summary,
    string? ConfigHash,
    string? ExpiresAt,
    string Status);

public sealed record ConfirmOutcome(bool Confirmed, string Code, string? Message = null);

/// <summary>
/// 独立提权确认客户端（ADR-036 第 5 节、S9 实证）：
/// 1. 仅接收 <c>actionId</c>，绝不从命令行或调用方接收动作摘要；
/// 2. 连管道前先经 <see cref="PipeOwnerVerifier"/> 核对管道 Owner SID（不匹配立即断开、零字节外泄）；
/// 3. 从 Guard 拉取权威摘要展示给用户，用户明确确认后才回传 <c>confirm.submit</c>。
/// </summary>
public sealed class ConfirmClient
{
    private const int MaxFrame = 256 * 1024;
    private readonly string _pipeName;
    private readonly string? _expectedOwnerSid;
    private readonly int? _expectedServerPid;

    public ConfirmClient(string pipeName, string? expectedOwnerSid, int? expectedServerPid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        _pipeName = pipeName;
        _expectedOwnerSid = expectedOwnerSid;
        _expectedServerPid = expectedServerPid;
    }

    public async Task<(ConfirmActionSummary? Action, string? Error)> FetchActionAsync(string actionId, TimeSpan timeout, CancellationToken ct)
    {
        var resp = await CallOnceAsync("confirm.get_action", new JsonObject { ["action_id"] = actionId }, timeout, ct).ConfigureAwait(false);
        if (resp["ok"]?.GetValue<bool>() != true)
        {
            return (null, resp["code"]?.GetValue<string>() ?? "fetch_failed");
        }

        return (new ConfirmActionSummary(
            ActionId: resp["action_id"]?.GetValue<string>() ?? actionId,
            Action: resp["action"]?.GetValue<string>() ?? "unknown",
            Summary: resp["summary"]?.GetValue<string>() ?? "",
            ConfigHash: resp["config_hash"]?.GetValue<string>(),
            ExpiresAt: resp["expires_at"]?.GetValue<string>(),
            Status: resp["status"]?.GetValue<string>() ?? "pending"), null);
    }

    public async Task<ConfirmOutcome> SubmitConfirmAsync(string actionId, TimeSpan timeout, CancellationToken ct)
    {
        var resp = await CallOnceAsync("confirm.submit", new JsonObject { ["action_id"] = actionId }, timeout, ct).ConfigureAwait(false);
        var ok = resp["ok"]?.GetValue<bool>() == true && resp["confirmed"]?.GetValue<bool>() == true;
        return new ConfirmOutcome(
            Confirmed: ok,
            Code: ok ? "confirmed" : (resp["code"]?.GetValue<string>() ?? "rejected"),
            Message: resp["message"]?.GetValue<string>());
    }

    public async Task<int> RunInteractiveAsync(string actionId, TextReader input, TextWriter output, CancellationToken ct)
    {
        var (action, fetchErr) = await FetchActionAsync(actionId, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (action == null)
        {
            await output.WriteLineAsync($"[Xiansi.Confirm] 获取待确认动作失败：{fetchErr}").ConfigureAwait(false);
            return 3;
        }

        await output.WriteLineAsync("============================================================").ConfigureAwait(false);
        await output.WriteLineAsync("  闲思（Xiansi）高敏操作提权确认").ConfigureAwait(false);
        await output.WriteLineAsync("============================================================").ConfigureAwait(false);
        await output.WriteLineAsync($"  动作编号 : {action.ActionId}").ConfigureAwait(false);
        await output.WriteLineAsync($"  操作类型 : {action.Action}").ConfigureAwait(false);
        await output.WriteLineAsync($"  动作摘要 : {action.Summary}").ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(action.ConfigHash))
        {
            await output.WriteLineAsync($"  配置指纹 : {action.ConfigHash}").ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(action.ExpiresAt))
        {
            await output.WriteLineAsync($"  过期时间 : {action.ExpiresAt}").ConfigureAwait(false);
        }

        await output.WriteLineAsync("============================================================").ConfigureAwait(false);
        await output.WriteAsync("请核对以上由 Guard 服务端返回的摘要。输入 y 并回车确认，其他输入取消：").ConfigureAwait(false);

        var line = await input.ReadLineAsync(ct).ConfigureAwait(false);
        if (!string.Equals(line?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
        {
            await output.WriteLineAsync("[Xiansi.Confirm] 已取消，未提交确认。").ConfigureAwait(false);
            return 1;
        }

        var submit = await SubmitConfirmAsync(actionId, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (submit.Confirmed)
        {
            await output.WriteLineAsync("[Xiansi.Confirm] 已确认并由 Guard 验证通过。").ConfigureAwait(false);
            return 0;
        }

        await output.WriteLineAsync($"[Xiansi.Confirm] Guard 拒绝确认：{submit.Code} {submit.Message}").ConfigureAwait(false);
        return 4;
    }

    private async Task<JsonObject> CallOnceAsync(string method, JsonObject args, TimeSpan timeout, CancellationToken ct)
    {
        await using var pipe = await PipeOwnerVerifier.ConnectVerifiedStreamAsync(
            _pipeName,
            _expectedOwnerSid,
            _expectedServerPid,
            timeout,
            ct).ConfigureAwait(false);

        var req = new JsonObject
        {
            ["id"] = 1,
            ["method"] = method,
            ["params"] = args,
        };
        var body = Encoding.UTF8.GetBytes(req.ToJsonString());
        var len = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len, body.Length);
        await pipe.WriteAsync(len, ct).ConfigureAwait(false);
        await pipe.WriteAsync(body, ct).ConfigureAwait(false);
        await pipe.FlushAsync(ct).ConfigureAwait(false);

        await ReadExactlyAsync(pipe, len, ct).ConfigureAwait(false);
        var respLen = BinaryPrimitives.ReadInt32LittleEndian(len);
        if (respLen <= 0 || respLen > MaxFrame)
        {
            throw new IOException("bad confirm frame length");
        }

        var buf = new byte[respLen];
        await ReadExactlyAsync(pipe, buf, ct).ConfigureAwait(false);
        var reply = JsonNode.Parse(buf) as JsonObject ?? throw new IOException("invalid confirm reply");
        return reply["result"] as JsonObject ?? throw new IOException("confirm reply missing result");
    }

    private static async Task ReadExactlyAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        var read = 0;
        while (read < buf.Length)
        {
            var n = await s.ReadAsync(buf.AsMemory(read), ct).ConfigureAwait(false);
            if (n == 0)
            {
                throw new IOException("confirm pipe closed");
            }

            read += n;
        }
    }
}
