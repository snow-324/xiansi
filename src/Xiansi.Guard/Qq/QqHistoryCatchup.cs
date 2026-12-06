using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy.Qq;

namespace Xiansi.Guard.Qq;

public sealed record QqCatchupResult(int ImportedCount, bool HistoryApiSupported);

/// <summary>
/// QQ 离线补读（ADR-048 第 4.6 节）：
/// 每次连接验证通过后，按各会话游标调用 get_friend_msg_history / get_group_msg_history，
/// 补读消息经过与在线消息完全一致的 QqInboundPolicy 校验后入收件箱并标 offline=true；
/// 接口不支持（retcode=1404 或失败提示不支持）时自动降级 history_api_supported=false，不报错退出。
/// </summary>
public sealed class QqHistoryCatchup
{
    private readonly QqConnection _conn;
    private readonly QqInbox _inbox;
    private volatile bool _historyApiSupported = true;

    public QqHistoryCatchup(QqConnection conn, QqInbox inbox)
    {
        _conn = conn;
        _inbox = inbox;
    }

    public bool HistoryApiSupported => _historyApiSupported;

    public async Task<QqCatchupResult> RunCatchupAsync(QqConfigSnapshot cfg, CancellationToken ct = default)
    {
        if (!_historyApiSupported)
        {
            return new QqCatchupResult(0, false);
        }

        var cursors = _inbox.GetCursors();
        var allowedGroups = cfg.AllowedGroupSet;
        var imported = 0;

        // 1. 主人私聊 + 已有游标的私聊会话
        var privateTargets = new HashSet<long>();
        if (cfg.OwnerQq > 0)
        {
            privateTargets.Add(cfg.OwnerQq);
        }

        foreach (var sk in cursors.Keys)
        {
            if (sk.StartsWith("private:", StringComparison.Ordinal)
                && long.TryParse(sk.AsSpan("private:".Length), NumberStyles.Integer, CultureInfo.InvariantCulture, out var uid)
                && uid > 0)
            {
                privateTargets.Add(uid);
            }
        }

        foreach (var uid in privateTargets)
        {
            var sk = "private:" + uid.ToString(CultureInfo.InvariantCulture);
            var req = new JsonObject
            {
                ["user_id"] = uid,
                ["count"] = 50,
            };
            if (cursors.TryGetValue(sk, out var lastId))
            {
                req["message_seq"] = lastId;
            }

            var resp = await _conn.CallActionAsync("get_friend_msg_history", req, ct).ConfigureAwait(false);
            if (IsUnsupportedHistoryResponse(resp))
            {
                _historyApiSupported = false;
                return new QqCatchupResult(imported, false);
            }

            imported += IngestHistoryResponse(resp, cfg, allowedGroups, isGroup: false, groupId: null);
        }

        // 2. 白名单群
        foreach (var gid in allowedGroups)
        {
            var sk = "group:" + gid.ToString(CultureInfo.InvariantCulture);
            var req = new JsonObject
            {
                ["group_id"] = gid,
                ["count"] = 50,
            };
            if (cursors.TryGetValue(sk, out var lastId))
            {
                req["message_seq"] = lastId;
            }

            var resp = await _conn.CallActionAsync("get_group_msg_history", req, ct).ConfigureAwait(false);
            if (IsUnsupportedHistoryResponse(resp))
            {
                _historyApiSupported = false;
                return new QqCatchupResult(imported, false);
            }

            imported += IngestHistoryResponse(resp, cfg, allowedGroups, isGroup: true, groupId: gid);
        }

        return new QqCatchupResult(imported, true);
    }

    private static bool IsUnsupportedHistoryResponse(QqActionResponse resp)
    {
        if (resp.Retcode == 1404)
        {
            return true;
        }

        if (!resp.Ok && !string.IsNullOrWhiteSpace(resp.Wording)
            && (resp.Wording.Contains("not supported", StringComparison.OrdinalIgnoreCase)
                || resp.Wording.Contains("unsupported", StringComparison.OrdinalIgnoreCase)
                || resp.Wording.Contains("不存在", StringComparison.Ordinal)
                || resp.Wording.Contains("不支持", StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }

    private int IngestHistoryResponse(
        QqActionResponse resp,
        QqConfigSnapshot cfg,
        HashSet<long> allowedGroups,
        bool isGroup,
        long? groupId)
    {
        if (!resp.Ok || resp.Data == null)
        {
            return 0;
        }

        JsonElement listEl;
        if (resp.Data.Value.ValueKind == JsonValueKind.Object
            && resp.Data.Value.TryGetProperty("messages", out var msgs)
            && msgs.ValueKind == JsonValueKind.Array)
        {
            listEl = msgs;
        }
        else if (resp.Data.Value.ValueKind == JsonValueKind.Array)
        {
            listEl = resp.Data.Value;
        }
        else
        {
            return 0;
        }

        var count = 0;
        foreach (var item in listEl.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var normalized = JsonNode.Parse(item.GetRawText()) as JsonObject;
            if (normalized == null)
            {
                continue;
            }

            normalized["post_type"] ??= "message";
            normalized["self_id"] ??= cfg.BotQq;
            normalized["message_type"] ??= isGroup ? "group" : "private";
            if (isGroup && groupId.HasValue)
            {
                normalized["group_id"] ??= groupId.Value;
            }

            var bytes = Encoding.UTF8.GetBytes(normalized.ToJsonString());
            var decision = QqInboundPolicy.EvaluateFrame(bytes, cfg.BotQq, cfg.OwnerQq, allowedGroups, _inbox.IsDuplicate);
            if (decision.Kind == QqInboundKind.Message && decision.Message != null)
            {
                if (_inbox.Append(decision.Message, offline: true) != null)
                {
                    count++;
                }
            }
        }

        return count;
    }
}
