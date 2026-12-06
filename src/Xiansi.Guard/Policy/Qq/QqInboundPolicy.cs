using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Xiansi.Guard.Policy.Qq;

public enum QqInboundKind
{
    Drop = 0,
    Heartbeat = 1,
    Notice = 2,
    FriendRequest = 3,
    Message = 4,
    OfflineSignal = 5,
}

public sealed record QqMessageSegment(string Type, string Text, string? TargetId = null);

public sealed record QqInboundMessage(
    string MessageId,
    string SessionKey,
    bool IsGroup,
    long? GroupId,
    long SenderId,
    string SenderName,
    string Trust,
    bool Tainted,
    bool Wake,
    IReadOnlyList<QqMessageSegment> Segments,
    string PlainText,
    long TimestampSeconds);

public sealed record QqInboundFriendRequest(
    long UserId,
    string Nickname,
    string Comment,
    string Flag);

public sealed record QqInboundDecision(
    QqInboundKind Kind,
    string Code,
    QqInboundMessage? Message = null,
    QqInboundFriendRequest? FriendRequest = null,
    string? NoticeType = null);

public sealed record QqUrlValidationResult(bool Allowed, string Code);

/// <summary>
/// QQ OneBot 11 入站纯策略层（ADR-048 第 3、4 节，纳入 Xiansi.Guard.Policy 100% 行与分支覆盖门禁）。
/// </summary>
public static class QqInboundPolicy
{
    public const int MaxFrameBytes = 256 * 1024;
    public const int MaxReconnectAttempts = 10;
    public const string UnsupportedSegmentPlaceholder = "[不支持的消息类型]";
    public const string TrustOwner = "owner";
    public const string TrustSocial = "social";

    private static readonly HashSet<string> AllowedNotices = new(StringComparer.Ordinal)
    {
        "group_recall",
        "friend_recall",
        "group_increase",
        "group_decrease",
    };

    private static readonly HashSet<string> AllowedSegmentTypes = new(StringComparer.Ordinal)
    {
        "text",
        "at",
        "face",
        "reply",
        "image",
        "record",
        "mface",
    };

    /// <summary>
    /// 校验 OneBot 正向 WebSocket 地址：仅允许 ws://127.0.0.1:&lt;port&gt; 与 ws://[::1]:&lt;port&gt;，
    /// 拒绝 localhost、其他主机、0.0.0.0、wss 及带 userinfo/fragment 的地址。
    /// </summary>
    public static QqUrlValidationResult ValidateWsUrl(string? wsUrl)
    {
        if (string.IsNullOrWhiteSpace(wsUrl))
        {
            return new QqUrlValidationResult(false, "ws_url_empty");
        }

        if (!Uri.TryCreate(wsUrl.Trim(), UriKind.Absolute, out var uri))
        {
            return new QqUrlValidationResult(false, "ws_url_invalid");
        }

        if (!string.Equals(uri.Scheme, "ws", StringComparison.OrdinalIgnoreCase))
        {
            return new QqUrlValidationResult(false, "ws_scheme_not_allowed");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        {
            return new QqUrlValidationResult(false, "ws_url_forbidden_component");
        }

        if (uri.IsDefaultPort)
        {
            return new QqUrlValidationResult(false, "ws_port_required");
        }

        var host = uri.Host;
        if (!string.Equals(host, "127.0.0.1", StringComparison.Ordinal)
            && !string.Equals(host, "[::1]", StringComparison.Ordinal))
        {
            return new QqUrlValidationResult(false, "ws_host_not_loopback_ip");
        }

        return new QqUrlValidationResult(true, "ok");
    }

    /// <summary>
    /// 计算指数退避重连延迟：1s..60s + ±20% 抖动；超过 10 次返回 null（停止自动重连）。
    /// </summary>
    public static TimeSpan? ComputeReconnectDelay(int attempt, double jitterFactor)
    {
        if (attempt < 1 || attempt > MaxReconnectAttempts)
        {
            return null;
        }

        var baseSeconds = Math.Min(60.0, Math.Pow(2.0, attempt - 1));
        var clampedJitter = Math.Clamp(jitterFactor, -0.2, 0.2);
        var effectiveSeconds = baseSeconds * (1.0 + clampedJitter);
        return TimeSpan.FromMilliseconds(Math.Round(effectiveSeconds * 1000.0));
    }

    /// <summary>
    /// 逐条执行 ADR-048 第 4.1 至 4.3 节入站校验：帧大小、JSON 结构、self_id、事件白名单、消息段白名单、去重、群白名单、纯图过滤与三条件主人身份判定。
    /// </summary>
    public static QqInboundDecision EvaluateFrame(
        ReadOnlySpan<byte> utf8Frame,
        long botQq,
        long ownerQq,
        IReadOnlySet<long> allowedGroups,
        Func<string, bool> isDuplicateMessageId)
    {
        if (utf8Frame.Length == 0)
        {
            return new QqInboundDecision(QqInboundKind.Drop, "empty_frame");
        }

        if (utf8Frame.Length > MaxFrameBytes)
        {
            return new QqInboundDecision(QqInboundKind.Drop, "frame_too_large");
        }

        JsonDocument doc;
        try
        {
            var reader = new Utf8JsonReader(utf8Frame, new JsonReaderOptions { MaxDepth = 16 });
            doc = JsonDocument.ParseValue(ref reader);
        }
        catch (JsonException)
        {
            return new QqInboundDecision(QqInboundKind.Drop, "invalid_json");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return new QqInboundDecision(QqInboundKind.Drop, "frame_not_object");
            }

            if (!TryGetInt64(root, "self_id", out var selfId) || selfId != botQq)
            {
                return new QqInboundDecision(QqInboundKind.Drop, "self_id_mismatch");
            }

            var postType = GetOptString(root, "post_type");
            return postType switch
            {
                "meta_event" => EvaluateMetaEvent(root),
                "notice" => EvaluateNotice(root),
                "request" => EvaluateRequest(root),
                "message" => EvaluateMessage(root, botQq, ownerQq, allowedGroups, isDuplicateMessageId),
                _ => new QqInboundDecision(QqInboundKind.Drop, "unsupported_post_type"),
            };
        }
    }

    private static QqInboundDecision EvaluateMetaEvent(JsonElement root)
    {
        var metaType = GetOptString(root, "meta_event_type");
        if (metaType == "heartbeat")
        {
            if (root.TryGetProperty("status", out var status)
                && status.ValueKind == JsonValueKind.Object
                && status.TryGetProperty("online", out var online)
                && online.ValueKind == JsonValueKind.False)
            {
                return new QqInboundDecision(QqInboundKind.OfflineSignal, "heartbeat_offline");
            }

            return new QqInboundDecision(QqInboundKind.Heartbeat, "heartbeat");
        }

        if (metaType == "lifecycle" && GetOptString(root, "sub_type") == "disable")
        {
            return new QqInboundDecision(QqInboundKind.OfflineSignal, "lifecycle_disable");
        }

        return new QqInboundDecision(QqInboundKind.Drop, "unsupported_meta_event");
    }

    private static QqInboundDecision EvaluateNotice(JsonElement root)
    {
        var noticeType = GetOptString(root, "notice_type");
        if (noticeType == "offline")
        {
            return new QqInboundDecision(QqInboundKind.OfflineSignal, "notice_offline", NoticeType: noticeType);
        }

        if (noticeType != null && AllowedNotices.Contains(noticeType))
        {
            return new QqInboundDecision(QqInboundKind.Notice, "notice_ok", NoticeType: noticeType);
        }

        if (noticeType == "notify" && GetOptString(root, "sub_type") == "poke")
        {
            return new QqInboundDecision(QqInboundKind.Notice, "notice_poke", NoticeType: "poke");
        }

        return new QqInboundDecision(QqInboundKind.Drop, "unsupported_notice");
    }

    private static QqInboundDecision EvaluateRequest(JsonElement root)
    {
        if (GetOptString(root, "request_type") != "friend")
        {
            return new QqInboundDecision(QqInboundKind.Drop, "unsupported_request");
        }

        if (!TryGetInt64(root, "user_id", out var userId) || userId <= 0)
        {
            return new QqInboundDecision(QqInboundKind.Drop, "invalid_request_user_id");
        }

        var flag = GetOptString(root, "flag");
        if (string.IsNullOrWhiteSpace(flag))
        {
            return new QqInboundDecision(QqInboundKind.Drop, "missing_request_flag");
        }

        var comment = GetOptString(root, "comment") ?? string.Empty;
        var nickname = GetOptString(root, "nickname") ?? string.Empty;
        return new QqInboundDecision(
            QqInboundKind.FriendRequest,
            "friend_request",
            FriendRequest: new QqInboundFriendRequest(userId, nickname, comment, flag));
    }

    private static QqInboundDecision EvaluateMessage(
        JsonElement root,
        long botQq,
        long ownerQq,
        IReadOnlySet<long> allowedGroups,
        Func<string, bool> isDuplicateMessageId)
    {
        var msgType = GetOptString(root, "message_type");
        if (msgType is not ("private" or "group"))
        {
            return new QqInboundDecision(QqInboundKind.Drop, "unsupported_message_type");
        }

        var messageId = GetMessageId(root);
        if (string.IsNullOrWhiteSpace(messageId))
        {
            return new QqInboundDecision(QqInboundKind.Drop, "missing_message_id");
        }

        if (isDuplicateMessageId(messageId))
        {
            return new QqInboundDecision(QqInboundKind.Drop, "duplicate_message");
        }

        if (!TryGetInt64(root, "user_id", out var userId) || userId <= 0)
        {
            return new QqInboundDecision(QqInboundKind.Drop, "invalid_user_id");
        }

        var isGroup = msgType == "group";
        long? groupId = null;
        string sessionKey;
        if (isGroup)
        {
            if (!TryGetInt64(root, "group_id", out var gid) || gid <= 0)
            {
                return new QqInboundDecision(QqInboundKind.Drop, "invalid_group_id");
            }

            if (!allowedGroups.Contains(gid))
            {
                return new QqInboundDecision(QqInboundKind.Drop, "group_not_allowed");
            }

            groupId = gid;
            sessionKey = "group:" + gid.ToString(CultureInfo.InvariantCulture);
        }
        else
        {
            sessionKey = "private:" + userId.ToString(CultureInfo.InvariantCulture);
        }

        if (!root.TryGetProperty("message", out var msgEl))
        {
            return new QqInboundDecision(QqInboundKind.Drop, "missing_message_body");
        }

        var segments = ParseSegments(msgEl);
        if (segments == null)
        {
            return new QqInboundDecision(QqInboundKind.Drop, "invalid_message_segments");
        }

        var subType = GetOptString(root, "sub_type") ?? string.Empty;
        var isOwner = !isGroup && subType == "friend" && userId == ownerQq;
        var trust = isOwner ? TrustOwner : TrustSocial;
        var tainted = !isOwner;
        var wake = !isGroup || !IsGroupPureImageWithoutAt(segments, botQq);
        var senderName = ExtractSenderName(root);
        var plainText = BuildPlainText(segments);
        var ts = TryGetInt64(root, "time", out var tVal) && tVal > 0 ? tVal : 0;

        return new QqInboundDecision(
            QqInboundKind.Message,
            "ok",
            Message: new QqInboundMessage(
                messageId,
                sessionKey,
                isGroup,
                groupId,
                userId,
                senderName,
                trust,
                tainted,
                wake,
                segments,
                plainText,
                ts));
    }

    private static List<QqMessageSegment>? ParseSegments(JsonElement msgEl)
    {
        if (msgEl.ValueKind == JsonValueKind.String)
        {
            return [new QqMessageSegment("text", msgEl.GetString()!)];
        }

        if (msgEl.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<QqMessageSegment>();
        foreach (var item in msgEl.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                list.Add(new QqMessageSegment("text", UnsupportedSegmentPlaceholder));
                continue;
            }

            var segType = GetOptString(item, "type");
            if (segType == null || !AllowedSegmentTypes.Contains(segType))
            {
                list.Add(new QqMessageSegment("text", UnsupportedSegmentPlaceholder));
                continue;
            }

            list.Add(BuildAllowedSegment(segType, item));
        }

        return list;
    }

    private static QqMessageSegment BuildAllowedSegment(string segType, JsonElement item)
    {
        var hasData = item.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object;
        if (!hasData)
        {
            return new QqMessageSegment(segType, string.Empty);
        }

        return segType switch
        {
            "text" => new QqMessageSegment("text", GetOptString(data, "text") ?? string.Empty),
            "at" => new QqMessageSegment("at", string.Empty, GetScalarString(data, "qq")),
            "reply" => new QqMessageSegment("reply", string.Empty, GetScalarString(data, "id")),
            "face" => new QqMessageSegment("face", "[表情]", GetScalarString(data, "id")),
            "image" => new QqMessageSegment("image", "[图片]", GetOptString(data, "file")),
            "record" => new QqMessageSegment("record", "[语音]", GetOptString(data, "file")),
            _ => new QqMessageSegment("mface", "[表情]", GetOptString(data, "summary")),
        };
    }

    private static bool IsGroupPureImageWithoutAt(IReadOnlyList<QqMessageSegment> segments, long botQq)
    {
        var hasImage = false;
        var botIdStr = botQq.ToString(CultureInfo.InvariantCulture);
        foreach (var seg in segments)
        {
            if (seg.Type == "image")
            {
                hasImage = true;
                continue;
            }

            if (seg.Type == "text" && string.IsNullOrWhiteSpace(seg.Text))
            {
                continue;
            }

            if (seg.Type == "at" && (seg.TargetId == botIdStr || seg.TargetId == "all"))
            {
                return false;
            }

            return false;
        }

        return hasImage;
    }

    private static string ExtractSenderName(JsonElement root)
    {
        if (root.TryGetProperty("sender", out var sender) && sender.ValueKind == JsonValueKind.Object)
        {
            var card = GetOptString(sender, "card");
            if (!string.IsNullOrWhiteSpace(card))
            {
                return card;
            }

            var nick = GetOptString(sender, "nickname");
            if (!string.IsNullOrWhiteSpace(nick))
            {
                return nick;
            }
        }

        return string.Empty;
    }

    private static string BuildPlainText(IReadOnlyList<QqMessageSegment> segments)
    {
        var sb = new StringBuilder();
        foreach (var seg in segments)
        {
            if (seg.Text.Length > 0)
            {
                sb.Append(seg.Text);
            }
        }

        return sb.ToString();
    }

    private static string? GetMessageId(JsonElement root)
    {
        if (!root.TryGetProperty("message_id", out var el))
        {
            return null;
        }

        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var id))
        {
            return id.ToString(CultureInfo.InvariantCulture);
        }

        if (el.ValueKind == JsonValueKind.String)
        {
            return el.GetString();
        }

        return null;
    }

    private static string? GetOptString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static string? GetScalarString(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el))
        {
            return null;
        }

        if (el.ValueKind == JsonValueKind.String)
        {
            return el.GetString();
        }

        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var n))
        {
            return n.ToString(CultureInfo.InvariantCulture);
        }

        return null;
    }

    private static bool TryGetInt64(JsonElement obj, string name, out long value)
    {
        if (obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out value))
        {
            return true;
        }

        value = 0;
        return false;
    }
}
