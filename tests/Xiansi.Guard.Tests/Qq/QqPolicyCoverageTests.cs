using System.Text;
using Xiansi.Guard.Policy.Qq;

namespace Xiansi.Guard.Tests.Qq;

/// <summary>
/// QqInboundPolicy 与 QqOutboundPolicy 的 100.0% 行覆盖与 100.0% 分支覆盖测试。
/// </summary>
public sealed class QqPolicyCoverageTests
{
    private const long BotQq = 10000;
    private const long OwnerQq = 10001;
    private static readonly HashSet<long> AllowedGroups = [30001, 30002];

    // ------------------------------------------------------------------ ValidateWsUrl

    [Theory]
    [InlineData(null, false, "ws_url_empty")]
    [InlineData("", false, "ws_url_empty")]
    [InlineData("   ", false, "ws_url_empty")]
    [InlineData("not a url", false, "ws_url_invalid")]
    [InlineData("wss://127.0.0.1:3001", false, "ws_scheme_not_allowed")]
    [InlineData("http://127.0.0.1:3001", false, "ws_scheme_not_allowed")]
    [InlineData("ws://user:pass@127.0.0.1:3001", false, "ws_url_forbidden_component")]
    [InlineData("ws://127.0.0.1:3001/#frag", false, "ws_url_forbidden_component")]
    [InlineData("ws://127.0.0.1", false, "ws_port_required")]
    [InlineData("ws://127.0.0.1:80", false, "ws_port_required")]
    [InlineData("ws://localhost:3001", false, "ws_host_not_loopback_ip")]
    [InlineData("ws://192.168.1.10:3001", false, "ws_host_not_loopback_ip")]
    [InlineData("ws://0.0.0.0:3001", false, "ws_host_not_loopback_ip")]
    [InlineData("ws://127.0.0.1:3001", true, "ok")]
    [InlineData("ws://[::1]:3001/", true, "ok")]
    public void ValidateWsUrl_covers_all_branches(string? url, bool expectedAllowed, string expectedCode)
    {
        var r = QqInboundPolicy.ValidateWsUrl(url);
        Assert.Equal(expectedAllowed, r.Allowed);
        Assert.Equal(expectedCode, r.Code);
    }

    // ------------------------------------------------------------------ ComputeReconnectDelay

    [Fact]
    public void ComputeReconnectDelay_covers_all_branches()
    {
        Assert.Null(QqInboundPolicy.ComputeReconnectDelay(0, 0));
        Assert.Null(QqInboundPolicy.ComputeReconnectDelay(11, 0));

        var d1 = QqInboundPolicy.ComputeReconnectDelay(1, 0.0);
        Assert.Equal(TimeSpan.FromSeconds(1), d1);

        var dMax = QqInboundPolicy.ComputeReconnectDelay(10, 0.5); // clamped to +0.2 -> 72s
        Assert.Equal(TimeSpan.FromSeconds(72), dMax);

        var dMin = QqInboundPolicy.ComputeReconnectDelay(2, -0.5); // clamped to -0.2 -> 1.6s
        Assert.Equal(TimeSpan.FromMilliseconds(1600), dMin);
    }

    // ------------------------------------------------------------------ EvaluateFrame

    [Fact]
    public void EvaluateFrame_basic_frame_errors_and_post_types()
    {
        Assert.Equal("empty_frame", EvalBytes([]).Code);
        Assert.Equal("frame_too_large", EvalBytes(new byte[QqInboundPolicy.MaxFrameBytes + 1]).Code);
        Assert.Equal("invalid_json", Eval("{bad").Code);
        Assert.Equal("frame_not_object", Eval("[]").Code);
        Assert.Equal("self_id_mismatch", Eval("""{"post_type":"meta_event"}""").Code);
        Assert.Equal("self_id_mismatch", Eval("""{"self_id":"10000","post_type":"meta_event"}""").Code);
        Assert.Equal("self_id_mismatch", Eval("""{"self_id":99999,"post_type":"meta_event"}""").Code);
        Assert.Equal("unsupported_post_type", Eval("""{"self_id":10000,"post_type":"other"}""").Code);
        Assert.Equal("unsupported_post_type", Eval("""{"self_id":10000,"post_type":123}""").Code);
    }

    [Fact]
    public void EvaluateFrame_meta_event_branches()
    {
        Assert.Equal(QqInboundKind.Heartbeat, Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"heartbeat"}""").Kind);
        Assert.Equal(QqInboundKind.Heartbeat, Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"heartbeat","status":"bad"}""").Kind);
        Assert.Equal(QqInboundKind.Heartbeat, Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"heartbeat","status":{}}""").Kind);
        Assert.Equal(QqInboundKind.Heartbeat, Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"heartbeat","status":{"online":true}}""").Kind);
        var off1 = Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"heartbeat","status":{"online":false}}""");
        Assert.Equal(QqInboundKind.OfflineSignal, off1.Kind);
        Assert.Equal("heartbeat_offline", off1.Code);

        var off2 = Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"lifecycle","sub_type":"disable"}""");
        Assert.Equal(QqInboundKind.OfflineSignal, off2.Kind);
        Assert.Equal("lifecycle_disable", off2.Code);

        Assert.Equal("unsupported_meta_event", Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"lifecycle","sub_type":"connect"}""").Code);
        Assert.Equal("unsupported_meta_event", Eval("""{"self_id":10000,"post_type":"meta_event","meta_event_type":"unknown"}""").Code);
    }

    [Fact]
    public void EvaluateFrame_notice_branches()
    {
        Assert.Equal(QqInboundKind.OfflineSignal, Eval("""{"self_id":10000,"post_type":"notice","notice_type":"offline"}""").Kind);
        Assert.Equal(QqInboundKind.Notice, Eval("""{"self_id":10000,"post_type":"notice","notice_type":"group_recall"}""").Kind);
        Assert.Equal(QqInboundKind.Notice, Eval("""{"self_id":10000,"post_type":"notice","notice_type":"notify","sub_type":"poke"}""").Kind);
        Assert.Equal("unsupported_notice", Eval("""{"self_id":10000,"post_type":"notice","notice_type":"notify","sub_type":"lucky_king"}""").Code);
        Assert.Equal("unsupported_notice", Eval("""{"self_id":10000,"post_type":"notice","notice_type":"group_upload"}""").Code);
        Assert.Equal("unsupported_notice", Eval("""{"self_id":10000,"post_type":"notice"}""").Code);
    }

    [Fact]
    public void EvaluateFrame_request_branches()
    {
        Assert.Equal("unsupported_request", Eval("""{"self_id":10000,"post_type":"request","request_type":"group"}""").Code);
        Assert.Equal("invalid_request_user_id", Eval("""{"self_id":10000,"post_type":"request","request_type":"friend"}""").Code);
        Assert.Equal("invalid_request_user_id", Eval("""{"self_id":10000,"post_type":"request","request_type":"friend","user_id":0}""").Code);
        Assert.Equal("missing_request_flag", Eval("""{"self_id":10000,"post_type":"request","request_type":"friend","user_id":20001}""").Code);

        var okMin = Eval("""{"self_id":10000,"post_type":"request","request_type":"friend","user_id":20001,"flag":"f1"}""");
        Assert.Equal(QqInboundKind.FriendRequest, okMin.Kind);
        Assert.Equal("", okMin.FriendRequest!.Nickname);
        Assert.Equal("", okMin.FriendRequest.Comment);

        var okFull = Eval("""{"self_id":10000,"post_type":"request","request_type":"friend","user_id":20001,"nickname":"小明","comment":"你好","flag":"f2"}""");
        Assert.Equal("小明", okFull.FriendRequest!.Nickname);
        Assert.Equal("你好", okFull.FriendRequest.Comment);
    }

    [Fact]
    public void EvaluateFrame_message_validation_and_trust_branches()
    {
        Assert.Equal("unsupported_message_type", Eval("""{"self_id":10000,"post_type":"message","message_type":"temp"}""").Code);
        Assert.Equal("missing_message_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"private"}""").Code);
        Assert.Equal("missing_message_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":true}""").Code);
        Assert.Equal("missing_message_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":""}""").Code);
        Assert.Equal("duplicate_message", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":"dup1"}""", id => id == "dup1").Code);
        Assert.Equal("invalid_user_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":1}""").Code);
        Assert.Equal("invalid_user_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":1,"user_id":0}""").Code);
        Assert.Equal("invalid_group_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"group","message_id":1,"user_id":20001}""").Code);
        Assert.Equal("invalid_group_id", Eval("""{"self_id":10000,"post_type":"message","message_type":"group","message_id":1,"user_id":20001,"group_id":0}""").Code);
        Assert.Equal("group_not_allowed", Eval("""{"self_id":10000,"post_type":"message","message_type":"group","message_id":1,"user_id":20001,"group_id":39999}""").Code);
        Assert.Equal("missing_message_body", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":1,"user_id":10001}""").Code);
        Assert.Equal("invalid_message_segments", Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":1,"user_id":10001,"message":123}""").Code);

        // 主人私聊（三条件满足）+ string message + sender.card + time > 0
        var ownerMsg = Eval("""{"self_id":10000,"post_type":"message","message_type":"private","sub_type":"friend","message_id":"m1","user_id":10001,"message":"你好","sender":{"card":"主人名片","nickname":"昵称"},"time":1700000000}""");
        Assert.Equal(QqInboundKind.Message, ownerMsg.Kind);
        Assert.Equal("owner", ownerMsg.Message!.Trust);
        Assert.False(ownerMsg.Message.Tainted);
        Assert.True(ownerMsg.Message.Wake);
        Assert.Equal("主人名片", ownerMsg.Message.SenderName);
        Assert.Equal(1700000000, ownerMsg.Message.TimestampSeconds);

        // 主人临时会话（sub_type != friend）-> social + tainted + sender.nickname + time <= 0
        var tempMsg = Eval("""{"self_id":10000,"post_type":"message","message_type":"private","sub_type":"group","message_id":2,"user_id":10001,"message":"hi","sender":{"card":"","nickname":"昵称"},"time":0}""");
        Assert.Equal("social", tempMsg.Message!.Trust);
        Assert.True(tempMsg.Message.Tainted);
        Assert.Equal("昵称", tempMsg.Message.SenderName);

        // 非主人私聊，无 sender / 无 sub_type / 无 time
        var otherPriv = Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":3,"user_id":20001,"message":"hi","sender":"bad"}""");
        Assert.Equal("social", otherPriv.Message!.Trust);
        Assert.Equal("", otherPriv.Message.SenderName);
        Assert.Equal(0, otherPriv.Message.TimestampSeconds);

        // sender 对象内 card 和 nickname 都为空
        var emptySender = Eval("""{"self_id":10000,"post_type":"message","message_type":"private","message_id":4,"user_id":20001,"message":"hi","sender":{}}""");
        Assert.Equal("", emptySender.Message!.SenderName);
    }

    [Fact]
    public void EvaluateFrame_segments_whitelist_and_group_pure_image_branches()
    {
        // 所有允许的段 + 不允许的段 + 非对象段 + 无 data 段 + 数字/字符串/非标量 id
        var allSegs = Eval("""
        {
            "self_id": 10000,
            "post_type": "message",
            "message_type": "group",
            "message_id": 10,
            "user_id": 10001,
            "group_id": 30001,
            "message": [
                123,
                {"type": "json", "data": {"data": "{}"}},
                {"type": "text"},
                {"type": "text", "data": {}},
                {"type": "text", "data": {"text": "hello"}},
                {"type": "at", "data": {"qq": 10000}},
                {"type": "at", "data": {"qq": "all"}},
                {"type": "at", "data": {"qq": true}},
                {"type": "at", "data": {}},
                {"type": "reply", "data": {"id": 99}},
                {"type": "face", "data": {"id": "12"}},
                {"type": "image", "data": {"file": "a.png"}},
                {"type": "record", "data": {"file": "a.amr"}},
                {"type": "mface", "data": {"summary": "[hi]"}},
                {"data": {}}
            ]
        }
        """);
        Assert.Equal(QqInboundKind.Message, allSegs.Kind);
        Assert.Equal("social", allSegs.Message!.Trust); // 主人在群里也是 social
        Assert.True(allSegs.Message.Tainted);
        Assert.True(allSegs.Message.Wake);
        Assert.Contains(QqInboundPolicy.UnsupportedSegmentPlaceholder, allSegs.Message.PlainText);

        // 群纯图片 + 空白文本 -> wake=false
        var pureImg = Eval("""
        {
            "self_id": 10000, "post_type": "message", "message_type": "group",
            "message_id": 11, "user_id": 20001, "group_id": 30001,
            "message": [
                {"type": "text", "data": {"text": "   "}},
                {"type": "image", "data": {"file": "a.png"}}
            ]
        }
        """);
        Assert.False(pureImg.Message!.Wake);

        // 群图片 + @小号 -> wake=true
        var imgAtBot = Eval("""
        {
            "self_id": 10000, "post_type": "message", "message_type": "group",
            "message_id": 12, "user_id": 20001, "group_id": 30001,
            "message": [
                {"type": "image", "data": {"file": "a.png"}},
                {"type": "at", "data": {"qq": "10000"}}
            ]
        }
        """);
        Assert.True(imgAtBot.Message!.Wake);

        // 群图片 + @all -> wake=true
        var imgAtAll = Eval("""
        {
            "self_id": 10000, "post_type": "message", "message_type": "group",
            "message_id": 13, "user_id": 20001, "group_id": 30001,
            "message": [
                {"type": "image", "data": {"file": "a.png"}},
                {"type": "at", "data": {"qq": "all"}}
            ]
        }
        """);
        Assert.True(imgAtAll.Message!.Wake);

        // 群图片 + @其他人 -> wake=true (非纯图)
        var imgAtOther = Eval("""
        {
            "self_id": 10000, "post_type": "message", "message_type": "group",
            "message_id": 14, "user_id": 20001, "group_id": 30001,
            "message": [
                {"type": "image", "data": {"file": "a.png"}},
                {"type": "at", "data": {"qq": "20002"}}
            ]
        }
        """);
        Assert.True(imgAtOther.Message!.Wake);

        // 空消息数组 -> hasImage=false -> wake=true
        var emptyArr = Eval("""
        {
            "self_id": 10000, "post_type": "message", "message_type": "group",
            "message_id": 15, "user_id": 20001, "group_id": 30001,
            "message": []
        }
        """);
        Assert.True(emptyArr.Message!.Wake);
    }

    // ------------------------------------------------------------------ QqOutboundPolicy

    [Fact]
    public void OutboundPolicy_CleanInternalTags_covers_all_branches()
    {
        Assert.Equal("", QqOutboundPolicy.CleanInternalTags(null));
        Assert.Equal("", QqOutboundPolicy.CleanInternalTags(""));
        var cleaned = QqOutboundPolicy.CleanInternalTags(
            "<think>secret</think>你好<system_reminder>sys</system_reminder><｜DSML｜invoke>x</｜DSML｜invoke><dsml:call>y</dsml:call><|im_end|>[CQ:at,qq=all]");
        Assert.Equal("你好[CQ:at,qq=all]", cleaned);
    }

    [Fact]
    public void OutboundPolicy_EvaluateTargetPermission_covers_all_branches()
    {
        Assert.Equal("invalid_target_id", QqOutboundPolicy.EvaluateTargetPermission("private", 0, OwnerQq, AllowedGroups, false, false).Code);
        Assert.True(QqOutboundPolicy.EvaluateTargetPermission("group", 30001, OwnerQq, AllowedGroups, false, false).Allowed);
        Assert.Equal("group_not_allowed", QqOutboundPolicy.EvaluateTargetPermission("group", 39999, OwnerQq, AllowedGroups, false, false).Code);
        Assert.True(QqOutboundPolicy.EvaluateTargetPermission("private", OwnerQq, OwnerQq, AllowedGroups, false, false).Allowed);
        Assert.True(QqOutboundPolicy.EvaluateTargetPermission("private", 20001, OwnerQq, AllowedGroups, true, false).Allowed);
        Assert.True(QqOutboundPolicy.EvaluateTargetPermission("private", 20001, OwnerQq, AllowedGroups, false, true).Allowed);
        Assert.Equal("private_target_not_allowed", QqOutboundPolicy.EvaluateTargetPermission("private", 20001, OwnerQq, AllowedGroups, false, false).Code);
        Assert.Equal("invalid_target_type", QqOutboundPolicy.EvaluateTargetPermission("channel", 20001, OwnerQq, AllowedGroups, false, false).Code);
    }

    [Fact]
    public void OutboundPolicy_BuildOutboundPlan_covers_all_branches()
    {
        var seen = new HashSet<long> { 20001 };

        Assert.Equal("at_all_forbidden", QqOutboundPolicy.BuildOutboundPlan("hi", "single", null, ["all"], seen, true).Code);
        Assert.Equal("invalid_at_target", QqOutboundPolicy.BuildOutboundPlan("hi", "single", null, ["abc"], seen, true).Code);
        Assert.Equal("invalid_at_target", QqOutboundPolicy.BuildOutboundPlan("hi", "single", null, ["0"], seen, true).Code);
        Assert.Equal("at_unknown_member", QqOutboundPolicy.BuildOutboundPlan("hi", "single", null, ["29999"], seen, true).Code);
        Assert.Equal("at_unknown_member", QqOutboundPolicy.BuildOutboundPlan("hi", "single", null, ["20001"], null, true).Code);

        // 私聊允许 at 列表跳过群成员检查
        Assert.True(QqOutboundPolicy.BuildOutboundPlan("hi", "single", "m1", ["20001"], null, false).Allowed);

        // 清洗后为空
        Assert.Equal("empty_after_clean", QqOutboundPolicy.BuildOutboundPlan("<think>only</think>", "single", null, null, seen, true).Code);

        // 超过 3 段
        Assert.Equal("too_many_segments", QqOutboundPolicy.BuildOutboundPlan("1\n2\n3\n4", "split", null, null, seen, true).Code);

        // 超过 500 字（不截断直接拒绝）
        Assert.Equal("segment_too_long", QqOutboundPolicy.BuildOutboundPlan(new string('a', 501), "single", null, null, seen, true).Code);

        // 合法拆分（3 段，reply/at 只挂在第 1 段）
        var ok = QqOutboundPolicy.BuildOutboundPlan("第一段\n第二段\n第三段", "split", "r1", ["20001"], seen, true);
        Assert.True(ok.Allowed);
        Assert.Equal(3, ok.Chunks.Count);
        Assert.Equal("r1", ok.Chunks[0].ReplyTo);
        Assert.Single(ok.Chunks[0].AtUserIds);
        Assert.Null(ok.Chunks[1].ReplyTo);
        Assert.Empty(ok.Chunks[1].AtUserIds);
    }

    [Fact]
    public void OutboundPolicy_Circuit_Risk_Typing_Ticket_Elevation_cover_all_branches()
    {
        Assert.False(QqOutboundPolicy.EvaluateRateCircuit(49, 99).Tripped);
        Assert.Equal("group_rate_limit_exceeded", QqOutboundPolicy.EvaluateRateCircuit(50, 50).Code);
        Assert.Equal("global_rate_limit_exceeded", QqOutboundPolicy.EvaluateRateCircuit(10, 100).Code);

        Assert.True(QqOutboundPolicy.IsRiskControlError(1200, null));
        Assert.False(QqOutboundPolicy.IsRiskControlError(100, null));
        Assert.True(QqOutboundPolicy.IsRiskControlError(100, "账号风控受限"));
        Assert.False(QqOutboundPolicy.IsRiskControlError(100, "normal timeout"));

        var delay = QqOutboundPolicy.ComputeTypingDelay(250, 0.0);
        Assert.InRange(delay.TotalMilliseconds, 800, 4000);

        Assert.Equal("qq_ticket_seq_not_found", QqOutboundPolicy.ValidateOwnerQqTicket(false, null, null, "删掉").Code);
        Assert.Equal("qq_ticket_not_owner", QqOutboundPolicy.ValidateOwnerQqTicket(true, "social", "删掉", "删掉").Code);
        Assert.Equal("qq_ticket_text_mismatch", QqOutboundPolicy.ValidateOwnerQqTicket(true, "owner", "你好", "删掉").Code);
        Assert.Equal("qq_ticket_text_mismatch", QqOutboundPolicy.ValidateOwnerQqTicket(true, "owner", null, "删掉").Code);
        Assert.True(QqOutboundPolicy.ValidateOwnerQqTicket(true, "owner", " 删掉 ", "删掉").Allowed);

        Assert.True(QqOutboundPolicy.IsElevatedMethodForbiddenForQq("mode.set"));
        Assert.False(QqOutboundPolicy.IsElevatedMethodForbiddenForQq("status"));
    }

    private static QqInboundDecision Eval(string json, Func<string, bool>? isDup = null) =>
        EvalBytes(Encoding.UTF8.GetBytes(json), isDup);

    private static QqInboundDecision EvalBytes(byte[] bytes, Func<string, bool>? isDup = null) =>
        QqInboundPolicy.EvaluateFrame(bytes, BotQq, OwnerQq, AllowedGroups, isDup ?? (_ => false));
}
