#pragma warning disable xUnit1051
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy.Qq;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Qq;

/// <summary>
/// QQ 连接器、收件箱 500 条滚动、离线补读与降级、出站拆分与打字延迟的集成测试（全程使用 FakeOneBotServer）。
/// </summary>
public sealed class QqConnectorTests : IDisposable
{
    private readonly TempGuard _g = new();

    public void Dispose() => _g.Dispose();

    [Fact]
    public async Task Connect_verify_inbox_and_history_catchup_work_end_to_end()
    {
        await using var server = new FakeOneBotServer(expectedToken: "test-token-1234567890", loginUserId: 10000);
        server.ConfigureHistory("get_friend_msg_history", new JsonArray
        {
            new JsonObject
            {
                ["message_id"] = "hist-1",
                ["user_id"] = 10001,
                ["sub_type"] = "friend",
                ["message"] = new JsonArray { new JsonObject { ["type"] = "text", ["data"] = new JsonObject { ["text"] = "睡着时发的" } } },
                ["sender"] = new JsonObject { ["nickname"] = "主人" },
            },
        });

        var cfgRes = _g.Ap("qq.channel.config_set",
            ("bot_qq", 10000L),
            ("owner_qq", 10001L),
            ("ws_url", server.WsUrl),
            ("token", "test-token-1234567890"),
            ("allowed_groups", new[] { 30001L }),
            ("friend_request_policy", "card"));
        Assert.False(cfgRes.IsError, cfgRes.ToJsonString());

        var connRes = _g.Ap("qq.channel.connect");
        Assert.False(connRes.IsError, connRes.ToJsonString());
        Assert.True(connRes.Body["connected"]!.GetValue<bool>());
        Assert.True(connRes.Body["self_id_verified"]!.GetValue<bool>());
        Assert.True(connRes.Body["history_api_supported"]!.GetValue<bool>());
        Assert.Equal(1, connRes.Body["offline_imported"]!.GetValue<int>());

        // 拉取收件箱，验证 offline=true & trust=owner
        var waitRes = _g.Call("qq.channel.inbox_wait", ("after_seq", 0L), ("timeout_ms", 100));
        Assert.False(waitRes.IsError, waitRes.ToJsonString());
        var items = waitRes.Body["items"]!.AsArray();
        Assert.Single(items);
        Assert.True(items[0]!["offline"]!.GetValue<bool>());
        Assert.Equal("owner", items[0]!["trust"]!.GetValue<string>());
        Assert.Equal("睡着时发的", items[0]!["plain_text"]!.GetValue<string>());

        // 推送一条在线主人私聊
        await server.PushTextAsync("""
        {
            "self_id": 10000,
            "post_type": "message",
            "message_type": "private",
            "sub_type": "friend",
            "message_id": "live-1",
            "user_id": 10001,
            "message": [{"type":"text","data":{"text":"在吗"}}],
            "sender": {"nickname": "主人"}
        }
        """);

        var wait2 = _g.Call("qq.channel.inbox_wait", ("after_seq", 1L), ("timeout_ms", 3000));
        Assert.False(wait2.IsError, wait2.ToJsonString());
        Assert.Single(wait2.Body["items"]!.AsArray());
        Assert.Equal("在吗", wait2.Body["items"]![0]!["plain_text"]!.GetValue<string>());

        // 发送主人私聊回复（不记正文入审计）
        var sendRes = _g.Call("qq_send_private", ("user_id", 10001L), ("text", "在的！"), ("wake_batch_id", "seq:2"));
        Assert.False(sendRes.IsError, sendRes.ToJsonString());
        Assert.Equal(1, sendRes.Body["segments_sent"]!.GetValue<int>());

        var recent = _g.Call("qq_recent_messages", ("session_key", "private:10001"), ("limit", 10));
        Assert.False(recent.IsError, recent.ToJsonString());
        Assert.True(recent.Body["tainted"]!.GetValue<bool>());
        Assert.Equal(2, recent.Body["items"]!.AsArray().Count);

        // 确认审计日志里不含出站正文
        var auditPayloads = _g.Engine.Db.Query("SELECT payload FROM audit WHERE kind='qq_outbound'", r => r.GetString(0));
        Assert.NotEmpty(auditPayloads);
        Assert.All(auditPayloads, p => Assert.DoesNotContain("在的！", p));

        Assert.False(_g.Ap("qq.channel.disconnect").IsError);
    }

    [Fact]
    public async Task History_api_unsupported_1404_degrades_gracefully()
    {
        await using var server = new FakeOneBotServer(loginUserId: 10000);
        server.ConfigureUnsupported("get_friend_msg_history");

        _g.Ap("qq.channel.config_set", ("bot_qq", 10000L), ("owner_qq", 10001L), ("ws_url", server.WsUrl));
        var connRes = _g.Ap("qq.channel.connect");
        Assert.False(connRes.IsError, connRes.ToJsonString());
        Assert.False(connRes.Body["history_api_supported"]!.GetValue<bool>());
        Assert.True(connRes.Body["connected"]!.GetValue<bool>());
    }

    [Fact]
    public void Inbox_rolls_over_at_500_messages_per_session()
    {
        for (var i = 1; i <= 510; i++)
        {
            var msg = new QqInboundMessage(
                MessageId: $"roll-{i}",
                SessionKey: "private:10001",
                IsGroup: false,
                GroupId: null,
                SenderId: 10001,
                SenderName: "主人",
                Trust: QqInboundPolicy.TrustOwner,
                Tainted: false,
                Wake: true,
                Segments: [new QqMessageSegment("text", $"msg-{i}")],
                PlainText: $"msg-{i}",
                TimestampSeconds: 1700000000 + i);
            _g.Engine.QqInboxStore.Append(msg, offline: false);
        }

        var recent = _g.Engine.QqInboxStore.GetRecentBySession("private:10001", 600);
        Assert.Equal(500, recent.Count);
        Assert.Equal("msg-11", recent[0].PlainText);
        Assert.Equal("msg-510", recent[^1].PlainText);
    }
}
