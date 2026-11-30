using System.Text;
using Xiansi.Guard.Channels;

namespace Xiansi.Guard.Tests.Channels;

/// <summary>通道原语：握手、入站限长、出站过滤（关闭 sampling / elicitation 的第二道保险）、审批帧、对端核验。</summary>
public sealed class ChannelPrimitiveTests
{
    [Fact]
    public async Task Handshake_reads_exactly_one_line()
    {
        var ms = new MemoryStream(Encoding.UTF8.GetBytes("XIANSI/1 abc\r\n{\"jsonrpc\":\"2.0\"}\n"));
        var line = await Handshake.ReadLineAsync(ms, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        Assert.Equal("XIANSI/1 abc", line);
        Assert.Equal('{', (char)ms.ReadByte());
        Assert.True(Handshake.TokenOk(line, Encoding.UTF8.GetBytes("abc")));
        Assert.False(Handshake.TokenOk(line, Encoding.UTF8.GetBytes("abd")));
        Assert.False(Handshake.TokenOk("XIANSI/2 abc", Encoding.UTF8.GetBytes("abc")));
        Assert.False(Handshake.TokenOk(null, Encoding.UTF8.GetBytes("abc")));
    }

    [Fact]
    public async Task Handshake_rejects_overlong_or_missing_lines()
    {
        var longLine = new MemoryStream(Encoding.UTF8.GetBytes(new string('x', 1000) + "\n"));
        Assert.Null(await Handshake.ReadLineAsync(longLine, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
        Assert.Null(await Handshake.ReadLineAsync(new MemoryStream(), TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Inbound_limit_breaks_overlong_messages()
    {
        var ok = new InboundLimitStream(new MemoryStream(Encoding.UTF8.GetBytes("12345\n12345\n")), 5);
        var buf = new byte[64];
        Assert.Equal(12, ok.Read(buf, 0, 64));
        var bad = new InboundLimitStream(new MemoryStream(Encoding.UTF8.GetBytes("123456\n")), 5);
        Assert.Throws<IOException>(() => bad.Read(buf, 0, 64));
        Assert.False(bad.CanWrite);
    }

    [Theory]
    [InlineData("sampling/createMessage")]
    [InlineData("elicitation/create")]
    [InlineData("roots/list")]
    public async Task Outbound_filter_never_sends_sampling_or_elicitation(string method)
    {
        var sink = new MemoryStream();
        string? blocked = null;
        var s = new OutboundGuardStream(sink, m => blocked = m);
        var msg = Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"" + method + "\",\"params\":{}}\n");
        await Assert.ThrowsAsync<IOException>(() => s.WriteAsync(msg, 0, msg.Length, TestContext.Current.CancellationToken));
        Assert.Equal(method, blocked);
        Assert.Equal(0, sink.Length);
    }

    [Fact]
    public async Task Outbound_filter_passes_normal_responses_even_when_split()
    {
        var sink = new MemoryStream();
        var s = new OutboundGuardStream(sink, _ => throw new InvalidOperationException());
        var a = Encoding.UTF8.GetBytes("""{"jsonrpc":"2.0","id":1,"res""");
        var b = Encoding.UTF8.GetBytes("""ult":{}}""" + "\n" + """{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}""" + "\n");
        await s.WriteAsync(a, TestContext.Current.CancellationToken);
        Assert.Equal(0, sink.Length);
        s.Write(b, 0, b.Length);
        await s.FlushAsync(TestContext.Current.CancellationToken);
        Assert.Equal(a.Length + b.Length, sink.Length);
    }

    [Fact]
    public void Outbound_filter_rejects_non_json()
    {
        string? blocked = null;
        var s = new OutboundGuardStream(new MemoryStream(), m => blocked = m);
        var bad = Encoding.UTF8.GetBytes("not json\n");
        Assert.Throws<IOException>(() => s.Write(bad, 0, bad.Length));
        Assert.Equal("non-json", blocked);
    }

    [Theory]
    [InlineData("""{"id":1,"method":"status"}""", null)]
    [InlineData("""{"id":1,"method":"cards.confirm","params":{"card_id":"C1"}}""", null)]
    [InlineData("""not json""", "json")]
    [InlineData("""[1,2]""", "not_object")]
    [InlineData("""{"id":1}""", "no_method")]
    [InlineData("""{"id":1,"method":"status","token":"x"}""", "unexpected_field:token")]
    [InlineData("""{"id":"1","method":"status"}""", "unexpected_field:id")]
    [InlineData("""{"id":1,"method":5}""", "unexpected_field:method")]
    [InlineData("""{"id":1,"method":"status","params":[1]}""", "unexpected_field:params")]
    public void Approval_frames_are_parsed_strictly(string json, string? error)
    {
        var (_, method, _, err) = ApprovalFraming.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Equal(error, err);
        Assert.Equal(error == null, method != null);
    }

    [Fact]
    public async Task Approval_frame_round_trip_and_bounds()
    {
        var ms = new MemoryStream();
        await ApprovalFraming.WriteAsync(ms, new System.Text.Json.Nodes.JsonObject { ["id"] = 3 }, TestContext.Current.CancellationToken);
        ms.Position = 0;
        var frame = await ApprovalFraming.ReadAsync(ms, 1024, TestContext.Current.CancellationToken);
        Assert.Equal("""{"id":3}""", Encoding.UTF8.GetString(frame!));
        ms.Position = 0;
        await Assert.ThrowsAsync<IOException>(() => ApprovalFraming.ReadAsync(ms, 2, TestContext.Current.CancellationToken));
        Assert.Null(await ApprovalFraming.ReadAsync(new MemoryStream([1, 0]), 10, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Peer_registry_checks_every_property()
    {
        using var reg = new PeerRegistry();
        var me = Environment.ProcessId;
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        var created = self.StartTime.ToUniversalTime().ToFileTimeUtc();
        var good = new PeerFacts(me, PeerInspector.CurrentSessionId, 0, null, false, 0x2000, PeerInspector.CurrentUserSid);
        Assert.Equal("peer_not_registered", reg.Check(PeerRole.Brain, good));
        reg.Register(PeerRole.Brain, me);
        // 用真实的创建时间
        using var h = PeerInspector.OpenProcess(me)!;
        good = good with { CreationFileTime = PeerInspector.CreationTime(h) };
        Assert.Null(reg.Check(PeerRole.Brain, good));
        Assert.Equal("peer_not_registered", reg.Check(PeerRole.Shell, good));
        Assert.Equal("peer_pid_mismatch", reg.Check(PeerRole.Brain, good with { Pid = me + 4 }));
        Assert.Equal("peer_pid_reused", reg.Check(PeerRole.Brain, good with { CreationFileTime = good.CreationFileTime + 1 }));
        Assert.Equal("peer_other_session", reg.Check(PeerRole.Brain, good with { SessionId = good.SessionId + 1 }));
        Assert.Equal("peer_appcontainer", reg.Check(PeerRole.Brain, good with { IsAppContainer = true }));
        Assert.Equal("peer_low_integrity", reg.Check(PeerRole.Brain, good with { IntegrityRid = 0x1000 }));
        Assert.Equal("peer_other_user", reg.Check(PeerRole.Brain, good with { UserSid = "S-1-5-18" }));
        reg.Register(PeerRole.Brain, me);
        reg.Unregister(PeerRole.Brain);
        Assert.Equal("peer_not_registered", reg.Check(PeerRole.Brain, good));
        Assert.Throws<InvalidOperationException>(() => reg.Register(PeerRole.Shell, 0x7FFFFFF0));
        _ = created;
    }
}
