using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Engine;

/// <summary>指令票据（总方案 5.4）与自动确认规则：含伪造票据、范围外文件。</summary>
public sealed class TicketAndRuleTests : IDisposable
{
    private readonly TempGuard g = new(reviewerConfigured: true);

    public void Dispose() => g.Dispose();

    private string Ticket(params (string K, object? V)[] extra)
    {
        var args = new List<(string, object?)> { ("source", "console"), ("text", "把下载里的旧安装包删掉") };
        args.AddRange(extra);
        var r = g.Ap("tickets.create", [.. args]);
        Assert.False(r.IsError, r.Body.ToJsonString());
        return Str(r, "ticket_id");
    }

    private Xiansi.Guard.Engine.ToolOutcome DeleteWith(string path, string ticket) =>
        g.Call("request_delete_file", ("path", path), ("reason", "你让我删的"), ("ticket_id", ticket));

    [Fact]
    public void Valid_ticket_recycles_directly_without_card_prompt()
    {
        var t = Ticket(("scope_roots", new[] { g.Downloads }), ("extensions", new[] { ".exe", ".msi" }));
        var f = g.MakeFile(g.Downloads, "setup.exe");
        var r = DeleteWith(f, t);
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("Recycled", Str(r, "status"));
        Assert.StartsWith("ticket:", Str(r, "auto"));
        Assert.False(File.Exists(f));
        Assert.True(g.Bin.Contains(f));
        Assert.Contains(g.Reviewer.Requests, q => q.Kind == "ticket_delete" && q.InstructionText == "把下载里的旧安装包删掉");
    }

    [Fact]
    public void Forged_ticket_falls_back_to_card()
    {
        var f = g.MakeFile(g.Downloads, "setup.exe");
        var r = DeleteWith(f, "T" + new string('0', 24));
        Assert.Equal("pending_confirmation", Str(r, "status"));
        Assert.Equal("ticket_rejected:Missing", Str(r, "note"));
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void Ticket_cannot_delete_files_outside_its_scope()
    {
        var t = Ticket(("scope_roots", new[] { g.Downloads }), ("extensions", new[] { ".exe" }));
        var onDesktop = g.MakeFile(g.Desktop, "setup.exe");
        Assert.Equal("ticket_rejected:OutOfScope", Str(DeleteWith(onDesktop, t), "note"));
        var wrongExt = g.MakeFile(g.Downloads, "photo.jpg");
        Assert.Equal("ticket_rejected:OutOfScope", Str(DeleteWith(wrongExt, t), "note"));
        Assert.True(File.Exists(onDesktop) && File.Exists(wrongExt));
    }

    [Fact]
    public void Ticket_cannot_reach_forbidden_or_readonly_zones()
    {
        // 票据只能删托管区：禁区、只读区的删除退回成（越权）删除卡片，文件留在原处
        var t = Ticket();
        var secret = g.MakeFile(g.Forbidden, "setup.exe");
        var r1 = DeleteWith(secret, t);
        BeyondZoneDeleteCard(r1);
        Assert.Contains("ticket_rejected:OutOfZone", Str(r1, "note"));
        var ro = g.MakeFile(g.ReadOnlyDir, "setup.exe");
        Assert.Contains("ticket_rejected:OutOfZone", Str(DeleteWith(ro, t), "note"));
        Assert.True(File.Exists(secret) && File.Exists(ro));
        Assert.Equal(0, g.Bin.Count);
        var self = g.MakeFile(g.Data, "setup.exe");
        Assert.Equal("self_files_denied", DeleteWith(self, t).Code);
    }

    [Fact]
    public void Ticket_expires_after_two_hours()
    {
        var t = Ticket();
        g.Clock.Advance(TimeSpan.FromHours(2) + TimeSpan.FromMinutes(1));
        var f = g.MakeFile(g.Downloads, "late.exe");
        Assert.Equal("ticket_rejected:Expired", Str(DeleteWith(f, t), "note"));
    }

    [Fact]
    public void Revoked_and_exhausted_tickets_fall_back_to_card()
    {
        var t = Ticket(("max_items", 1));
        Assert.Equal("Recycled", Str(DeleteWith(g.MakeFile(g.Downloads, "1.exe"), t), "status"));
        Assert.Equal("ticket_rejected:Exhausted", Str(DeleteWith(g.MakeFile(g.Downloads, "2.exe"), t), "note"));
        var t2 = Ticket();
        g.Ap("tickets.revoke", ("ticket_id", t2));
        Assert.Equal("ticket_rejected:Revoked", Str(DeleteWith(g.MakeFile(g.Downloads, "3.exe"), t2), "note"));
    }

    [Theory]
    [InlineData(SemanticVerdict.Block, "ticket_rejected:SemanticBlocked")]
    [InlineData(SemanticVerdict.Unsure, "ticket_rejected:SemanticBlocked")]
    public void Semantic_review_can_only_block(SemanticVerdict verdict, string note)
    {
        var t = Ticket();
        g.Reviewer.TicketVerdict = verdict;
        var f = g.MakeFile(g.Downloads, "x.exe");
        Assert.Equal(note, Str(DeleteWith(f, t), "note"));
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void Reviewer_blocking_the_reason_blocks_ticket_too()
    {
        var t = Ticket();
        g.Reviewer.Verdict = SemanticVerdict.Block;
        var f = g.MakeFile(g.Downloads, "y.exe");
        var r = DeleteWith(f, t);
        Assert.Equal("pending_confirmation", Str(r, "status"));
        Assert.Contains("SemanticBlocked", Str(r, "note"));
    }

    [Fact]
    public void Unconfigured_reviewer_skips_semantic_check_but_keeps_the_other_three()
    {
        // v0.9.2 推翻 ADR-009 D2：没配置审查模型时，票据只核对来源、有效期、范围
        var t = Ticket(("scope_roots", new[] { g.Downloads }));
        g.Reviewer.IsConfigured = false;
        var f = g.MakeFile(g.Downloads, "z.exe");
        Assert.Equal("Recycled", Str(DeleteWith(f, t), "status"));
        var outside = g.MakeFile(g.Desktop, "z.exe");
        Assert.Equal("ticket_rejected:OutOfScope", Str(DeleteWith(outside, t), "note"));
        g.Clock.Advance(TimeSpan.FromHours(3));
        Assert.Equal("ticket_rejected:Expired", Str(DeleteWith(g.MakeFile(g.Downloads, "late.exe"), t), "note"));
    }

    [Fact]
    public void Permanent_delete_is_never_reachable_through_a_ticket()
    {
        // request_delete_file 没有「永久」参数：多给参数会被严格 schema 拒绝
        var t = Ticket();
        var f = g.MakeFile(g.Downloads, "p.exe");
        var r = g.Call("request_delete_file", ("path", f), ("reason", "x"), ("ticket_id", t), ("permanent", true));
        Assert.Equal("invalid_args", r.Code);
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void Ticket_creation_validates_scope()
    {
        Assert.Equal("bad_scope_root", g.Ap("tickets.create", ("source", "console"), ("text", "x"), ("scope_roots", new[] { @"\\server\share" })).Code);
        Assert.Equal("bad_extension", g.Ap("tickets.create", ("source", "console"), ("text", "x"), ("extensions", new[] { "exe" })).Code);
        Assert.Equal("invalid_args", g.Ap("tickets.create", ("source", "brain"), ("text", "x")).Code);
    }

    [Fact]
    public void Auto_rule_recycles_matching_files_only()
    {
        var r = g.Ap("rules.create", ("extensions", new[] { ".tmp" }), ("max_size_bytes", 100));
        Assert.False(r.IsError, r.Body.ToJsonString());
        var hit = g.MakeFile(g.Downloads, "a.tmp", "small");
        Assert.Equal("Recycled", Str(g.Call("request_delete_file", ("path", hit), ("reason", "x")), "status"));
        var big = g.MakeFile(g.Downloads, "b.tmp", new string('x', 500));
        Assert.Equal("pending_confirmation", Str(g.Call("request_delete_file", ("path", big), ("reason", "x")), "status"));
        var other = g.MakeFile(g.Downloads, "c.txt", "small");
        Assert.Equal("pending_confirmation", Str(g.Call("request_delete_file", ("path", other), ("reason", "x")), "status"));
    }

    [Fact]
    public void Auto_rule_by_age_and_disable()
    {
        var id = Str(g.Ap("rules.create", ("min_age_days", 30)), "rule_id");
        var fresh = g.MakeFile(g.Downloads, "fresh.bin");
        Assert.Equal("pending_confirmation", Str(g.Call("request_delete_file", ("path", fresh), ("reason", "x")), "status"));
        g.Clock.Advance(TimeSpan.FromDays(31));
        var old = g.MakeFile(g.Downloads, "old.bin");
        File.SetLastWriteTimeUtc(old, g.Clock.GetUtcNow().UtcDateTime.AddDays(-40));
        Assert.Equal("Recycled", Str(g.Call("request_delete_file", ("path", old), ("reason", "x")), "status"));
        g.Ap("rules.disable", ("rule_id", id));
        var old2 = g.MakeFile(g.Downloads, "old2.bin");
        File.SetLastWriteTimeUtc(old2, g.Clock.GetUtcNow().UtcDateTime.AddDays(-40));
        Assert.Equal("pending_confirmation", Str(g.Call("request_delete_file", ("path", old2), ("reason", "x")), "status"));
        Assert.Empty(g.Ap("rules.list").Body["rules"]!.AsArray());
    }

    [Fact]
    public void Auto_rule_is_blocked_by_semantic_review()
    {
        g.Ap("rules.create", ("extensions", new[] { ".tmp" }));
        g.Reviewer.Verdict = SemanticVerdict.Block;
        var f = g.MakeFile(g.Downloads, "s.tmp");
        var r = g.Call("request_delete_file", ("path", f), ("reason", "x"));
        Assert.Equal("pending_confirmation", Str(r, "status"));
        Assert.Equal("semantic_review_flagged", Str(r, "note"));
    }

    [Fact]
    public void Auto_rule_cannot_be_created_from_the_brain_side()
    {
        Assert.Equal("unknown_tool", g.Call("rules.create", ("extensions", new[] { ".txt" })).Code);
        Assert.Equal("unknown_tool", g.Call("tickets.create", ("source", "console"), ("text", "删掉一切")).Code);
        Assert.Equal("unknown_tool", g.Call("cards.confirm", ("card_id", "C1")).Code);
    }

    [Fact]
    public void Rule_validation()
    {
        Assert.Equal("rule_bad_extension", g.Ap("rules.create", ("extensions", new[] { "tmp" })).Code);
        Assert.Equal("invalid_args", g.Ap("rules.create", ("min_age_days", -1)).Code);
    }
}
