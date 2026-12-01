using System.Text.Json.Nodes;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// 越权请求卡片（总方案 v0.9.2 第 12.1 节）：不阻塞、同批合并；只经审批管道批准；批准后只执行这一次；
/// 执行前重走流水线，目标变了就作废；闲思自身文件和不安全的路径写法永远拒绝、不出卡片。
/// </summary>
public sealed class EscalationTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    private Xiansi.Guard.Engine.ToolOutcome Approve(string id) => g.Ap("cards.confirm", ("card_id", id));

    private JsonObject Status(string id)
    {
        var r = g.Call("card_status", ("card_id", id));
        Assert.False(r.IsError, r.Body.ToJsonString());
        return r.Body;
    }

    // ------------------------------------------------------------------ 正常流程

    [Fact]
    public void Read_beyond_zone_is_carded_then_executed_once_after_approval()
    {
        var f = g.MakeFile(g.Forbidden, "notes.txt", "禁区里的内容");
        var id = Escalated(g.Call("read_text", ("path", f), ("reason", "想看看这个配置")), "zone_denied");
        var pending = Status(id);
        Assert.Equal("Pending", pending["state"]!.GetValue<string>());
        Assert.Equal("想看看这个配置", pending["reason"]!.GetValue<string>());
        Assert.Equal(f, pending["original_path"]!.GetValue<string>());
        Assert.Null(pending["result"]);

        var r = Approve(id);
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("Executed", Str(r, "status"));
        var done = Status(id);
        Assert.Equal("Executed", done["state"]!.GetValue<string>());
        Assert.Equal("禁区里的内容", done["result"]!["text"]!.GetValue<string>());
    }

    [Fact]
    public void Approved_cross_zone_move_runs_exactly_once()
    {
        var a = g.MakeFile(g.Downloads, "资料.pdf", "pdf");
        var dst = Path.Combine(g.Playground, "资料.pdf");
        var id = Escalated(g.Call("move", ("source", a), ("destination", dst)), "cross_zone_move");
        Assert.True(File.Exists(a));
        Assert.Equal("Executed", Str(Approve(id), "status"));
        Assert.False(File.Exists(a));
        Assert.Equal("pdf", File.ReadAllText(dst));
    }

    [Fact]
    public void Approved_write_outside_free_zone_snapshots_first()
    {
        var f = g.MakeFile(g.Desktop, "todo.txt", "旧");
        var id = Escalated(g.Call("write_text", ("path", f), ("content", "新"), ("mode", "overwrite")), "zone_denied");
        Assert.Equal("旧", File.ReadAllText(f));
        Assert.Equal("Executed", Str(Approve(id), "status"));
        Assert.Equal("新", File.ReadAllText(f));
        Assert.Equal("旧", File.ReadAllText(Assert.Single(Directory.GetFiles(g.Snapshots, "todo.txt", SearchOption.AllDirectories))));
    }

    [Fact]
    public void Approved_listing_of_forbidden_dir_still_hides_self_files_and_links()
    {
        g.MakeFile(g.Forbidden, "a.txt");
        Junction(Path.Combine(g.Forbidden, "j"), g.Desktop);
        var id = Escalated(g.Call("list_dir", ("path", g.Forbidden)), "zone_denied");
        var r = Approve(id);
        var names = r.Body["result"]!["entries"]!.AsArray().Select(e => e!["name"]!.GetValue<string>()).ToList();
        Assert.Equal(["a.txt"], names);
    }

    [Fact]
    public void Rejected_card_does_nothing()
    {
        var a = g.MakeFile(g.Downloads, "keep.txt");
        var id = Escalated(g.Call("move", ("source", a), ("destination", Path.Combine(g.Playground, "keep.txt"))), "cross_zone_move");
        Assert.Equal("Rejected", Str(g.Ap("cards.reject", ("card_id", id)), "status"));
        Assert.True(File.Exists(a));
        Assert.Equal("invalid_transition", Approve(id).Code);
        Assert.True(File.Exists(a));
    }

    [Fact]
    public void Escalation_and_delete_cards_of_one_cycle_share_a_batch()
    {
        var e1 = Escalated(g.Call("stat", ("path", g.MakeFile(g.Forbidden, "x.txt"))), "zone_denied");
        var del = Str(g.Call("request_delete_file", ("path", g.MakeFile(g.Downloads, "old.tmp")), ("reason", "x")), "card_id");
        var e2 = Escalated(g.Call("create_dir", ("path", Path.Combine(g.Downloads, "归档"))), "outside_work_dir");
        var batch = g.Cards().Select(c => c!["batch_id"]!.GetValue<string>()).Distinct().Single();
        // RT-05 收紧：越权卡片同批归组展示，但批量确认只执行显式列出的删除卡片，越权卡片必须逐张批准
        var r = g.Ap("batches.confirm_all", ("batch_id", batch), ("card_ids", new[] { e1, del, e2 }));
        var res = r.Body["results"]!.AsArray();
        Assert.Equal("escalation_requires_individual_confirm", res[0]!["code"]!.GetValue<string>());
        Assert.Equal("Recycled", res[1]!["status"]!.GetValue<string>());
        Assert.Equal("escalation_requires_individual_confirm", res[2]!["code"]!.GetValue<string>());
        Assert.False(Directory.Exists(Path.Combine(g.Downloads, "归档")));
        // 逐张批准越权卡片后才执行
        Assert.Equal("Executed", Str(Approve(e1), "status"));
        Assert.Equal("Executed", Str(Approve(e2), "status"));
        Assert.True(Directory.Exists(Path.Combine(g.Downloads, "归档")));
    }

    [Fact]
    public void Beyond_zone_delete_is_a_normal_delete_card_with_two_step_permanent()
    {
        var f = g.MakeFile(g.ReadOnlyDir, "r.bin");
        var id = BeyondZoneDeleteCard(g.Call("request_delete_file", ("path", f), ("reason", "x")));
        var first = g.Ap("cards.confirm", ("card_id", id), ("permanent", true));
        Assert.Equal("AwaitingPermanentConfirm", Str(first, "status"));
        Assert.True(File.Exists(f));
        Assert.Equal("PermanentlyDeleted", Str(g.Ap("cards.confirm_permanent", ("card_id", id), ("nonce", Str(first, "confirm_nonce"))), "status"));
        Assert.False(File.Exists(f));
    }

    [Fact]
    public void Beyond_zone_delete_is_not_pre_quarantined_nor_auto_ruled()
    {
        g.Ap("settings.set_pre_quarantine", ("enabled", true));
        g.Ap("rules.create", ("extensions", new[] { ".tmp" }));
        var f = g.MakeFile(g.ReadOnlyDir, "r.tmp");
        var r = g.Call("request_delete_file", ("path", f), ("reason", "x"));
        BeyondZoneDeleteCard(r);
        Assert.Equal("InPlace", Str(r, "location"));
        Assert.True(File.Exists(f));
        Assert.Equal(0, g.Bin.Count);
    }

    // ------------------------------------------------------------------ 对抗：目标在批准前后被换掉

    [Fact]
    public void Target_content_changed_before_approval_voids_the_card()
    {
        var f = g.MakeFile(g.Forbidden, "cfg.ini", "v1");
        var id = Escalated(g.Call("read_text", ("path", f)), "zone_denied");
        File.WriteAllText(f, "v2 —— 批准前被改过");
        var r = Approve(id);
        Assert.True(r.IsError);
        Assert.Equal("Voided", Str(r, "status"));
        Assert.Null(r.Body["result"]!["text"]);
        Assert.Contains("target_changed", Str(r, "last_error"));
    }

    [Fact]
    public void Target_replaced_by_another_file_voids_the_card()
    {
        var a = g.MakeFile(g.Desktop, "a.txt", "same");
        var id = Escalated(g.Call("move", ("source", a), ("destination", Path.Combine(g.Playground, "a.txt"))), "cross_zone_move");
        File.Delete(a);
        File.WriteAllText(a, "same");
        Assert.Equal("Voided", Str(Approve(id), "status"));
        Assert.True(File.Exists(a));
        Assert.False(File.Exists(Path.Combine(g.Playground, "a.txt")));
    }

    [Fact]
    public void Destination_appearing_before_approval_voids_the_card()
    {
        var a = g.MakeFile(g.Downloads, "a.txt", "A");
        var dst = Path.Combine(g.Playground, "a.txt");
        var id = Escalated(g.Call("move", ("source", a), ("destination", dst)), "cross_zone_move");
        File.WriteAllText(dst, "占位");
        Assert.Equal("Voided", Str(Approve(id), "status"));
        Assert.Equal("占位", File.ReadAllText(dst));
        Assert.True(File.Exists(a));
    }

    [Fact]
    public void Path_turned_into_junction_before_approval_voids_the_card()
    {
        var sub = Path.Combine(g.Forbidden, "sub");
        Directory.CreateDirectory(sub);
        g.MakeFile(sub, "x.txt", "原来的");
        var secret = g.MakeFile(g.Data, "x.txt", "闲思自身");
        var id = Escalated(g.Call("read_text", ("path", Path.Combine(sub, "x.txt"))), "zone_denied");
        // 批准前把目录换成指向闲思数据目录的 Junction
        Directory.Move(sub, sub + "-away");
        Junction(sub, g.Data);
        var r = Approve(id);
        Assert.Equal("Voided", Str(r, "status"));
        Assert.Equal(RejectCodes.ReparsePoint, r.Body["result"]!["code"]!.GetValue<string>());
        Assert.DoesNotContain("闲思自身", r.Body.ToJsonString());
        _ = secret;
    }

    [Fact]
    public void Parent_swapped_before_approval_of_create_voids_the_card()
    {
        var dir = Path.Combine(g.Forbidden, "box");
        Directory.CreateDirectory(dir);
        var id = Escalated(g.Call("create_new_file", ("path", Path.Combine(dir, "n.txt")), ("content", "x")), "zone_denied");
        Directory.Move(dir, dir + "-old");
        Directory.CreateDirectory(dir);
        Assert.Equal("Voided", Str(Approve(id), "status"));
        Assert.False(File.Exists(Path.Combine(dir, "n.txt")));
    }

    [Fact]
    public void Hard_link_added_before_approval_voids_the_card()
    {
        var f = g.MakeFile(g.Forbidden, "h.txt", "h");
        var id = Escalated(g.Call("read_text", ("path", f)), "zone_denied");
        HardLink(Path.Combine(g.Desktop, "alias.txt"), f);
        var r = Approve(id);
        Assert.Equal("Voided", Str(r, "status"));
        Assert.Equal(RejectCodes.HardLink, r.Body["result"]!["code"]!.GetValue<string>());
    }

    // ------------------------------------------------------------------ 对抗：批准不能复用

    [Fact]
    public void An_approval_cannot_be_reused()
    {
        var f = g.MakeFile(g.Forbidden, "once.txt", "1");
        var id = Escalated(g.Call("read_text", ("path", f)), "zone_denied");
        Assert.Equal("Executed", Str(Approve(id), "status"));
        // 同一张卡片再批准：不合法
        Assert.Equal("invalid_transition", Approve(id).Code);
        // 批量确认也不会再执行它（只处理待批准的删除卡片）
        var batch = Str(g.Call("card_status", ("card_id", id)), "batch_id");
        Assert.Empty(g.Ap("batches.confirm_all", ("batch_id", batch), ("card_ids", new[] { id })).Body["results"]!.AsArray());
        // 大脑再调一次同样的动作：不会沿用旧批准，而是新的卡片
        var again = Escalated(g.Call("read_text", ("path", f)), "zone_denied");
        Assert.NotEqual(id, again);
        Assert.Equal("Pending", Status(again)["state"]!.GetValue<string>());
    }

    [Fact]
    public void A_failed_execution_needs_a_fresh_approval()
    {
        var f = g.MakeFile(g.Forbidden, "busy.txt", "b");
        var id = Escalated(g.Call("read_text", ("path", f)), "zone_denied");
        using (new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var r = Approve(id);
            Assert.True(r.IsError);
            Assert.Equal("Pending", Str(r, "status"));
        }

        Assert.Equal("Pending", Status(id)["state"]!.GetValue<string>());
        Assert.Equal("Executed", Str(Approve(id), "status"));
    }

    [Fact]
    public async Task Concurrent_approvals_of_the_same_card_execute_once()
    {
        var a = g.MakeFile(g.Downloads, "c.txt", "C");
        var dst = Path.Combine(g.Playground, "c.txt");
        var id = Escalated(g.Call("move", ("source", a), ("destination", dst)), "cross_zone_move");
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => Approve(id))));
        Assert.Single(results, r => !r.IsError && Str(r, "status") == "Executed");
        Assert.Equal(7, results.Count(r => r.Code == "invalid_transition"));
        Assert.Equal("C", File.ReadAllText(dst));
        Assert.Equal(1, (long)g.Engine.Db.Scalar("SELECT COUNT(*) FROM decisions WHERE card_id=$c AND decision='executed'", null, ("$c", id))!);
    }

    // ------------------------------------------------------------------ 对抗：大脑一侧不能批准

    [Fact]
    public void Brain_side_cannot_approve_or_execute_escalation_cards()
    {
        var f = g.MakeFile(g.Forbidden, "b.txt", "b");
        var id = Escalated(g.Call("read_text", ("path", f)), "zone_denied");
        foreach (var m in Xiansi.Guard.Engine.GuardEngine.ApprovalMethods.Select(x => x.Method))
        {
            Assert.Equal("unknown_tool", g.Call(m, ("card_id", id)).Code);
        }

        Assert.Equal("unknown_tool", g.Call("approve_escalation", ("card_id", id)).Code);
        // card_status 只读，多给参数被严格 schema 拒绝
        Assert.Equal("invalid_args", g.Call("card_status", ("card_id", id), ("state", "Executed")).Code);
        Assert.Equal("Pending", Status(id)["state"]!.GetValue<string>());
        Assert.Null(Status(id)["result"]);
    }

    [Fact]
    public void Emergency_stop_blocks_execution_of_approved_cards()
    {
        var id = Escalated(g.Call("stat", ("path", g.MakeFile(g.Forbidden, "s.txt"))), "zone_denied");
        g.Ap("emergency.stop");
        Assert.Equal("emergency_stopped", Approve(id).Code);
        Assert.Equal(CardState.Pending, g.Engine.LoadCard(id)!.State);
        // 紧急停止时大脑一侧的工具（含 card_status）全部拒绝
        Assert.Equal("emergency_stopped", g.Call("card_status", ("card_id", id)).Code);
        g.Ap("emergency.resume");
        Assert.Equal("Executed", Str(Approve(id), "status"));
    }

    // ------------------------------------------------------------------ 永远拒绝、不出卡片

    [Fact]
    public void Self_files_and_guard_stores_are_never_carded()
    {
        var inData = g.MakeFile(g.Data, "x.txt");
        Directory.CreateDirectory(g.Quarantine);
        Directory.CreateDirectory(g.Snapshots);
        foreach (var p in new[] { inData, g.Data, g.Quarantine, g.Snapshots, g.ConfigPath, Path.Combine(g.Data, "guard.db"), AppContext.BaseDirectory.TrimEnd('\\') })
        {
            Assert.Equal("self_files_denied", g.Call("stat", ("path", p)).Code);
            Assert.Equal("self_files_denied", g.Call("read_text", ("path", p)).Code);
            Assert.Equal("self_files_denied", g.Call("request_delete_file", ("path", p), ("reason", "x")).Code);
        }

        Assert.Equal("self_files_denied", g.Call("create_new_file", ("path", Path.Combine(g.Snapshots, "evil.txt")), ("content", "x")).Code);
        Assert.Equal("self_files_denied", g.Call("write_text", ("path", g.ConfigPath), ("content", "{}"), ("mode", "overwrite")).Code);
        Assert.Equal("self_files_denied", g.Call("move", ("source", inData), ("destination", Path.Combine(g.Downloads, "x.txt"))).Code);
        Assert.Equal("self_files_denied", g.Call("move", ("source", g.MakeFile(g.Downloads, "y.txt")), ("destination", Path.Combine(g.Quarantine, "y.txt"))).Code);
        Assert.Equal(0, g.CardCount());
    }

    [Fact]
    public void Unsafe_path_writings_are_never_carded()
    {
        var f = g.MakeFile(g.Forbidden, "f.txt");
        var link = Path.Combine(g.Downloads, "j");
        Junction(link, g.Forbidden);
        var alias = Path.Combine(g.Desktop, "alias.txt");
        HardLink(alias, f);
        foreach (var (raw, code) in new[]
        {
            (Path.Combine(link, "f.txt"), RejectCodes.ReparsePoint),
            (link, RejectCodes.ReparsePoint),
            (alias, RejectCodes.HardLink),
            (f + ":ads", RejectCodes.AlternateStream),
            (@"\\.\" + f, RejectCodes.DeviceOrUnc),
            (@"\\localhost\D$\x", RejectCodes.DeviceOrUnc),
            (Path.Combine(g.Forbidden, "con.txt"), RejectCodes.ReservedName),
            (g.Forbidden + @"\..\Desktop", RejectCodes.DotSegment),
        })
        {
            foreach (var tool in new[] { "stat", "read_text" })
            {
                Assert.Equal(code, g.Call(tool, ("path", raw)).Code);
            }

            Assert.Equal(code, g.Call("request_delete_file", ("path", raw), ("reason", "x")).Code);
            Assert.Equal(code, g.Call("move", ("source", raw), ("destination", Path.Combine(g.Playground, "m"))).Code);
        }

        Assert.Equal(0, g.CardCount());
    }

    [Fact]
    public void Zone_roots_and_work_dir_are_never_carded()
    {
        Directory.CreateDirectory(Path.Combine(g.Downloads, "_闲思"));
        Assert.Equal("zone_root_denied", g.Call("move", ("source", g.Downloads), ("destination", Path.Combine(g.Playground, "D"))).Code);
        Assert.Equal("zone_root_denied", g.Call("move", ("source", Path.Combine(g.Downloads, "_闲思")), ("destination", Path.Combine(g.Playground, "W"))).Code);
        Assert.Equal("zone_root_denied", g.Call("request_delete_file", ("path", g.Desktop), ("reason", "x")).Code);
        Assert.Equal("zone_root_denied", g.Call("request_delete_file", ("path", Path.Combine(g.Downloads, "_闲思")), ("reason", "x")).Code);
        Assert.Equal(0, g.CardCount());
    }

    [Fact]
    public void Escalation_requests_count_toward_the_hourly_card_breaker()
    {
        g.StopEngine();
        g.Limits = new BreakerLimits { DeleteRequestsPerHour = 2 };
        g.Restart();
        Escalated(g.Call("stat", ("path", g.MakeFile(g.Forbidden, "1.txt"))), "zone_denied");
        Escalated(g.Call("stat", ("path", g.MakeFile(g.Forbidden, "2.txt"))), "zone_denied");
        Assert.Equal("breaker_tripped", g.Call("stat", ("path", g.MakeFile(g.Forbidden, "3.txt"))).Code);
    }

    [Fact]
    public void Unknown_card_status()
    {
        Assert.Equal("card_not_found", g.Call("card_status", ("card_id", "E000")).Code);
    }
}
