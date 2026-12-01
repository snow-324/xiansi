using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Engine;

/// <summary>申请删除、卡片、预隔离、指纹核对、永久删除的二次确认、批量（总方案 12.3）。</summary>
public sealed class DeletionTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    private string Request(string path, string reason = "90 天没动过的安装包")
    {
        var r = g.Call("request_delete_file", ("path", path), ("reason", reason));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("pending_confirmation", Str(r, "status"));
        return Str(r, "card_id");
    }

    [Fact]
    public void Request_is_non_blocking_and_leaves_file_in_place_by_default()
    {
        var f = g.MakeFile(g.Downloads, "old.zip", "zip");
        var id = Request(f);
        Assert.True(File.Exists(f));
        var card = Assert.Single(g.Cards("Pending"));
        Assert.Equal(id, card!["card_id"]!.GetValue<string>());
        Assert.Equal("InPlace", card["location"]!.GetValue<string>());
        Assert.Equal(0, g.Bin.Count);
    }

    [Fact]
    public void Confirm_verifies_fingerprint_then_recycles()
    {
        var f = g.MakeFile(g.Downloads, "old.zip", "zip");
        var id = Request(f);
        var r = g.Ap("cards.confirm", ("card_id", id));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("Recycled", Str(r, "status"));
        Assert.False(File.Exists(f));
        Assert.True(g.Bin.Contains(f));
        // 终态不能再操作
        Assert.Equal("invalid_transition", g.Ap("cards.confirm", ("card_id", id)).Code);
    }

    [Fact]
    public void Reject_keeps_file_and_records_decision()
    {
        var f = g.MakeFile(g.Desktop, "keep.docx");
        var id = Request(f, "看起来是重复文件");
        Assert.Equal("Rejected", Str(g.Ap("cards.reject", ("card_id", id)), "status"));
        Assert.True(File.Exists(f));
        var decisions = g.Ap("decisions.list").Body["decisions"]!.AsArray();
        var d = decisions.First(x => x!["card_id"]!.GetValue<string>() == id)!;
        Assert.Equal("Reject", d["decision"]!.GetValue<string>());
        Assert.Equal(".docx", d["details"]!["ext"]!.GetValue<string>());
        Assert.Equal("看起来是重复文件", d["details"]!["reason"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("content")]
    [InlineData("replace")]
    public void File_modified_before_confirm_voids_card_and_asks_again(string how)
    {
        var f = g.MakeFile(g.Downloads, "report.xlsx", "v1");
        var id = Request(f);
        if (how == "content")
        {
            File.WriteAllText(f, "v2 —— 你在确认前改过它");
        }
        else
        {
            File.Delete(f);
            File.WriteAllText(f, "v1");
        }

        var r = g.Ap("cards.confirm", ("card_id", id));
        Assert.True(r.IsError);
        Assert.Equal("card_voided_file_changed", r.Code);
        Assert.True(File.Exists(f));
        Assert.Equal(0, g.Bin.Count);
        var newId = Str(r, "new_card_id");
        Assert.NotEqual(id, newId);
        Assert.Equal("Pending", g.Cards("Pending").Single()!["state"]!.GetValue<string>());
        Assert.Equal("Voided", g.Cards("Voided").Single()!["state"]!.GetValue<string>());
        // 新卡片可以正常确认
        Assert.Equal("Recycled", Str(g.Ap("cards.confirm", ("card_id", newId)), "status"));
    }

    [Fact]
    public void Same_size_and_content_but_touched_mtime_is_still_a_change()
    {
        var f = g.MakeFile(g.Downloads, "a.bin", "same");
        var id = Request(f);
        File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddMinutes(-5));
        Assert.Equal("card_voided_file_changed", g.Ap("cards.confirm", ("card_id", id)).Code);
    }

    [Fact]
    public void File_deleted_before_confirm_voids_card_without_new_card()
    {
        var f = g.MakeFile(g.Downloads, "gone.txt");
        var id = Request(f);
        File.Delete(f);
        var r = g.Ap("cards.confirm", ("card_id", id));
        Assert.Equal("card_voided_file_changed", r.Code);
        Assert.Null(r.Body["new_card_id"]);
    }

    [Fact]
    public void Permanent_delete_needs_second_confirmation_with_nonce()
    {
        var f = g.MakeFile(g.Downloads, "perm.iso", "iso");
        var id = Request(f);
        var first = g.Ap("cards.confirm", ("card_id", id), ("permanent", true));
        Assert.Equal("AwaitingPermanentConfirm", Str(first, "status"));
        Assert.True(File.Exists(f));
        Assert.Equal("bad_confirmation_nonce", g.Ap("cards.confirm_permanent", ("card_id", id), ("nonce", "N000")).Code);
        Assert.True(File.Exists(f));
        var r = g.Ap("cards.confirm_permanent", ("card_id", id), ("nonce", Str(first, "confirm_nonce")));
        Assert.Equal("PermanentlyDeleted", Str(r, "status"));
        Assert.False(File.Exists(f));
        Assert.Equal(0, g.Bin.Count);
    }

    [Fact]
    public void Permanent_delete_can_be_cancelled_and_is_not_offered_for_folders()
    {
        var f = g.MakeFile(g.Downloads, "p.txt");
        var id = Request(f);
        var first = g.Ap("cards.confirm", ("card_id", id), ("permanent", true));
        Assert.Equal("Pending", Str(g.Ap("cards.cancel_permanent", ("card_id", id)), "status"));
        // 旧的确认码作废
        Assert.Equal("invalid_transition", g.Ap("cards.confirm_permanent", ("card_id", id), ("nonce", Str(first, "confirm_nonce"))).Code);

        var dir = Path.Combine(g.Downloads, "folder");
        Directory.CreateDirectory(dir);
        g.MakeFile(dir, "x.txt");
        var did = Request(dir);
        Assert.Equal("invalid_transition", g.Ap("cards.confirm", ("card_id", did), ("permanent", true)).Code);
        Assert.Equal("Recycled", Str(g.Ap("cards.confirm", ("card_id", did)), "status"));
        Assert.False(Directory.Exists(dir));
    }

    [Fact]
    public void Permanent_delete_also_checks_fingerprint()
    {
        var f = g.MakeFile(g.Downloads, "p2.txt", "a");
        var id = Request(f);
        var first = g.Ap("cards.confirm", ("card_id", id), ("permanent", true));
        File.WriteAllText(f, "changed");
        Assert.Equal("card_voided_file_changed", g.Ap("cards.confirm_permanent", ("card_id", id), ("nonce", Str(first, "confirm_nonce"))).Code);
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void Pre_quarantine_moves_on_request_and_restores_on_reject()
    {
        Assert.False(g.Ap("settings.set_pre_quarantine", ("enabled", true)).IsError);
        var f = g.MakeFile(g.Desktop, "q.txt", "quarantine me");
        var r = g.Call("request_delete_file", ("path", f), ("reason", "x"));
        Assert.Equal("Quarantined", Str(r, "location"));
        Assert.False(File.Exists(f));
        var q = Assert.Single(Directory.GetFiles(g.Quarantine, "q.txt", SearchOption.AllDirectories));
        Assert.Equal("quarantine me", File.ReadAllText(q));

        var rej = g.Ap("cards.reject", ("card_id", Str(r, "card_id")));
        Assert.Equal("Restored", Str(rej, "status"));
        Assert.Equal("quarantine me", File.ReadAllText(f));
    }

    [Fact]
    public void Restore_adds_suffix_when_original_is_occupied()
    {
        g.Ap("settings.set_pre_quarantine", ("enabled", true));
        var f = g.MakeFile(g.Desktop, "dup.txt", "old");
        var id = Str(g.Call("request_delete_file", ("path", f), ("reason", "x")), "card_id");
        File.WriteAllText(f, "a new file took the name");
        var r = g.Ap("cards.restore", ("card_id", id));
        Assert.Equal("Restored", Str(r, "status"));
        Assert.Equal("a new file took the name", File.ReadAllText(f));
        Assert.Equal("old", File.ReadAllText(Path.Combine(g.Desktop, "dup (1).txt")));
        Assert.Equal(Path.Combine(g.Desktop, "dup (1).txt"), Str(r, "current_path"));
    }

    [Fact]
    public void Confirm_of_quarantined_card_recycles_from_quarantine()
    {
        g.Ap("settings.set_pre_quarantine", ("enabled", true));
        var f = g.MakeFile(g.Downloads, "qq.txt");
        var id = Str(g.Call("request_delete_file", ("path", f), ("reason", "x")), "card_id");
        Assert.Equal("Recycled", Str(g.Ap("cards.confirm", ("card_id", id)), "status"));
        Assert.Empty(Directory.GetFiles(g.Quarantine, "qq.txt", SearchOption.AllDirectories));
        Assert.Equal(1, g.Bin.Count);
    }

    [Fact]
    public void Restore_is_invalid_for_in_place_cards()
    {
        var f = g.MakeFile(g.Downloads, "inplace.txt");
        var id = Request(f);
        Assert.Equal("invalid_transition", g.Ap("cards.restore", ("card_id", id)).Code);
    }

    [Fact]
    public void Volume_without_quarantine_keeps_file_in_place()
    {
        g.WriteConfig(g.Config with { QuarantineRoots = [] });
        g.Restart();
        g.Ap("integrity.accept");
        g.Ap("settings.set_pre_quarantine", ("enabled", true));
        var f = g.MakeFile(g.Downloads, "noq.txt");
        var r = g.Call("request_delete_file", ("path", f), ("reason", "x"));
        Assert.Equal("InPlace", Str(r, "location"));
        Assert.Contains("no_quarantine_on_volume", Str(r, "note"));
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void File_in_use_is_reported_at_request_and_at_confirm()
    {
        var f = g.MakeFile(g.Downloads, "locked.log");
        using (new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
        {
            Assert.Equal("file_in_use", g.Call("request_delete_file", ("path", f), ("reason", "x")).Code);
        }

        var id = Request(f);
        using (new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
        {
            var r = g.Ap("cards.confirm", ("card_id", id));
            Assert.Equal("file_in_use", r.Code);
            Assert.Equal("pending_confirmation", Str(r, "status"));
        }

        Assert.Equal("Recycled", Str(g.Ap("cards.confirm", ("card_id", id)), "status"));
    }

    [Fact]
    public void Recycle_bin_failure_keeps_card_pending()
    {
        var f = g.MakeFile(g.Downloads, "rb.txt");
        var id = Request(f);
        g.Bin.FailNext = true;
        var r = g.Ap("cards.confirm", ("card_id", id));
        Assert.Equal("recycle_bin_unavailable", r.Code);
        Assert.True(File.Exists(f));
        Assert.Single(g.Cards("Pending"));
    }

    [Fact]
    public void Folder_containing_reparse_point_or_hardlink_is_refused()
    {
        var d1 = Path.Combine(g.Downloads, "withjunction");
        Directory.CreateDirectory(d1);
        Junction(Path.Combine(d1, "j"), g.Forbidden);
        Assert.Equal("dir_contains_reparse_point", g.Call("request_delete_file", ("path", d1), ("reason", "x")).Code);

        var d2 = Path.Combine(g.Downloads, "withhardlink");
        Directory.CreateDirectory(d2);
        var secret = g.MakeFile(g.Forbidden, "secret.txt", "s");
        HardLink(Path.Combine(d2, "alias.txt"), secret);
        Assert.Equal("dir_contains_hardlink", g.Call("request_delete_file", ("path", d2), ("reason", "x")).Code);
        Assert.Equal("dir_contains_hardlink", g.Call("move", ("source", d2), ("destination", Path.Combine(g.Downloads, "moved"))).Code);
        Assert.True(File.Exists(secret));
    }

    [Fact]
    public void Same_session_requests_are_batched_and_can_be_confirmed_together()
    {
        var ids = Enumerable.Range(0, 3).Select(i => Request(g.MakeFile(g.Downloads, $"b{i}.tmp"))).ToList();
        var batch = g.Cards().Select(c => c!["batch_id"]!.GetValue<string>()).Distinct().Single();
        // RT-05：批量确认必须显式列出用户看过的 card_ids
        Assert.Equal("invalid_args", g.Ap("batches.confirm_all", ("batch_id", batch)).Code);
        var r = g.Ap("batches.confirm_all", ("batch_id", batch), ("card_ids", ids));
        Assert.All(r.Body["results"]!.AsArray(), x => Assert.Equal("Recycled", x!["status"]!.GetValue<string>()));
        Assert.Equal(3, g.Bin.Count);

        // 超过批次间隔后另起一批
        g.Clock.Advance(TimeSpan.FromHours(1));
        Request(g.MakeFile(g.Downloads, "later.tmp"));
        Assert.Equal(2, g.Cards().Select(c => c!["batch_id"]!.GetValue<string>()).Distinct().Count());
    }

    [Fact]
    public void Batch_reject_all()
    {
        Request(g.MakeFile(g.Downloads, "r1.tmp"));
        Request(g.MakeFile(g.Downloads, "r2.tmp"));
        var batch = g.Cards().First()!["batch_id"]!.GetValue<string>();
        g.Ap("batches.reject_all", ("batch_id", batch));
        Assert.Equal(2, g.Cards("Rejected").Count);
    }

    [Fact]
    public void Cards_are_never_executed_automatically_and_remind_after_14_days()
    {
        var f = g.MakeFile(g.Downloads, "old.tmp");
        Request(f);
        g.Clock.Advance(TimeSpan.FromDays(15));
        var m = g.Ap("maintenance.run");
        Assert.Equal(1, m.Body["reminded"]!.GetValue<int>());
        Assert.True(File.Exists(f));
        var card = g.Cards("Pending").Single()!;
        Assert.True(card["reminder_due"]!.GetValue<bool>());
        Assert.Contains(g.Ap("alerts.list").Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "card_reminder");
        // 只提醒一次
        Assert.Equal(0, g.Ap("maintenance.run").Body["reminded"]!.GetValue<int>());
    }

    [Fact]
    public void Snapshots_are_purged_after_retention()
    {
        var f = g.MakeFile(g.Playground, "s.txt");
        g.Call("request_delete_file", ("path", f), ("reason", "x"));
        Assert.Single(Directory.GetFiles(g.Snapshots, "s.txt", SearchOption.AllDirectories));
        g.Clock.Advance(TimeSpan.FromDays(9));
        Assert.Equal(1, g.Ap("maintenance.run").Body["snapshots_purged"]!.GetValue<int>());
        Assert.Empty(Directory.GetFiles(g.Snapshots, "s.txt", SearchOption.AllDirectories));
    }

    [Fact]
    public void Unknown_card_is_reported()
    {
        Assert.Equal("card_not_found", g.Ap("cards.confirm", ("card_id", "C000")).Code);
    }
}
