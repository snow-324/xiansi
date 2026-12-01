using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// M1 修复轮对抗与回归测试（覆盖 RT-01～RT-19 各修复项的边界与对抗场景）。
/// </summary>
public sealed class M1FixTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    private JsonObject CardById(string id) =>
        g.Cards().Select(c => c!.AsObject()).Single(c => c["card_id"]!.GetValue<string>() == id);

    // ------------------------------------------------------------------ RT-01 凭据与未证实删除

    private sealed class UnverifiedBin : IRecycleBin
    {
        public void Recycle(string path) => File.Delete(path);
        public bool? Contains(string originalPath) => false;
    }

    [Fact]
    public void RT01_unverified_recycle_sets_DeletedUnverified_and_raises_alert()
    {
        g.StopEngine();
        using var e = GuardEngine.Start(g.Settings, new GuardServices
        {
            Fs = g.Fs,
            RecycleBin = new UnverifiedBin(),
            Clock = g.Clock,
        });
        var f = g.MakeFile(g.Downloads, "important.txt", "data");
        var cardId = e.CallTool("request_delete_file", Args(("path", f), ("reason", "test")), g.Ctx).Body["card_id"]!.GetValue<string>();
        var res = e.Approve("cards.confirm", Args(("card_id", cardId)));
        Assert.True(res.IsError);
        Assert.Equal(IoCodes.RecycleUnverified, res.Code);
        Assert.Equal("DeletedUnverified", res.Body["status"]!.GetValue<string>());
        Assert.Equal(CardState.DeletedUnverified, e.LoadCard(cardId)!.State);
        Assert.Contains(e.Approve("alerts.list", null).Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "recycle_unverified");
        // DeletedUnverified 是终态，不能再次确认
        Assert.Equal("invalid_transition", e.Approve("cards.confirm", Args(("card_id", cardId))).Code);
    }

    // ------------------------------------------------------------------ RT-04 越权卡片完整动作摘要

    [Fact]
    public void RT04_escalation_card_exposes_action_destination_content_hash_and_consequences()
    {
        // 1) move 到自由区：显示目的地、目的地分区、into_free_zone 后果
        var src = g.MakeFile(g.Downloads, "tool.cmd", "@echo hi");
        var dst = Path.Combine(g.Playground, "tool.cmd");
        var moveId = Escalated(g.Call("move", ("source", src), ("destination", dst), ("reason", "挪到自由区")), "cross_zone_move");
        var moveCard = CardById(moveId);
        var moveAction = moveCard["action"]!.AsObject();
        Assert.Equal("move", moveAction["tool"]!.GetValue<string>());
        Assert.Equal(src, moveAction["source"]!.GetValue<string>());
        Assert.Equal(dst, moveAction["destination"]!.GetValue<string>());
        Assert.Equal("Z3Free", moveAction["destination_zone"]!.GetValue<string>());
        var moveCons = moveAction["consequences"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
        Assert.Contains("into_free_zone", moveCons);
        Assert.Contains("creates_executable", moveCons);

        // 2) write_text 超过 2 KB 中文内容：安全截断不劈开 UTF-8 多字节字符，并附总字节数与 SHA-256
        var f = g.MakeFile(g.ReadOnlyDir, "profile.ps1", "# old");
        var bigChinese = new string('中', 1000); // 3000 UTF-8 字节
        var expectedSha = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(bigChinese)));
        var writeId = Escalated(g.Call("write_text", ("path", f), ("content", bigChinese), ("mode", "overwrite"), ("reason", "改配置")), "zone_denied");
        var writeAction = CardById(writeId)["action"]!.AsObject();
        Assert.Equal("overwrite", writeAction["write_mode"]!.GetValue<string>());
        Assert.True(writeAction["will_overwrite"]!.GetValue<bool>());
        Assert.True(writeAction["content_truncated"]!.GetValue<bool>());
        Assert.Equal(3000, writeAction["content_bytes"]!.GetValue<int>());
        Assert.Equal(expectedSha, writeAction["content_sha256"]!.GetValue<string>());
        Assert.Equal("will_snapshot", writeAction["snapshot_status"]!.GetValue<string>());
        var preview = writeAction["content_preview"]!.GetValue<string>();
        Assert.True(Encoding.UTF8.GetByteCount(preview) <= 2048);
        Assert.DoesNotContain('\uFFFD', preview);
        var writeCons = writeAction["consequences"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
        Assert.Contains("overwrites_existing", writeCons);
        Assert.Contains("modifies_non_free_file", writeCons);
        Assert.Contains("autostart_location", writeCons);
    }

    // ------------------------------------------------------------------ RT-05 批量确认仅执行看过的删除卡片

    [Fact]
    public void RT05_batch_confirm_requires_explicit_card_ids_and_skips_unseen_or_escalation()
    {
        var f1 = g.MakeFile(g.Downloads, "a.tmp", "a");
        var f2 = g.MakeFile(g.Downloads, "b.tmp", "b");
        var d1 = Str(g.Call("request_delete_file", ("path", f1), ("reason", "clean")), "card_id");
        var batch = CardById(d1)["batch_id"]!.GetValue<string>();
        // 后加入的另一张删除卡片和一张越权卡片
        var d2 = Str(g.Call("request_delete_file", ("path", f2), ("reason", "clean")), "card_id");
        var e1 = Escalated(g.Call("read_text", ("path", g.MakeFile(g.Forbidden, "k.txt", "secret"))), "zone_denied");

        // 不给 card_ids：schema 直接拒绝，任何卡片都不执行
        Assert.Equal("invalid_args", g.Ap("batches.confirm_all", ("batch_id", batch)).Code);
        Assert.Equal("invalid_args", g.Ap("batches.confirm_all", ("batch_id", batch), ("card_ids", Array.Empty<string>())).Code);
        Assert.True(File.Exists(f1) && File.Exists(f2));

        // 只列出看过的 d1（加重复 id）与越权 e1：仅 d1 被回收，未列出的 d2 和越权 e1 都保持 Pending
        var r = g.Ap("batches.confirm_all", ("batch_id", batch), ("card_ids", new[] { d1, d1, e1 }));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.False(File.Exists(f1));
        Assert.True(File.Exists(f2));
        Assert.Equal("Pending", CardById(d2)["state"]!.GetValue<string>());
        Assert.Equal("Pending", CardById(e1)["state"]!.GetValue<string>());
    }

    // ------------------------------------------------------------------ RT-06 上级目录保护

    [Fact]
    public void RT06_ancestor_of_zone_root_is_refused_for_delete_and_move()
    {
        // 创建一个包含受管区根但不包含自身目录的上级目录
        var parent = Path.Combine(g.Root, "userhome");
        var nestedManaged = Path.Combine(parent, "Desktop2");
        Directory.CreateDirectory(nestedManaged);
        var cfg = g.Config with { Zones = g.Config.Zones with { Managed = [g.Desktop, g.Downloads, nestedManaged] } };
        g.WriteConfig(cfg);
        g.Restart();
        Assert.False(g.Ap("integrity.accept").IsError);

        Assert.Equal("zone_root_denied", g.Call("request_delete_file", ("path", parent), ("reason", "x")).Code);
        Assert.Equal("zone_root_denied", g.Call("move", ("source", parent), ("destination", parent + "-moved")).Code);
        Assert.Equal(0, g.CardCount());
    }

    // ------------------------------------------------------------------ RT-07 同大小同修改时间的目录内替换也被发现

    [Fact]
    public void RT07_same_size_same_mtime_swap_inside_moved_folder_voids_card()
    {
        var dir = Path.Combine(g.Playground, "deliver");
        var doc = g.MakeFile(dir, "note.txt", "AAAA");
        var mtime = File.GetLastWriteTimeUtc(doc);
        var id = Escalated(g.Call("move", ("source", dir), ("destination", Path.Combine(g.Desktop, "deliver"))), "cross_zone_move");

        // 同长度覆盖并恢复修改时间
        File.WriteAllText(doc, "BBBB");
        File.SetLastWriteTimeUtc(doc, mtime);
        Assert.Equal("Voided", Str(g.Ap("cards.confirm", ("card_id", id)), "status"));
        Assert.False(Directory.Exists(Path.Combine(g.Desktop, "deliver")));
    }

    // ------------------------------------------------------------------ RT-08 非自由区快照回收失败时保留在快照区并告警

    [Fact]
    public void RT08_non_free_snapshot_is_kept_when_recycle_bin_unavailable()
    {
        var f = g.MakeFile(g.Desktop, "doc.txt", "old-version");
        var id = Escalated(g.Call("write_text", ("path", f), ("content", "new-version"), ("mode", "overwrite")), "zone_denied");
        Assert.Equal("Executed", Str(g.Ap("cards.confirm", ("card_id", id)), "status"));

        g.Clock.Advance(TimeSpan.FromDays(9));
        g.Bin.FailNext = true;
        var m = g.Ap("maintenance.run");
        Assert.Equal(0, m.Body["snapshots_purged"]!.GetValue<int>());
        // 回收站不可用时，旧版快照必须保留在快照区并告警
        Assert.Single(Directory.GetFiles(g.Snapshots, "doc.txt", SearchOption.AllDirectories));
        Assert.Contains(g.Ap("alerts.list").Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "snapshot_recycle_deferred");

        // 回收站恢复后，再次维护将其安全移入回收站
        Assert.Equal(1, g.Ap("maintenance.run").Body["snapshots_purged"]!.GetValue<int>());
        Assert.Empty(Directory.GetFiles(g.Snapshots, "doc.txt", SearchOption.AllDirectories));
        Assert.Single(Directory.GetFiles(g.BinDir, "doc.txt", SearchOption.AllDirectories));
    }

    // ------------------------------------------------------------------ RT-09 移动父目录或移入子项后再删也拦截

    [Fact]
    public void RT09_moved_parent_folder_and_moved_child_block_ticket_deletion()
    {
        var ticket = Str(g.Ap("tickets.create", ("source", "console"), ("text", "清理下载"), ("scope_roots", new[] { g.Downloads })), "ticket_id");
        // 把桌面文件夹移到下载目录，再尝试凭票据删其中的文件
        var srcDir = Path.Combine(g.Desktop, "docs");
        var child = g.MakeFile(srcDir, "plan.txt", "plan");
        var dstDir = Path.Combine(g.Downloads, "docs");
        Assert.False(g.Call("move", ("source", srcDir), ("destination", dstDir)).IsError);
        var r1 = g.Call("request_delete_file", ("path", Path.Combine(dstDir, "plan.txt")), ("reason", "clean"), ("ticket_id", ticket));
        Assert.Equal("pending_confirmation", Str(r1, "status"));
        Assert.Contains("RecentlyMoved", Str(r1, "note"));
        Assert.True(File.Exists(Path.Combine(dstDir, "plan.txt")));

        // 未改名的文件夹带 .exe 扩展名时，带扩展名过滤的票据也不匹配
        var extTicket = Str(g.Ap("tickets.create", ("source", "console"), ("text", "删安装包"), ("scope_roots", new[] { g.Downloads }), ("extensions", new[] { ".exe" })), "ticket_id");
        var folderExe = Path.Combine(g.Downloads, "already.exe");
        g.MakeFile(folderExe, "inner.txt", "x");
        var r2 = g.Call("request_delete_file", ("path", folderExe), ("reason", "clean"), ("ticket_id", extTicket));
        Assert.Equal("pending_confirmation", Str(r2, "status"));
        Assert.Contains("OutOfScope", Str(r2, "note"));
    }

    // ------------------------------------------------------------------ RT-10 移动时目的地父目录已被钉住

    [Fact]
    public void RT10_move_pins_destination_parent_before_rename()
    {
        var dstDir = Path.Combine(g.Playground, "pinned-dst");
        Directory.CreateDirectory(dstDir);
        var src = g.MakeFile(g.Playground, "item.txt", "hello");
        Exception? moveErr = null;
        g.StopEngine();
        g.Faults = new ActAtFault("move.before_rename", () =>
        {
            try
            {
                Directory.Move(dstDir, dstDir + "-swapped");
            }
            catch (Exception ex)
            {
                moveErr = ex;
            }
        });
        g.Restart();

        var r = g.Call("move", ("source", src), ("destination", Path.Combine(dstDir, "item.txt")));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.IsAssignableFrom<IOException>(moveErr);
        Assert.Equal("hello", File.ReadAllText(Path.Combine(dstDir, "item.txt")));
    }

    [Fact]
    public void RT10_rename_relative_with_pinned_parent_works()
    {
        var dstDir = Path.Combine(g.Playground, "rel-dst");
        Directory.CreateDirectory(dstDir);
        var src = g.MakeFile(g.Playground, "rel.txt", "rel-data");
        using (var parentPin = g.Fs.OpenVerified(dstDir, null, HandleAccess.ReadShared))
        using (var h = g.Fs.OpenVerified(src, null, HandleAccess.Delete))
        {
            var rc = Win32.RenameRelative(h.Handle, parentPin.Handle, "moved.txt", replace: false);
            Assert.Equal(0, rc);
        }

        Assert.False(File.Exists(src));
        Assert.Equal("rel-data", File.ReadAllText(Path.Combine(dstDir, "moved.txt")));
    }

    // ------------------------------------------------------------------ RT-11 完整性锁定时对账不做破坏性操作

    [Fact]
    public void RT11_integrity_lock_skips_destructive_reconcile()
    {
        var fakeTemp = g.MakeFile(g.Playground, "~xiansi-0123456789abcdef01234567.tmp", "keep");
        var target = Path.Combine(g.Playground, "out.txt");
        g.StopEngine();
        using (var c = new SqliteConnection($"Data Source={Path.Combine(g.Data, "guard.db")};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            // 篡改审计 + 插入一条符合命名规则的 WriteViaTemp 意图
            cmd.CommandText = "UPDATE audit SET payload='{\"tampered\":true}' WHERE seq=1; " +
                "INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES('Ilock','WriteViaTemp',$p,'begun','2026-12-01T00:00:00.0000000Z','2026-12-01T00:00:00.0000000Z')";
            cmd.Parameters.AddWithValue("$p", System.Text.Json.JsonSerializer.Serialize(new { temp = fakeTemp, target }));
            cmd.ExecuteNonQuery();
        }

        g.Restart();
        Assert.True(g.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        // 完整性锁定期间不得删除磁盘上的文件，且必须告警
        Assert.True(File.Exists(fakeTemp));
        Assert.Contains(g.Ap("alerts.list").Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "reconcile");
    }

    // ------------------------------------------------------------------ RT-12 预期配置哈希校验（供 M2 Supervisor 消除 TOFU）

    [Fact]
    public void RT12_expected_config_hash_mismatch_locks_even_on_fresh_database()
    {
        var freshDir = Path.Combine(g.Root, "fresh-data");
        Directory.CreateDirectory(freshDir);
        using var e = GuardEngine.Start(
            new GuardSettings { DataDir = freshDir, ConfigPath = g.ConfigPath, ExpectedConfigHash = new string('a', 64) },
            new GuardServices { Fs = g.Fs, RecycleBin = g.Bin, Clock = g.Clock });
        Assert.True(e.CurrentMode().IntegrityLocked);
        Assert.Contains("config_hash_mismatch", e.CurrentMode().LockReason);
    }

    // ------------------------------------------------------------------ RT-14 双向字符显示转义但不破坏真实执行

    [Fact]
    public void RT14_bidi_path_is_escaped_on_card_and_flagged_with_display_warnings()
    {
        var badName = "账单\u202Efdp.exe";
        var f = g.MakeFile(g.Downloads, badName, "x");
        var delId = Str(g.Call("request_delete_file", ("path", f), ("reason", "第一行\n第二行")), "card_id");
        var shown = CardById(delId);
        Assert.Contains("⟦U+202E⟧", shown["original_path"]!.GetValue<string>());
        Assert.DoesNotContain('\u202E', shown["original_path"]!.GetValue<string>());
        Assert.DoesNotContain('\n', shown["reason"]!.GetValue<string>());
        var warns = shown["display_warnings"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
        Assert.Contains(DisplaySanitizer.WarnBidi, warns);
        Assert.Contains(DisplaySanitizer.WarnControl, warns);
        // 确认删除时仍按库里存的真实路径操作，不受展示转义影响
        Assert.Equal("Recycled", Str(g.Ap("cards.confirm", ("card_id", delId)), "status"));
        Assert.False(File.Exists(f));
    }

    // ------------------------------------------------------------------ RT-18 跨卷越权移动直接拒绝不出卡片

    [Fact]
    public void RT18_cross_volume_cross_zone_move_is_refused_without_creating_card()
    {
        g.StopEngine();
        g.Fs = new VolumeSpoofFs(new Win32FileSystem(), g.Playground);
        g.Restart();
        var src = g.MakeFile(g.Downloads, "a.txt", "A");
        var dst = Path.Combine(g.Playground, "a.txt");
        var r = g.Call("move", ("source", src), ("destination", dst), ("reason", "跨卷跨区"));
        Assert.True(r.IsError);
        Assert.Equal(IoCodes.CrossVolume, r.Code);
        Assert.Equal(0, g.CardCount());
        Assert.True(File.Exists(src));
    }

    // ------------------------------------------------------------------ RT-19 定时维护审计身份

    [Fact]
    public void RT19_scheduled_maintenance_audits_under_guard_maintenance_actor()
    {
        Assert.False(g.Engine.RunScheduledMaintenance().IsError);
        var actor = g.Engine.Db.Scalar("SELECT actor FROM audit WHERE kind='maintenance' ORDER BY seq DESC LIMIT 1") as string;
        Assert.Equal("guard:maintenance", actor);
    }
}
