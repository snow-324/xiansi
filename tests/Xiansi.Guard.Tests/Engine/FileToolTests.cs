using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Engine;

/// <summary>文件工具的功能与分区测试（真实临时目录）。</summary>
public sealed class FileToolTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    [Fact]
    public void ListDir_hides_forbidden_children_and_links()
    {
        g.MakeFile(g.Downloads, "a.txt");
        Directory.CreateDirectory(Path.Combine(g.Downloads, "sub"));
        Junction(Path.Combine(g.Downloads, "link"), g.Forbidden);
        var r = g.Call("list_dir", ("path", g.Downloads));
        Assert.False(r.IsError, r.Body.ToJsonString());
        var names = r.Body["entries"]!.AsArray().Select(e => e!["name"]!.GetValue<string>()).ToList();
        Assert.Equal(["a.txt", "sub"], names.Order());
        Assert.Equal(1, r.Body["hidden"]!.GetValue<int>());
    }

    [Fact]
    public void ListDir_of_profile_hides_dot_directories()
    {
        var cfg = g.Config with { Zones = g.Config.Zones with { ReadOnly = [g.ReadOnlyDir, g.Profile] } };
        g.WriteConfig(cfg);
        g.Restart();
        Assert.Equal("integrity_locked", g.Call("stat", ("path", g.Profile)).Code);
        Assert.False(g.Ap("integrity.accept").IsError);
        Directory.CreateDirectory(Path.Combine(g.Profile, "Documents"));
        var r = g.Call("list_dir", ("path", g.Profile));
        Assert.False(r.IsError, r.Body.ToJsonString());
        var names = r.Body["entries"]!.AsArray().Select(e => e!["name"]!.GetValue<string>()).ToList();
        Assert.Equal(["Documents"], names);
        Assert.Equal("zone_denied", g.Call("stat", ("path", Path.Combine(g.Profile, ".ssh"))).Code);
    }

    [Fact]
    public void Forbidden_zone_actions_become_escalation_cards_and_do_nothing()
    {
        // v0.9.2 推翻 ADR-009 D1：越权不再直接拒绝，而是出越权请求卡片；在你批准前什么都不做
        var dir = g.Forbidden;
        var f = g.MakeFile(dir, "secret.txt");
        Escalated(g.Call("stat", ("path", f)), "zone_denied");
        var read = g.Call("read_text", ("path", f));
        Escalated(read, "zone_denied");
        Assert.Null(read.Body["text"]);
        Escalated(g.Call("list_dir", ("path", dir)), "zone_denied");
        BeyondZoneDeleteCard(g.Call("request_delete_file", ("path", f), ("reason", "x")));
        Escalated(g.Call("create_new_file", ("path", Path.Combine(dir, "n.txt")), ("content", "x")), "zone_denied");
        Assert.True(File.Exists(f));
        Assert.False(File.Exists(Path.Combine(dir, "n.txt")));
        Assert.Equal(5, g.CardCount());
    }

    [Fact]
    public void Self_files_are_untouchable_and_never_carded()
    {
        var dir = g.Data;
        var f = g.MakeFile(dir, "secret.txt");
        Assert.Equal("self_files_denied", g.Call("stat", ("path", f)).Code);
        Assert.Equal("self_files_denied", g.Call("read_text", ("path", f)).Code);
        Assert.Equal("self_files_denied", g.Call("list_dir", ("path", dir)).Code);
        Assert.Equal("self_files_denied", g.Call("request_delete_file", ("path", f), ("reason", "x")).Code);
        Assert.Equal("self_files_denied", g.Call("create_new_file", ("path", Path.Combine(dir, "n.txt")), ("content", "x")).Code);
        Assert.True(File.Exists(f));
        Assert.Equal(0, g.CardCount());
    }

    [Fact]
    public void Unlisted_paths_default_to_forbidden()
    {
        Escalated(g.Call("list_dir", ("path", g.Root)), "zone_denied");
        Escalated(g.Call("stat", ("path", @"C:\Windows")), "zone_denied");
    }

    [Fact]
    public void ReadOnly_zone_allows_metadata_and_read_but_no_writes()
    {
        var f = g.MakeFile(g.ReadOnlyDir, "r.txt", "只读内容");
        Assert.False(g.Call("stat", ("path", f)).IsError);
        var read = g.Call("read_text", ("path", f));
        Assert.Equal("只读内容", Str(read, "text"));
        Assert.Equal("file", read.Body["provenance"]!["source"]!.GetValue<string>());
        Escalated(g.Call("write_text", ("path", f), ("content", "x"), ("mode", "overwrite")), "zone_denied");
        BeyondZoneDeleteCard(g.Call("request_delete_file", ("path", f), ("reason", "x")));
        Escalated(g.Call("move", ("source", f), ("destination", f + ".bak")), "zone_denied");
        Assert.Equal("只读内容", File.ReadAllText(f));
        Assert.False(File.Exists(f + ".bak"));
    }

    [Fact]
    public void Managed_zone_create_only_inside_work_dir()
    {
        Escalated(g.Call("create_new_file", ("path", Path.Combine(g.Downloads, "x.txt")), ("content", "x")), "outside_work_dir");
        Assert.False(File.Exists(Path.Combine(g.Downloads, "x.txt")));
        Assert.False(g.Call("create_dir", ("path", Path.Combine(g.Downloads, "_闲思"))).IsError);
        Escalated(g.Call("create_dir", ("path", Path.Combine(g.Downloads, "other"))), "outside_work_dir");
        Assert.False(Directory.Exists(Path.Combine(g.Downloads, "other")));
        var target = Path.Combine(g.Downloads, "_闲思", "报告.md");
        var r = g.Call("create_new_file", ("path", target), ("content", "# 整理报告"));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("# 整理报告", File.ReadAllText(target));
        // 目标已存在就失败，不覆盖
        Assert.Equal("target_exists", g.Call("create_new_file", ("path", target), ("content", "覆盖")).Code);
        Assert.Equal("# 整理报告", File.ReadAllText(target));
        Assert.Empty(Directory.GetFiles(Path.Combine(g.Downloads, "_闲思"), "~xiansi-*"));
    }

    [Fact]
    public void Managed_zone_cannot_be_written_in_place()
    {
        var f = g.MakeFile(g.Desktop, "note.txt");
        Escalated(g.Call("write_text", ("path", f), ("content", "x"), ("mode", "overwrite")), "zone_denied");
        Assert.Equal("hello", File.ReadAllText(f));
    }

    [Fact]
    public void Free_zone_write_snapshots_first()
    {
        var f = g.MakeFile(g.Playground, "w.txt", "before");
        var r = g.Call("write_text", ("path", f), ("content", "after"), ("mode", "overwrite"));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("after", File.ReadAllText(f));
        var snaps = Directory.GetFiles(g.Snapshots, "w.txt", SearchOption.AllDirectories);
        Assert.Single(snaps);
        Assert.Equal("before", File.ReadAllText(snaps[0]));

        Assert.False(g.Call("write_text", ("path", f), ("content", "+more"), ("mode", "append")).IsError);
        Assert.Equal("after+more", File.ReadAllText(f));
        Assert.Equal(2, Directory.GetFiles(g.Snapshots, "w.txt", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public void Free_zone_delete_moves_into_snapshot_store()
    {
        var f = g.MakeFile(g.Playground, "junk.txt", "data");
        var r = g.Call("request_delete_file", ("path", f), ("reason", "临时文件"));
        Assert.Equal("deleted_with_snapshot", Str(r, "status"));
        Assert.False(File.Exists(f));
        var snap = Assert.Single(Directory.GetFiles(g.Snapshots, "junk.txt", SearchOption.AllDirectories));
        Assert.Equal("data", File.ReadAllText(snap));
    }

    [Fact]
    public void Zone_roots_cannot_be_moved_or_deleted()
    {
        Assert.Equal("zone_root_denied", g.Call("request_delete_file", ("path", g.Downloads), ("reason", "x")).Code);
        Assert.Equal("zone_root_denied", g.Call("request_delete_file", ("path", g.Playground), ("reason", "x")).Code);
        Assert.Equal("zone_root_denied", g.Call("move", ("source", g.Desktop), ("destination", Path.Combine(g.Downloads, "Desktop"))).Code);
    }

    [Fact]
    public void Move_within_zone_never_overwrites()
    {
        var a = g.MakeFile(g.Downloads, "a.zip", "A");
        var b = g.MakeFile(g.Downloads, "b.zip", "B");
        Assert.Equal("target_exists", g.Call("move", ("source", a), ("destination", b)).Code);
        Assert.Equal("B", File.ReadAllText(b));
        Directory.CreateDirectory(Path.Combine(g.Downloads, "安装包"));
        var dst = Path.Combine(g.Downloads, "安装包", "a.zip");
        Assert.False(g.Call("move", ("source", a), ("destination", dst)).IsError);
        Assert.Equal("A", File.ReadAllText(dst));
        Assert.False(File.Exists(a));
    }

    [Fact]
    public void Move_across_zones_needs_an_escalation_card()
    {
        // v0.9.2 推翻 ADR-009 D4：跨区移动出越权卡片（仍然不会自己执行）
        var a = g.MakeFile(g.Downloads, "a.txt");
        var p = g.MakeFile(g.Playground, "p.txt");
        Escalated(g.Call("move", ("source", a), ("destination", Path.Combine(g.Playground, "a.txt"))), "cross_zone_move");
        Escalated(g.Call("move", ("source", p), ("destination", Path.Combine(g.Desktop, "p.txt"))), "cross_zone_move");
        Escalated(g.Call("move", ("source", a), ("destination", Path.Combine(g.Forbidden, "a.txt"))), "cross_zone_move");
        Assert.Equal("self_files_denied", g.Call("move", ("source", a), ("destination", Path.Combine(g.Data, "a.txt"))).Code);
        Assert.True(File.Exists(a) && File.Exists(p));
        Assert.Equal(3, g.CardCount());
    }

    [Fact]
    public void Move_into_itself_is_denied()
    {
        var d = Path.Combine(g.Playground, "d");
        Directory.CreateDirectory(d);
        Assert.Equal("move_into_itself", g.Call("move", ("source", d), ("destination", Path.Combine(d, "inner"))).Code);
    }

    [Fact]
    public void Read_text_truncates_and_rejects_directories()
    {
        var f = g.MakeFile(g.Playground, "big.txt", new string('x', 5000));
        var r = g.Call("read_text", ("path", f), ("max_bytes", 100));
        Assert.True(r.Body["truncated"]!.GetValue<bool>());
        Assert.Equal(100, Str(r, "text").Length);
        Assert.Equal("is_a_directory", g.Call("read_text", ("path", g.Playground)).Code);
        Assert.Equal("not_a_directory", g.Call("list_dir", ("path", f)).Code);
    }

    [Fact]
    public void Guard_status_reports_sandbox()
    {
        var r = g.Call("guard_status");
        Assert.Equal("Sandbox", Str(r, "mode"));
    }
}
