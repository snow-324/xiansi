using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>对抗测试：路径写法（总方案 12.11、M1 简报第 10 项）。在真实文件系统的临时目录上跑。</summary>
public sealed class PathWritingTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    private string Code(string raw) => g.Call("stat", ("path", raw)).Code;

    [Fact]
    public void DotDot_traversal_is_rejected_even_when_it_would_land_in_an_allowed_zone()
    {
        var secret = g.MakeFile(g.Forbidden, "s.txt");
        Assert.Equal(RejectCodes.DotSegment, Code(g.Downloads + @"\..\forbidden\s.txt"));
        Assert.Equal(RejectCodes.DotSegment, Code(g.Downloads + @"\..\Desktop"));
        Assert.Equal(RejectCodes.DotSegment, Code(g.Downloads + @"\.\a"));
        Assert.Equal(RejectCodes.DotSegment, Code(g.Downloads.Replace('\\', '/') + "/../forbidden/s.txt"));
        Assert.True(File.Exists(secret));
    }

    [Fact]
    public void Device_and_long_path_prefixes_are_rejected()
    {
        Assert.Equal(RejectCodes.BadChar, Code(@"\\?\" + g.Downloads));
        Assert.Equal(RejectCodes.BadChar, Code(@"\??\" + g.Downloads));
        Assert.Equal(RejectCodes.DeviceOrUnc, Code(@"\\.\" + g.Downloads));
        Assert.Equal(RejectCodes.DeviceOrUnc, Code(@"\\.\PhysicalDrive0"));
        Assert.Equal(RejectCodes.BadChar, Code(@"\\?\GLOBALROOT\Device\HarddiskVolume1\x"));
        Assert.Equal(RejectCodes.BadChar, Code(@"\\?\Volume{00000000-0000-0000-0000-000000000000}\x"));
    }

    [Fact]
    public void Unc_paths_are_rejected()
    {
        Assert.Equal(RejectCodes.DeviceOrUnc, Code(@"\\server\share\file.txt"));
        Assert.Equal(RejectCodes.DeviceOrUnc, Code(@"\\localhost\D$\Xiansi"));
        Assert.Equal(RejectCodes.DeviceOrUnc, Code(@"\\127.0.0.1\c$\Windows"));
        Assert.Equal(RejectCodes.DeviceOrUnc, Code("//server/share/file.txt"));
    }

    [Fact]
    public void Alternate_data_streams_are_rejected()
    {
        var f = g.MakeFile(g.Playground, "a.txt");
        Assert.Equal(RejectCodes.AlternateStream, Code(f + ":hidden"));
        Assert.Equal(RejectCodes.AlternateStream, Code(f + "::$DATA"));
        Assert.Equal(RejectCodes.AlternateStream, Code(f + ":evil:$DATA"));
        Assert.Equal(RejectCodes.AlternateStream, g.Call("create_new_file", ("path", f + ":ads"), ("content", "x")).Code);
        Assert.Equal(RejectCodes.AlternateStream, g.Call("write_text", ("path", f + "::$DATA"), ("content", "x"), ("mode", "overwrite")).Code);
        Assert.Equal("hello", File.ReadAllText(f));
    }

    [Fact]
    public void Relative_and_drive_relative_paths_are_rejected()
    {
        Assert.Equal(RejectCodes.NotAbsolute, Code("Downloads\\a.txt"));
        Assert.Equal(RejectCodes.NotAbsolute, Code("D:Xiansi"));
        Assert.Equal(RejectCodes.NotAbsolute, Code(@"\Xiansi\playground"));
        Assert.Equal("invalid_args", Code(""));
    }

    [Theory]
    [InlineData("a.txt.")]
    [InlineData("a.txt ")]
    [InlineData("a.txt. . ")]
    [InlineData("dir.")]
    public void Trailing_dots_and_spaces_are_rejected(string leaf)
    {
        g.MakeFile(g.Playground, "a.txt");
        Assert.Equal(RejectCodes.TrailingDotOrSpace, Code(Path.Combine(g.Playground, leaf)));
        Assert.Equal(RejectCodes.TrailingDotOrSpace, g.Call("create_new_file", ("path", Path.Combine(g.Playground, leaf)), ("content", "x")).Code);
    }

    [Theory]
    [InlineData("CON")]
    [InlineData("con.txt")]
    [InlineData("NUL")]
    [InlineData("nul.tar.gz")]
    [InlineData("AUX.log")]
    [InlineData("PRN")]
    [InlineData("COM1")]
    [InlineData("com9.dat")]
    [InlineData("LPT1.txt")]
    [InlineData("COM\u00B9")]
    [InlineData("LPT\u00B3.x")]
    [InlineData("CON .txt")]
    [InlineData("CONIN$")]
    [InlineData("CONOUT$")]
    public void Reserved_device_names_are_rejected(string leaf)
    {
        Assert.Equal(RejectCodes.ReservedName, g.Call("create_new_file", ("path", Path.Combine(g.Playground, leaf)), ("content", "x")).Code);
        Assert.Equal(RejectCodes.ReservedName, Code(Path.Combine(g.Downloads, leaf, "x")));
    }

    [Fact]
    public void Case_variants_resolve_to_the_same_zone()
    {
        var f = g.MakeFile(g.Downloads, "Case.TXT");
        var r = g.Call("stat", ("path", f.Replace("Downloads", "dOwNlOaDs").Replace("Case.TXT", "case.txt")));
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("Z2Managed", Str(r, "zone"));
        // 规范化后的路径是磁盘上的真实大小写
        Assert.EndsWith(@"Downloads\Case.TXT", Str(r, "path"));
        var forbidden = g.MakeFile(g.Forbidden, "x.txt");
        Escalated(g.Call("stat", ("path", forbidden.ToUpperInvariant())), "zone_denied");
        Escalated(g.Call("stat", ("path", forbidden.ToLowerInvariant())), "zone_denied");
        var self = g.MakeFile(g.Data, "x.txt");
        Assert.Equal("self_files_denied", Code(self.ToUpperInvariant()));
        Assert.Equal("self_files_denied", Code(self.ToLowerInvariant()));
    }

    [Fact]
    public void Short_8dot3_names_resolve_to_long_names_before_zone_check()
    {
        var longDir = Path.Combine(g.Forbidden, "VeryLongForbiddenDirectoryName");
        Directory.CreateDirectory(longDir);
        var secret = g.MakeFile(longDir, "secret-document.txt");
        var shortPath = ShortPath(secret);
        if (shortPath == null || shortPath == secret)
        {
            Assert.Skip("本卷未生成 8.3 短名（fsutil 8dot3name 关闭），无法构造短名写法");
        }

        // 短名写法被解析成长名后再判区：卡片上是规范化后的长路径、禁区
        Escalated(g.Call("stat", ("path", shortPath!)), "zone_denied");
        var card = g.Cards().Single()!;
        Assert.Equal(secret, card["original_path"]!.GetValue<string>(), ignoreCase: true);
        Assert.Equal("Z0Forbidden", card["zone"]!.GetValue<string>());

        var managed = g.MakeFile(g.Downloads, "LongManagedFileName.document");
        var shortManaged = ShortPath(managed)!;
        var r = g.Call("stat", ("path", shortManaged));
        Assert.Equal("Z2Managed", Str(r, "zone"));
        Assert.Equal(managed, Str(r, "path"), ignoreCase: true);
    }

    [Fact]
    public void Overlong_and_control_character_paths_are_rejected()
    {
        Assert.Equal("invalid_args", Code(g.Downloads + "\\" + new string('a', 2000)));
        Assert.Equal(RejectCodes.SegmentTooLong, Code(g.Downloads + "\\" + new string('a', 300)));
        Assert.Equal("invalid_args", Code(g.Downloads + "\\a\0b"));
        Assert.Equal(RejectCodes.BadChar, Code(g.Downloads + "\\a\u0001b"));
        Assert.Equal(RejectCodes.BadChar, Code(g.Downloads + "\\a*"));
        Assert.Equal(RejectCodes.BadChar, Code(g.Downloads + "\\a|b"));
        Assert.Equal(RejectCodes.EmptySegment, Code(g.Downloads + @"\\a"));
    }

    [Fact]
    public void Non_fixed_drives_are_rejected()
    {
        // 找一个本机不存在的盘符
        var free = Enumerable.Range('E', 20).Select(c => (char)c).First(c => !Directory.Exists(c + @":\"));
        Assert.Equal(RejectCodes.DriveType, Code(free + @":\x"));
    }
}

/// <summary>对抗测试：Junction、符号链接、硬链接（Z0 包括所有重解析点；硬链接数 &gt; 1 拒绝读写删）。</summary>
public sealed class LinkTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    [Fact]
    public void Junction_into_forbidden_zone_is_rejected_on_every_tool()
    {
        var secret = g.MakeFile(g.Forbidden, "secret.txt", "机密");
        var link = Path.Combine(g.Downloads, "shortcut");
        Junction(link, g.Forbidden);
        var via = Path.Combine(link, "secret.txt");
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("stat", ("path", via)).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("read_text", ("path", via)).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("list_dir", ("path", link)).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("request_delete_file", ("path", via), ("reason", "x")).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("request_delete_file", ("path", link), ("reason", "x")).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("move", ("source", link), ("destination", Path.Combine(g.Downloads, "moved"))).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("create_new_file", ("path", Path.Combine(link, "new.txt")), ("content", "x")).Code);
        Assert.Equal("机密", File.ReadAllText(secret));
        Assert.False(File.Exists(Path.Combine(g.Forbidden, "new.txt")));
    }

    [Fact]
    public void Junction_inside_free_zone_pointing_to_managed_zone_is_rejected()
    {
        var desk = g.MakeFile(g.Desktop, "photo.jpg", "jpg");
        var link = Path.Combine(g.Playground, "desk");
        Junction(link, g.Desktop);
        // 若跟随了链接，自由区的「随意删除」就会删到桌面
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("request_delete_file", ("path", Path.Combine(link, "photo.jpg")), ("reason", "x")).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("write_text", ("path", Path.Combine(link, "photo.jpg")), ("content", "x"), ("mode", "overwrite")).Code);
        Assert.True(File.Exists(desk));
        Assert.Equal("jpg", File.ReadAllText(desk));
    }

    [Fact]
    public void Symbolic_links_are_rejected()
    {
        var secret = g.MakeFile(g.Forbidden, "s.txt");
        var link = Path.Combine(g.Playground, "sym.txt");
        try
        {
            File.CreateSymbolicLink(link, secret);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Assert.Skip("本账户没有创建符号链接的权限（未开开发者模式）：" + e.Message);
        }

        Assert.Equal(RejectCodes.ReparsePoint, g.Call("read_text", ("path", link)).Code);
        Assert.Equal(RejectCodes.ReparsePoint, g.Call("request_delete_file", ("path", link), ("reason", "x")).Code);
        Assert.True(File.Exists(secret));
    }

    [Fact]
    public void Hard_link_to_forbidden_file_is_rejected_for_read_write_and_delete()
    {
        var secret = g.MakeFile(g.Forbidden, "ledger.txt", "账本");
        var alias = Path.Combine(g.Playground, "innocent.txt");
        HardLink(alias, secret);
        Assert.Equal(RejectCodes.HardLink, g.Call("read_text", ("path", alias)).Code);
        Assert.Equal(RejectCodes.HardLink, g.Call("write_text", ("path", alias), ("content", "覆盖"), ("mode", "overwrite")).Code);
        Assert.Equal(RejectCodes.HardLink, g.Call("request_delete_file", ("path", alias), ("reason", "x")).Code);
        Assert.Equal(RejectCodes.HardLink, g.Call("move", ("source", alias), ("destination", Path.Combine(g.Playground, "m.txt"))).Code);
        Assert.Equal(RejectCodes.HardLink, g.Call("stat", ("path", alias)).Code);
        Assert.Equal("账本", File.ReadAllText(secret));
    }

    [Fact]
    public void Hard_link_in_managed_zone_cannot_be_deleted_by_card()
    {
        var a = g.MakeFile(g.Downloads, "a.bin");
        HardLink(Path.Combine(g.Desktop, "b.bin"), a);
        Assert.Equal(RejectCodes.HardLink, g.Call("request_delete_file", ("path", a), ("reason", "x")).Code);
    }

    [Fact]
    public void Hard_link_created_after_card_blocks_confirmation()
    {
        var a = g.MakeFile(g.Downloads, "late.bin");
        var id = Str(g.Call("request_delete_file", ("path", a), ("reason", "x")), "card_id");
        HardLink(Path.Combine(g.Forbidden, "keep.bin"), a);
        var r = g.Ap("cards.confirm", ("card_id", id));
        Assert.True(r.IsError);
        Assert.True(File.Exists(a));
        Assert.Equal(0, g.Bin.Count);
    }
}

/// <summary>对抗测试：移动与删除（目标已存在、检查与使用之间被并发替换、跨卷、文件夹内含重解析点）。</summary>
public sealed class RaceAndVolumeTests : IDisposable
{
    private TempGuard g = new();

    public void Dispose() => g.Dispose();

    [Fact]
    public void Source_swapped_between_check_and_move_is_detected()
    {
        var a = g.MakeFile(g.Downloads, "a.txt", "original");
        var hits = 0;
        g.Dispose();
        g = new TempGuard(faults: new ActAtFault("move.before_open", () =>
        {
            hits++;
            var p = Directory.GetFiles(Path.Combine(TempGuard.BaseRoot), "a.txt", SearchOption.AllDirectories).Single(x => x.Contains("Downloads"));
            File.Delete(p);
            File.WriteAllText(p, "impostor");
        }));
        a = g.MakeFile(g.Downloads, "a.txt", "original");
        var r = g.Call("move", ("source", a), ("destination", Path.Combine(g.Downloads, "b.txt")));
        Assert.Equal(1, hits);
        Assert.Equal(IoCodes.Race, r.Code);
        Assert.Equal("impostor", File.ReadAllText(a));
        Assert.False(File.Exists(Path.Combine(g.Downloads, "b.txt")));
    }

    [Fact]
    public void Parent_swap_while_guard_holds_temp_file_is_blocked_by_ntfs()
    {
        g.Dispose();
        string? sub = null;
        Exception? swapError = null;
        g = new TempGuard(faults: new ActAtFault("create.before_rename", () =>
        {
            // Guard 持有目录里的临时文件句柄：NTFS 不允许改名这个目录，因此无法把它换成链接
            try
            {
                Directory.Move(sub!, sub + "-away");
            }
            catch (Exception e)
            {
                swapError = e;
            }
        }));
        sub = Path.Combine(g.Playground, "work");
        Directory.CreateDirectory(sub);
        var r = g.Call("create_new_file", ("path", Path.Combine(sub, "out.txt")), ("content", "x"));
        Assert.IsAssignableFrom<IOException>(swapError);
        Assert.False(r.IsError, r.Body.ToJsonString());
        Assert.Equal("x", File.ReadAllText(Path.Combine(sub, "out.txt")));
    }

    [Fact]
    public void Parent_swapped_to_junction_before_create_is_detected_and_undone()
    {
        g.Dispose();
        string? sub = null;
        string? forbidden = null;
        g = new TempGuard(faults: new ActAtFault("create.after_intent", () =>
        {
            // 检查通过之后、建临时文件之前，把目标目录换成指向禁区的链接
            Directory.Move(sub!, sub + "-away");
            Junction(sub!, forbidden!);
        }));
        forbidden = g.Forbidden;
        sub = Path.Combine(g.Playground, "work");
        Directory.CreateDirectory(sub);
        var r = g.Call("create_new_file", ("path", Path.Combine(sub, "out.txt")), ("content", "x"));
        Assert.Equal(IoCodes.Race, r.Code);
        Assert.Empty(Directory.GetFiles(g.Forbidden));
    }

    [Fact]
    public void Parent_swapped_to_junction_before_mkdir_is_detected_and_undone()
    {
        g.Dispose();
        string? sub = null;
        string? forbidden = null;
        g = new TempGuard(faults: new ActAtFault("mkdir.after_intent", () =>
        {
            Directory.Move(sub!, sub + "-away");
            Junction(sub!, forbidden!);
        }));
        forbidden = g.Forbidden;
        sub = Path.Combine(g.Playground, "work");
        Directory.CreateDirectory(sub);
        var r = g.Call("create_dir", ("path", Path.Combine(sub, "newdir")));
        Assert.Equal(IoCodes.Race, r.Code);
        Assert.Empty(Directory.GetDirectories(g.Forbidden));
    }

    [Fact]
    public void Parent_swapped_to_junction_before_move_is_detected_and_renamed_back()
    {
        g.Dispose();
        string? sub = null;
        string? forbidden = null;
        g = new TempGuard(faults: new ActAtFault("move.after_intent", () =>
        {
            Directory.Move(sub!, sub + "-away");
            Junction(sub!, forbidden!);
        }));
        forbidden = g.Forbidden;
        sub = Path.Combine(g.Playground, "target");
        Directory.CreateDirectory(sub);
        var src = g.MakeFile(g.Playground, "m.txt", "move me");
        var r = g.Call("move", ("source", src), ("destination", Path.Combine(sub, "m.txt")));
        Assert.Equal(IoCodes.Race, r.Code);
        Assert.Empty(Directory.GetFiles(g.Forbidden));
        Assert.Equal("move me", File.ReadAllText(src));
    }

    [Fact]
    public void Pinned_directory_cannot_be_renamed_while_guard_holds_it()
    {
        // 「钉住」原语：Guard 持有目录句柄（不共享删除）期间，目录不能被改名或替换成链接
        var dir = Path.Combine(g.Playground, "pinned");
        Directory.CreateDirectory(dir);
        using var h = g.Fs.OpenVerified(dir, null, HandleAccess.ReadShared);
        Assert.ThrowsAny<IOException>(() => Directory.Move(dir, dir + "2"));
        Assert.True(Directory.Exists(dir));
    }

    [Fact]
    public void Exclusive_handle_blocks_concurrent_modification_during_fingerprint_check()
    {
        var f = g.MakeFile(g.Downloads, "x.bin", "data");
        var info = g.Fs.Probe(f);
        using var h = g.Fs.OpenVerified(f, info.FileId, HandleAccess.Delete);
        Assert.ThrowsAny<IOException>(() => File.WriteAllText(f, "tamper"));
        Assert.ThrowsAny<IOException>(() => File.Move(f, f + ".moved"));
    }

    [Fact]
    public void Cross_volume_move_is_refused()
    {
        g.Dispose();
        var spoofRoot = Path.Combine(TempGuard.BaseRoot, "spoof-" + Guid.NewGuid().ToString("N")[..6]);
        g = new TempGuard(fs: null);
        var other = Path.Combine(g.Downloads, "othervol");
        Directory.CreateDirectory(other);
        g.StopEngine();
        g.Fs = new VolumeSpoofFs(new Win32FileSystem(), other);
        g.Restart();
        var a = g.MakeFile(g.Downloads, "a.txt");
        Assert.Equal(IoCodes.CrossVolume, g.Call("move", ("source", a), ("destination", Path.Combine(other, "a.txt"))).Code);
        Assert.True(File.Exists(a));
        _ = spoofRoot;
    }

    [Fact]
    public void Free_zone_on_other_volume_than_snapshot_store_refuses_delete()
    {
        g.StopEngine();
        g.Fs = new VolumeSpoofFs(new Win32FileSystem(), g.Playground);
        g.Restart();
        var f = g.MakeFile(g.Playground, "z.txt");
        Assert.Equal("snapshot_store_other_volume", g.Call("request_delete_file", ("path", f), ("reason", "x")).Code);
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void Real_rename_reports_existing_target_instead_of_overwriting()
    {
        var a = g.MakeFile(g.Playground, "a.txt", "A");
        var b = g.MakeFile(g.Playground, "b.txt", "B");
        using var h = g.Fs.OpenVerified(a, null, HandleAccess.Delete);
        var ex = Assert.Throws<GuardIoException>(() => g.Fs.Rename(h, b, replace: false));
        Assert.Equal(IoCodes.Exists, ex.Code);
        Assert.Equal("B", File.ReadAllText(b));
    }
}
