using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Tests.Policy;

/// <summary>路径探测替身：路径 → 探测结果（不区分大小写）。</summary>
internal sealed class FakeProbe : IPathProbe
{
    public Dictionary<string, ProbeInfo> Map { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<char> FixedDrives { get; } = ['C', 'D'];

    public bool IsFixedDrive(char drive) => FixedDrives.Contains(drive);

    public ProbeInfo Probe(string path) => Map.TryGetValue(path, out var p) ? p : ProbeInfo.NotFound;

    public FakeProbe Dir(string path, string? final = null, bool reparse = false) => Add(path, final, true, reparse, 1);

    public FakeProbe File(string path, string? final = null, uint links = 1, bool reparse = false) => Add(path, final, false, reparse, links);

    public FakeProbe Add(string path, string? final, bool dir, bool reparse, uint links)
    {
        Map[path] = new ProbeInfo
        {
            Status = ProbeStatus.Exists,
            IsDirectory = dir,
            IsReparsePoint = reparse,
            LinkCount = links,
            FinalPath = @"\\?\" + (final ?? path),
            FileId = "id:" + path,
            VolumeSerial = 7,
        };
        return this;
    }

    public static FakeProbe Standard() => new FakeProbe().Dir(@"D:\").Dir(@"D:\a").Dir(@"D:\a\b").File(@"D:\a\b\f.txt");
}

public sealed class PathSyntaxTests
{
    [Theory]
    [InlineData(null, RejectCodes.Empty)]
    [InlineData("", RejectCodes.Empty)]
    [InlineData("D:\\a\u0001", RejectCodes.BadChar)]
    [InlineData("D:\\a\u007F", RejectCodes.BadChar)]
    [InlineData("D:\\a<b", RejectCodes.BadChar)]
    [InlineData("D:\\a>b", RejectCodes.BadChar)]
    [InlineData("D:\\a\"b", RejectCodes.BadChar)]
    [InlineData("D:\\a|b", RejectCodes.BadChar)]
    [InlineData("D:\\a?b", RejectCodes.BadChar)]
    [InlineData("D:\\a*b", RejectCodes.BadChar)]
    [InlineData(@"\\server\share", RejectCodes.DeviceOrUnc)]
    [InlineData(@"\\.\C:\x", RejectCodes.DeviceOrUnc)]
    [InlineData(@"\foo", RejectCodes.NotAbsolute)]
    [InlineData("D:", RejectCodes.NotAbsolute)]
    [InlineData(@"1:\x", RejectCodes.NotAbsolute)]
    [InlineData(@"DD\x", RejectCodes.NotAbsolute)]
    [InlineData("D:x", RejectCodes.NotAbsolute)]
    [InlineData(@"D:\a:b", RejectCodes.AlternateStream)]
    [InlineData(@"D:\a\\b", RejectCodes.EmptySegment)]
    [InlineData(@"D:\a\..", RejectCodes.DotSegment)]
    [InlineData(@"D:\.\a", RejectCodes.DotSegment)]
    [InlineData(@"D:\a.", RejectCodes.TrailingDotOrSpace)]
    [InlineData(@"D:\a ", RejectCodes.TrailingDotOrSpace)]
    [InlineData(@"D:\con", RejectCodes.ReservedName)]
    [InlineData(@"D:\x\nul.txt", RejectCodes.ReservedName)]
    [InlineData(@"D:\CON .txt", RejectCodes.ReservedName)]
    public void Rejects(string? raw, string code)
    {
        Assert.Equal(code, PathSyntax.TryParse(raw, out var p));
        Assert.Null(p);
    }

    [Fact]
    public void Rejects_too_long_paths_and_segments()
    {
        Assert.Equal(RejectCodes.TooLong, PathSyntax.TryParse(@"D:\" + new string('a', PathSyntax.MaxPathChars), out _));
        Assert.Equal(RejectCodes.SegmentTooLong, PathSyntax.TryParse(@"D:\" + new string('a', 256), out _));
    }

    [Theory]
    [InlineData(@"d:\", @"D:\", 0)]
    [InlineData(@"D:\a", @"D:\a", 1)]
    [InlineData(@"D:\a\b\", @"D:\a\b", 2)]
    [InlineData("D:/a/b", @"D:\a\b", 2)]
    [InlineData(@"D:\闲思\_闲思\报告.md", @"D:\闲思\_闲思\报告.md", 3)]
    [InlineData(@"D:\con1\console.txt", @"D:\con1\console.txt", 2)]
    public void Accepts(string raw, string expected, int count)
    {
        Assert.Null(PathSyntax.TryParse(raw, out var p));
        Assert.Equal(expected, p!.ToString());
        Assert.Equal(count, p.Segments.Count);
        Assert.Equal('D', p.Drive);
        Assert.Equal(@"D:\", p.Root);
        Assert.Equal(@"D:\", p.Prefix(0));
    }

    [Fact]
    public void Final_path_conversion()
    {
        Assert.Equal(RejectCodes.FinalPathInvalid, PathSyntax.FromFinalPath(@"D:\a", out _));
        Assert.Equal(RejectCodes.FinalPathInvalid, PathSyntax.FromFinalPath(@"\\?\UNC\server\share", out _));
        Assert.Null(PathSyntax.FromFinalPath(@"\\?\D:\a\b", out var p));
        Assert.Equal(@"D:\a\b", p!.ToString());
    }
}

public sealed class PathNormalizerTests
{
    private static string? R(FakeProbe probe, string raw, bool allowMissing, out ResolvedPath? rp) =>
        new PathNormalizer(probe).Resolve(raw, allowMissing, out rp);

    [Fact]
    public void Resolves_existing_file()
    {
        Assert.Null(R(FakeProbe.Standard(), @"D:\a\b\f.txt", false, out var rp));
        Assert.True(rp!.Exists);
        Assert.False(rp.IsDirectory);
        Assert.Equal("f.txt", rp.LeafName);
        Assert.Equal(@"D:\a\b\f.txt", rp.FullPath);
    }

    [Fact]
    public void Resolves_existing_directory_and_drive_root()
    {
        Assert.Null(R(FakeProbe.Standard(), @"D:\a", false, out var rp));
        Assert.True(rp!.IsDirectory);
        Assert.Null(R(FakeProbe.Standard(), @"D:\", false, out var root));
        Assert.Equal("", root!.LeafName);
        Assert.Equal(@"D:\", root.FullPath);
    }

    [Fact]
    public void Missing_leaf_is_resolved_against_parent_final_path()
    {
        var probe = FakeProbe.Standard().Dir(@"D:\SHORT~1", @"D:\LongName").Dir(@"D:\LongName");
        Assert.Null(R(probe, @"D:\short~1\new.txt", true, out var rp));
        Assert.False(rp!.Exists);
        Assert.Null(rp.Info);
        Assert.False(rp.IsDirectory);
        Assert.Equal(@"D:\LongName\new.txt", rp.FullPath);
        // 叶子直接在盘符根下：锚点是根
        Assert.Null(R(probe, @"D:\brandnew", true, out var top));
        Assert.Equal(@"D:\brandnew", top!.FullPath);
    }

    [Fact]
    public void Missing_paths_are_rejected_as_appropriate()
    {
        Assert.Equal(RejectCodes.NotFound, R(FakeProbe.Standard(), @"D:\a\nope.txt", false, out _));
        Assert.Equal(RejectCodes.ParentMissing, R(FakeProbe.Standard(), @"D:\a\nope\x.txt", true, out _));
    }

    [Fact]
    public void Syntax_and_drive_errors_come_first()
    {
        Assert.Equal(RejectCodes.DotSegment, R(FakeProbe.Standard(), @"D:\a\..\b", false, out _));
        Assert.Equal(RejectCodes.DriveType, R(FakeProbe.Standard(), @"Z:\a", false, out _));
    }

    [Fact]
    public void Probe_errors_are_rejections()
    {
        var p = FakeProbe.Standard();
        p.Map[@"D:\a\b"] = ProbeInfo.Failed;
        Assert.Equal(RejectCodes.ProbeFailed, R(p, @"D:\a\b\f.txt", false, out _));

        var noRoot = new FakeProbe();
        Assert.Equal(RejectCodes.ProbeFailed, R(noRoot, @"D:\", false, out _));

        var nullFinal = new FakeProbe();
        nullFinal.Map[@"D:\"] = new ProbeInfo { Status = ProbeStatus.Exists, IsDirectory = true, FinalPath = null };
        Assert.Equal(RejectCodes.ProbeFailed, R(nullFinal, @"D:\", false, out _));
    }

    [Fact]
    public void Any_reparse_point_on_the_way_is_rejected()
    {
        var p = FakeProbe.Standard().Dir(@"D:\a\j", @"D:\elsewhere", reparse: true).File(@"D:\a\j\x");
        Assert.Equal(RejectCodes.ReparsePoint, R(p, @"D:\a\j\x", false, out _));
        Assert.Equal(RejectCodes.ReparsePoint, R(p, @"D:\a\j", false, out _));
    }

    [Fact]
    public void Reparse_point_on_the_resolved_path_is_rejected()
    {
        // 写法 D:\S~1\f 解析成 D:\Real\f，而真实路径上的 D:\Real 是重解析点
        var p = new FakeProbe().Dir(@"D:\").Dir(@"D:\S~1", @"D:\Real").File(@"D:\S~1\f", @"D:\Real\f").Dir(@"D:\Real", reparse: true);
        Assert.Equal(RejectCodes.ReparsePoint, R(p, @"D:\S~1\f", false, out _));
        var gone = new FakeProbe().Dir(@"D:\").Dir(@"D:\S~1", @"D:\Real").File(@"D:\S~1\f", @"D:\Real\f");
        Assert.Equal(RejectCodes.ProbeFailed, R(gone, @"D:\S~1\f", false, out _));
        var ok = gone.Dir(@"D:\Real").File(@"D:\Real\f");
        Assert.Null(R(ok, @"D:\S~1\f", false, out var rp));
        Assert.Equal(@"D:\Real\f", rp!.FullPath);
    }

    [Fact]
    public void Aliases_with_different_shape_are_rejected()
    {
        var subst = new FakeProbe().Dir(@"D:\").File(@"D:\f", @"C:\other\f");
        Assert.Equal(RejectCodes.Alias, R(subst, @"D:\f", false, out _));
        var mount = new FakeProbe().Dir(@"D:\").Dir(@"D:\m", @"D:\x\y");
        Assert.Equal(RejectCodes.Alias, R(mount, @"D:\m", false, out _));
        var bad = new FakeProbe().Dir(@"D:\").Add(@"D:\u", null, false, false, 1);
        bad.Map[@"D:\u"] = bad.Map[@"D:\u"] with { FinalPath = @"\\?\UNC\s\h" };
        Assert.Equal(RejectCodes.FinalPathInvalid, R(bad, @"D:\u", false, out _));
    }

    [Fact]
    public void Hard_links_are_rejected_for_files_but_directories_are_fine()
    {
        var p = FakeProbe.Standard().File(@"D:\a\h.txt", links: 2);
        Assert.Equal(RejectCodes.HardLink, R(p, @"D:\a\h.txt", false, out _));
        p.Map[@"D:\a"] = p.Map[@"D:\a"] with { LinkCount = 3 };
        Assert.Null(R(p, @"D:\a", false, out _));
    }
}

public sealed class ZoneMapTests
{
    private static readonly ZoneConfig Cfg = new()
    {
        Forbidden = [@"G:\", @"D:\home\AppData"],
        SelfPaths = [@"D:\Xiansi\data"],
        ReadOnly = [@"D:\home"],
        Managed = [@"D:\home\Desktop", @"D:\home\Downloads\"],
        Free = [@"D:\Xiansi\playground"],
        UserProfile = @"D:\home",
    };

    private static readonly ZoneMap Map = new(Cfg);

    [Theory]
    [InlineData(@"G:\", Zone.Z0Forbidden)]
    [InlineData(@"G:\x", Zone.Z0Forbidden)]
    [InlineData(@"D:\home\AppData\Roaming", Zone.Z0Forbidden)]
    [InlineData(@"D:\Xiansi\data\guard.db", Zone.Z0Forbidden)]
    [InlineData(@"D:\xiansi\DATA", Zone.Z0Forbidden)]
    [InlineData(@"D:\home\Downloads\$RECYCLE.BIN\x", Zone.Z0Forbidden)]
    [InlineData(@"D:\home\.ssh\id", Zone.Z0Forbidden)]
    [InlineData(@"D:\home\Desktop\.git\config", Zone.Z0Forbidden)]
    [InlineData(@"D:\home", Zone.Z1ReadOnly)]
    [InlineData(@"D:\home\Documents\a.txt", Zone.Z1ReadOnly)]
    [InlineData(@"D:\home\Desktop", Zone.Z2Managed)]
    [InlineData(@"d:\HOME\desktop\a.txt", Zone.Z2Managed)]
    [InlineData(@"D:\home\Downloads\x.zip", Zone.Z2Managed)]
    [InlineData(@"D:\Xiansi\playground\p", Zone.Z3Free)]
    [InlineData(@"D:\Xiansi\playgroundX", Zone.Z0Forbidden)]
    [InlineData(@"D:\Xiansi", Zone.Z0Forbidden)]
    [InlineData(@"C:\Windows", Zone.Z0Forbidden)]
    public void Classifies(string path, Zone zone) => Assert.Equal(zone, Map.Classify(path).Zone);

    [Fact]
    public void Reports_roots_and_work_dir()
    {
        Assert.True(Map.Classify(@"D:\home\Desktop").IsRoot);
        Assert.True(Map.Classify(@"D:\Xiansi\playground").IsRoot);
        var work = Map.Classify(@"D:\home\Desktop\_闲思");
        Assert.True(work.IsWorkDir);
        Assert.False(work.InWorkDir);
        var inside = Map.Classify(@"D:\home\Desktop\_闲思\a\b.txt");
        Assert.True(inside.InWorkDir);
        Assert.False(inside.IsWorkDir);
        var outside = Map.Classify(@"D:\home\Desktop\_闲思x");
        Assert.False(outside.InWorkDir || outside.IsWorkDir);
        Assert.Equal(@"D:\home\Downloads", Map.Classify(@"D:\home\Downloads\x").Root);
        Assert.Same(Cfg, Map.Config);
    }

    [Fact]
    public void Self_paths_are_marked_and_take_precedence()
    {
        var self = Map.Classify(@"D:\XIANSI\data\audit\anchor.json");
        Assert.True(self.IsSelf);
        Assert.Equal(Zone.Z0Forbidden, self.Zone);
        Assert.False(Map.Classify(@"D:\home\AppData\x").IsSelf);
        Assert.False(Map.Classify(@"C:\Windows").IsSelf);
        Assert.False(Map.Classify(@"D:\home\Desktop\a").IsSelf);
        // 自身路径落在其他分区里面时，自身优先
        var nested = new ZoneMap(Cfg with { SelfPaths = [@"D:\home\Desktop\xiansi-app"] });
        Assert.True(nested.Classify(@"D:\home\Desktop\xiansi-app\bin").IsSelf);
    }

    [Fact]
    public void Profile_rule_is_optional()
    {
        var m = new ZoneMap(Cfg with { UserProfile = null });
        Assert.Equal(Zone.Z1ReadOnly, m.Classify(@"D:\home\.ssh").Zone);
    }

    [Theory]
    [InlineData(@"D:\a", @"D:\a", true)]
    [InlineData(@"D:\A", @"D:\a", true)]
    [InlineData(@"D:\b", @"D:\a", false)]
    [InlineData(@"D:\a\b", @"D:\a", true)]
    [InlineData(@"D:\ab", @"D:\a", false)]
    [InlineData(@"D:\b\c", @"D:\a", false)]
    [InlineData(@"D:\", @"D:\a", false)]
    [InlineData(@"D:\x", @"D:\", true)]
    [InlineData(@"C:\x", @"D:\", false)]
    public void IsUnder(string path, string root, bool expected) => Assert.Equal(expected, ZoneMap.IsUnder(path, root));
}

public sealed class ActionMatrixTests
{
    private static ZoneInfo Z(Zone z, bool root = false, bool inWork = false, bool isWork = false, bool self = false) =>
        new(z, @"D:\r") { IsRoot = root, InWorkDir = inWork, IsWorkDir = isWork, IsSelf = self };

    private static Verdict D(GuardAction a, ZoneInfo src, ZoneInfo? dst = null, PermissionMode m = PermissionMode.Sandbox) =>
        ActionMatrix.Decide(new ActionRequest(a, src, dst), m);

    [Fact]
    public void RunCommand_is_refused_in_both_modes()
    {
        Assert.Equal(ActionMatrix.RequiresFullAccess, D(GuardAction.RunCommand, Z(Zone.Z3Free)).Code);
        Assert.Equal(ActionMatrix.NotImplemented, D(GuardAction.RunCommand, Z(Zone.Z3Free), m: PermissionMode.FullAccess).Code);
    }

    [Theory]
    [InlineData(GuardAction.ListDir)]
    [InlineData(GuardAction.Stat)]
    [InlineData(GuardAction.ReadText)]
    [InlineData(GuardAction.CreateFile)]
    [InlineData(GuardAction.CreateDir)]
    [InlineData(GuardAction.WriteFile)]
    [InlineData(GuardAction.Move)]
    [InlineData(GuardAction.RequestDelete)]
    public void Self_files_are_always_denied_never_carded(GuardAction a)
    {
        foreach (var m in Enum.GetValues<PermissionMode>())
        {
            var v = D(a, Z(Zone.Z0Forbidden, self: true), Z(Zone.Z3Free), m);
            Assert.Equal(VerdictKind.Deny, v.Kind);
            Assert.Equal(ActionMatrix.SelfDenied, v.Code);
        }
    }

    [Theory]
    [InlineData(GuardAction.ListDir)]
    [InlineData(GuardAction.Stat)]
    [InlineData(GuardAction.ReadText)]
    [InlineData(GuardAction.CreateFile)]
    [InlineData(GuardAction.CreateDir)]
    [InlineData(GuardAction.WriteFile)]
    [InlineData(GuardAction.RequestDelete)]
    public void Forbidden_zone_escalates_instead_of_denying(GuardAction a)
    {
        var v = D(a, Z(Zone.Z0Forbidden));
        Assert.Equal(VerdictKind.Escalate, v.Kind);
        Assert.Equal(ActionMatrix.ZoneDenied, v.Code);
        Assert.False(v.IsAllowed);
    }

    [Theory]
    [InlineData(GuardAction.ListDir, Zone.Z1ReadOnly)]
    [InlineData(GuardAction.Stat, Zone.Z2Managed)]
    [InlineData(GuardAction.ReadText, Zone.Z3Free)]
    public void Reading_is_allowed_outside_forbidden(GuardAction a, Zone z)
    {
        var v = D(a, Z(z));
        Assert.Equal(VerdictKind.Allow, v.Kind);
        Assert.True(v.IsAllowed);
    }

    [Fact]
    public void Create_rules()
    {
        Assert.Equal(ActionMatrix.ZoneRootDenied, D(GuardAction.CreateFile, Z(Zone.Z3Free, root: true)).Code);
        Assert.Equal(VerdictKind.Allow, D(GuardAction.CreateFile, Z(Zone.Z3Free)).Kind);
        Assert.Equal(VerdictKind.Allow, D(GuardAction.CreateFile, Z(Zone.Z2Managed, inWork: true)).Kind);
        Assert.Equal(VerdictKind.Allow, D(GuardAction.CreateDir, Z(Zone.Z2Managed, isWork: true)).Kind);
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.OutsideWorkDir), D(GuardAction.CreateFile, Z(Zone.Z2Managed, isWork: true)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.OutsideWorkDir), D(GuardAction.CreateDir, Z(Zone.Z2Managed)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.ZoneDenied), D(GuardAction.CreateFile, Z(Zone.Z1ReadOnly)));
    }

    [Fact]
    public void Write_rules()
    {
        var v = D(GuardAction.WriteFile, Z(Zone.Z3Free));
        Assert.Equal(VerdictKind.AllowWithSnapshot, v.Kind);
        Assert.True(v.IsAllowed);
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.ZoneRootDenied), D(GuardAction.WriteFile, Z(Zone.Z3Free, root: true)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.ZoneDenied), D(GuardAction.WriteFile, Z(Zone.Z2Managed)));
        Assert.False(D(GuardAction.WriteFile, Z(Zone.Z1ReadOnly)).IsAllowed);
    }

    [Fact]
    public void Move_rules()
    {
        Assert.Equal(ActionMatrix.MissingDestination, D(GuardAction.Move, Z(Zone.Z2Managed)).Code);
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.Move, Z(Zone.Z2Managed), Z(Zone.Z0Forbidden, self: true)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.CrossZoneMove), D(GuardAction.Move, Z(Zone.Z2Managed), Z(Zone.Z0Forbidden)));
        Assert.Equal(ActionMatrix.ZoneRootDenied, D(GuardAction.Move, Z(Zone.Z2Managed, root: true), Z(Zone.Z2Managed)).Code);
        Assert.Equal(ActionMatrix.ZoneRootDenied, D(GuardAction.Move, Z(Zone.Z2Managed, isWork: true), Z(Zone.Z2Managed)).Code);
        Assert.Equal(ActionMatrix.ZoneRootDenied, D(GuardAction.Move, Z(Zone.Z2Managed), Z(Zone.Z2Managed, root: true)).Code);
        // 跨区移动出越权卡片（v0.9.2 推翻 ADR-009 D4）
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.CrossZoneMove), D(GuardAction.Move, Z(Zone.Z2Managed), Z(Zone.Z3Free)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.CrossZoneMove), D(GuardAction.Move, Z(Zone.Z3Free), Z(Zone.Z2Managed)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.ZoneDenied), D(GuardAction.Move, Z(Zone.Z1ReadOnly), Z(Zone.Z1ReadOnly)));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.ZoneDenied), D(GuardAction.Move, Z(Zone.Z0Forbidden), Z(Zone.Z0Forbidden)));
        Assert.Equal(VerdictKind.Allow, D(GuardAction.Move, Z(Zone.Z2Managed), Z(Zone.Z2Managed)).Kind);
        Assert.Equal(VerdictKind.Allow, D(GuardAction.Move, Z(Zone.Z3Free), Z(Zone.Z3Free)).Kind);
    }

    [Fact]
    public void Delete_rules()
    {
        Assert.Equal(ActionMatrix.ZoneRootDenied, D(GuardAction.RequestDelete, Z(Zone.Z2Managed, root: true)).Code);
        Assert.Equal(ActionMatrix.ZoneRootDenied, D(GuardAction.RequestDelete, Z(Zone.Z2Managed, isWork: true)).Code);
        Assert.Equal(VerdictKind.AllowWithSnapshot, D(GuardAction.RequestDelete, Z(Zone.Z3Free)).Kind);
        var card = D(GuardAction.RequestDelete, Z(Zone.Z2Managed));
        Assert.Equal(VerdictKind.Card, card.Kind);
        Assert.False(card.IsAllowed);
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.ZoneDenied), D(GuardAction.RequestDelete, Z(Zone.Z1ReadOnly)));
    }

    [Fact]
    public void Unknown_action_is_denied() =>
        Assert.Equal(ActionMatrix.NotImplemented, D((GuardAction)999, Z(Zone.Z3Free)).Code);
}
