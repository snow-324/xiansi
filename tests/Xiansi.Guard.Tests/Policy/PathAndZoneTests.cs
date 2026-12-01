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

    [Fact]
    public void Guard_temp_path_validation()
    {
        var good = @"D:\work\~xiansi-0123456789abcdef01234567.tmp";
        var target = @"D:\work\out.txt";
        Assert.True(PathSyntax.IsGuardTempPath(good, target));
        Assert.True(PathSyntax.IsGuardTempPath(@"D:\WORK\~xiansi-0123456789abcdef01234567.tmp", target));
        // 词法非法 / 盘符根 / 目录深度不同 / 盘符不同 / 父目录不同
        Assert.False(PathSyntax.IsGuardTempPath(null, target));
        Assert.False(PathSyntax.IsGuardTempPath(good, null));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\", @"D:\"));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\a\b\~xiansi-0123456789abcdef01234567.tmp", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"C:\work\~xiansi-0123456789abcdef01234567.tmp", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\other\~xiansi-0123456789abcdef01234567.tmp", target));
        // 文件名不符合 ~xiansi-<24位小写十六进制>.tmp
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\家庭照片.jpg", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\~other-0123456789abcdef01234567.tmp", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\~xiansi-0123456789abcdef01234567.txt", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\~xiansi-0123456789abcdef0123456g.tmp", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\~xiansi-0123456789ABCDEF01234567.tmp", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\~xiansi-0123456789abcdef0123456-.tmp", target));
        Assert.False(PathSyntax.IsGuardTempPath(@"D:\work\~xiansi-0123456789abcdef0123456@.tmp", target));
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

    [Fact]
    public void Contains_self_and_contains_zone_root()
    {
        Assert.True(Map.ContainsSelf(@"D:\Xiansi"));
        Assert.True(Map.ContainsSelf(@"D:\"));
        Assert.False(Map.ContainsSelf(@"D:\home"));
        Assert.True(Map.Classify(@"D:\Xiansi").ContainsSelf);
        Assert.True(Map.Classify(@"D:\Xiansi").ContainsZoneRoot);
        Assert.True(Map.ContainsZoneRoot(@"D:\home"));
        Assert.False(Map.ContainsZoneRoot(@"D:\home\Desktop"));
        Assert.False(Map.ContainsZoneRoot(@"C:\Windows"));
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
    private static ZoneInfo Z(Zone z, bool root = false, bool inWork = false, bool isWork = false, bool self = false, bool containsSelf = false, bool containsRoot = false) =>
        new(z, @"D:\r") { IsRoot = root, InWorkDir = inWork, IsWorkDir = isWork, IsSelf = self, ContainsSelf = containsSelf, ContainsZoneRoot = containsRoot };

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
    public void Ancestors_of_self_and_zone_roots_are_denied_for_mutating_actions()
    {
        var hasSelf = Z(Zone.Z0Forbidden, containsSelf: true);
        var hasRoot = Z(Zone.Z0Forbidden, containsRoot: true);
        // 含自身路径的上级目录：新建/改写/删除/移动一律 SelfDenied；只读动作仍按原分区出越权卡片
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.CreateFile, hasSelf));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.CreateDir, hasSelf));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.WriteFile, hasSelf));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.RequestDelete, hasSelf));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.Move, hasSelf, Z(Zone.Z2Managed)));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.SelfDenied), D(GuardAction.Move, Z(Zone.Z2Managed), hasSelf));
        Assert.Equal(new Verdict(VerdictKind.Escalate, ActionMatrix.ZoneDenied), D(GuardAction.ListDir, hasSelf));
        // 含区根目录的上级目录：移动/删除一律 ZoneRootDenied
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.ZoneRootDenied), D(GuardAction.RequestDelete, hasRoot));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.ZoneRootDenied), D(GuardAction.Move, hasRoot, Z(Zone.Z2Managed)));
        Assert.Equal(new Verdict(VerdictKind.Deny, ActionMatrix.ZoneRootDenied), D(GuardAction.Move, Z(Zone.Z2Managed), hasRoot));
    }

    [Fact]
    public void Unknown_action_is_denied() =>
        Assert.Equal(ActionMatrix.NotImplemented, D((GuardAction)999, Z(Zone.Z3Free)).Code);
}

public sealed class DisplaySanitizerTests
{
    [Fact]
    public void Detects_bidi_zero_width_linebreaks_and_controls()
    {
        foreach (var c in new[] { '\u061C', '\u200E', '\u200F', '\u202A', '\u202E', '\u2066', '\u2069' })
        {
            Assert.True(DisplaySanitizer.IsBidiControl(c));
        }

        Assert.False(DisplaySanitizer.IsBidiControl('a'));
        Assert.False(DisplaySanitizer.IsBidiControl('\u2029'));
        Assert.False(DisplaySanitizer.IsBidiControl('\u202F'));
        Assert.False(DisplaySanitizer.IsBidiControl('\u2065'));
        Assert.False(DisplaySanitizer.IsBidiControl('\u206A'));

        foreach (var c in new[] { '\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF' })
        {
            Assert.True(DisplaySanitizer.IsZeroWidth(c));
        }

        Assert.False(DisplaySanitizer.IsZeroWidth('a'));

        foreach (var c in new[] { '\r', '\n', '\u0085', '\u2028', '\u2029' })
        {
            Assert.True(DisplaySanitizer.IsLineBreak(c));
        }

        Assert.False(DisplaySanitizer.IsLineBreak(' '));

        foreach (var c in new[] { '\u0001', '\u001F', '\u007F', '\u0080', '\u009F' })
        {
            Assert.True(DisplaySanitizer.IsControlChar(c));
        }

        Assert.False(DisplaySanitizer.IsControlChar(' '));
        Assert.False(DisplaySanitizer.IsControlChar('\u00A0'));
    }

    [Fact]
    public void Sanitizes_paths_and_reasons_and_records_warnings()
    {
        Assert.Equal(@"D:\a\clean.txt", DisplaySanitizer.SanitizePath(@"D:\a\clean.txt", out var cleanW));
        Assert.Empty(cleanW);

        var p = DisplaySanitizer.SanitizePath("D:\\a\\发票\u202Efdp\u200B\u0007\n\u2028.exe", out var pw);
        Assert.Contains("⟦U+202E⟧", p);
        Assert.Contains("⟦U+200B⟧", p);
        Assert.Contains("⟦U+0007⟧", p);
        Assert.Contains("⟦U+000A⟧", p);
        Assert.Contains("⟦U+2028⟧", p);
        Assert.Equal([DisplaySanitizer.WarnBidi, DisplaySanitizer.WarnControl, DisplaySanitizer.WarnZeroWidth], pw);

        // 混合文字告警（Latin + Cyrillic / Latin + Greek）
        DisplaySanitizer.SanitizePath(@"D:\a\D" + "\u0435" + "sktop", out var cyrW);
        Assert.Contains(DisplaySanitizer.WarnMixedScript, cyrW);
        DisplaySanitizer.SanitizePath(@"D:\a\alpha" + "\u03B1" + ".txt", out var grkW);
        Assert.Contains(DisplaySanitizer.WarnMixedScript, grkW);
        DisplaySanitizer.SanitizePath(@"D:\a\UPPER" + "\u0410" + ".txt", out var upW);
        Assert.Contains(DisplaySanitizer.WarnMixedScript, upW);
        DisplaySanitizer.SanitizePath(@"D:\a\纯中文.txt", out var cnW);
        Assert.Empty(cnW);

        // 理由净化：连续换行压成单空格、双向/零宽/控制字符显式转义
        Assert.Equal("正常理由", DisplaySanitizer.SanitizeReason("正常理由", out var rClean));
        Assert.Empty(rClean);
        var r = DisplaySanitizer.SanitizeReason("第一行\r\n\n第二行\u202E\u200B\u0001结尾", out var rw);
        Assert.Equal("第一行 第二行⟦U+202E⟧⟦U+200B⟧⟦U+0001⟧结尾", r);
        Assert.DoesNotContain('\n', r);
        Assert.DoesNotContain('\r', r);
        Assert.Equal([DisplaySanitizer.WarnBidi, DisplaySanitizer.WarnControl, DisplaySanitizer.WarnZeroWidth], rw);
        var rLead = DisplaySanitizer.SanitizeReason("开头 \n后", out _);
        Assert.Equal("开头 后", rLead);
        var rControlOnly = DisplaySanitizer.SanitizeReason("a\u0001b", out _);
        Assert.Equal("a⟦U+0001⟧b", rControlOnly);
        var rZwOnly = DisplaySanitizer.SanitizeReason("a\u200Bb", out _);
        Assert.Equal("a⟦U+200B⟧b", rZwOnly);
    }

    [Fact]
    public void Classifies_autostart_executables_and_consequences()
    {
        Assert.True(DisplaySanitizer.IsAutostartPath(@"D:\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.cmd"));
        Assert.True(DisplaySanitizer.IsAutostartPath(@"D:\u\Startup\run.bat"));
        Assert.True(DisplaySanitizer.IsAutostartPath(@"D:\u\Documents\PowerShell\profile.ps1"));
        Assert.False(DisplaySanitizer.IsAutostartPath(@"D:\u\Desktop\note.txt"));
        Assert.True(DisplaySanitizer.IsExecutableExtension(@"D:\a\run.cmd"));
        Assert.False(DisplaySanitizer.IsExecutableExtension(@"D:\a\note.txt"));

        var moveFreeAutoExe = DisplaySanitizer.ClassifyConsequences("move", @"D:\d\a.cmd", Zone.Z2Managed, @"D:\p\Startup\a.cmd", Zone.Z3Free);
        Assert.Equal(["into_free_zone", "autostart_location", "creates_executable"], moveFreeAutoExe);
        Assert.Empty(DisplaySanitizer.ClassifyConsequences("move", @"D:\d\a.txt", Zone.Z2Managed, @"D:\d\b.txt", Zone.Z2Managed));
        Assert.Empty(DisplaySanitizer.ClassifyConsequences("move", @"D:\d\a.txt", Zone.Z2Managed));

        var writeAll = DisplaySanitizer.ClassifyConsequences("write_text", @"D:\r\profile.ps1", Zone.Z1ReadOnly, writeMode: "overwrite", exceedsSnapshotLimit: true);
        Assert.Equal(["overwrites_existing", "modifies_non_free_file", "exceeds_snapshot_limit", "autostart_location"], writeAll);
        Assert.Empty(DisplaySanitizer.ClassifyConsequences("write_text", @"D:\p\a.txt", Zone.Z3Free, writeMode: "append", exceedsSnapshotLimit: false));

        var createAutoExe = DisplaySanitizer.ClassifyConsequences("create_new_file", @"D:\Startup\x.ps1", Zone.Z0Forbidden);
        Assert.Equal(["autostart_location", "creates_executable"], createAutoExe);
        Assert.Empty(DisplaySanitizer.ClassifyConsequences("create_new_file", @"D:\d\a.txt", Zone.Z2Managed));

        Assert.Equal(["reads_forbidden_zone"], DisplaySanitizer.ClassifyConsequences("read_text", @"D:\f\a.txt", Zone.Z0Forbidden));
        Assert.Empty(DisplaySanitizer.ClassifyConsequences("list_dir", @"D:\r", Zone.Z1ReadOnly));
        Assert.Empty(DisplaySanitizer.ClassifyConsequences("stat", @"D:\f", Zone.Z0Forbidden));
    }
}
