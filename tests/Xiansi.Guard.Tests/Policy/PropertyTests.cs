using FsCheck;
using FsCheck.Fluent;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Tests.Policy;

/// <summary>FsCheck 属性测试：对随机输入，策略核心的安全不变量都成立。</summary>
public sealed class PropertyTests
{
    private static readonly Config Cfg = Config.QuickThrowOnFailure.WithMaxTest(1000).WithQuietOnSuccess(true);

    private static readonly string[] SafeSegments = ["a", "Docs", "报告", "x y", "v1.2", "_闲思", "con1", "file.txt", "~tmp", "a-b"];
    private static readonly string[] Poison =
    [
        "..", ".", "a.", "a ", "CON", "nul.txt", "COM1", "LPT\u00B9", "x:y", "f::$DATA", "a*b", "a?b", "a|b", "a<b", "a\"b", "\u0001",
    ];

    private static Gen<string> Segment => Gen.Elements(SafeSegments);

    private static Gen<string[]> Segments => Gen.Choose(0, 6).SelectMany(n => Gen.ArrayOf(Segment, n));

    private static Gen<string> CaseFlip(string s) =>
        Gen.ArrayOf(Gen.Elements(true, false), s.Length).Select(flags =>
            new string([.. s.Select((c, i) => flags[i] ? char.ToUpperInvariant(c) : char.ToLowerInvariant(c))]));

    [Fact]
    public void Valid_paths_round_trip()
    {
        var gen = Segments.Select(segs => @"D:\" + string.Join('\\', segs));
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), p =>
            PathSyntax.TryParse(p, out var lp) == null
            && PathSyntax.TryParse(lp!.ToString(), out var again) == null
            && again!.ToString() == lp.ToString()));
    }

    [Fact]
    public void Any_path_containing_a_poison_segment_is_rejected()
    {
        var gen = from pre in Segments
                  from bad in Gen.Elements(Poison)
                  from post in Segments
                  select @"D:\" + string.Join('\\', pre.Append(bad).Concat(post));
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), p => PathSyntax.TryParse(p, out _) != null));
    }

    [Fact]
    public void Any_device_or_unc_prefix_is_rejected()
    {
        var gen = from prefix in Gen.Elements(@"\\?\", @"\\.\", @"\??\", @"\\", "//", @"\", "D:", "")
                  from segs in Segments
                  select prefix + string.Join('\\', segs.Prepend("D:x"));
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), p => PathSyntax.TryParse(p, out _) != null));
    }

    private static readonly ZoneConfig Zones = new()
    {
        Forbidden = [@"D:\home\AppData"],
        SelfPaths = [@"D:\Xiansi\data"],
        ReadOnly = [@"D:\home"],
        Managed = [@"D:\home\Desktop", @"D:\home\Downloads"],
        Free = [@"D:\Xiansi\playground"],
        UserProfile = @"D:\home",
    };

    [Fact]
    public void Paths_under_forbidden_or_self_roots_are_always_Z0_whatever_the_case()
    {
        var map = new ZoneMap(Zones);
        var gen = from root in Gen.Elements(@"D:\home\AppData", @"D:\Xiansi\data", @"D:\home\Desktop\.git", @"D:\home\.ssh")
                  from segs in Segments
                  let p = string.Join('\\', segs.Prepend(root))
                  from flipped in CaseFlip(p)
                  select flipped;
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), p => map.Classify(p).Zone == Zone.Z0Forbidden));
    }

    [Fact]
    public void Classification_is_case_insensitive()
    {
        var map = new ZoneMap(Zones);
        var gen = from root in Gen.Elements(@"D:\home\Desktop", @"D:\Xiansi\playground", @"D:\home\Documents", @"D:\other")
                  from segs in Segments
                  let p = string.Join('\\', segs.Prepend(root))
                  from flipped in CaseFlip(p)
                  select (p, flipped);
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), t => map.Classify(t.p).Zone == map.Classify(t.flipped).Zone));
    }

    [Fact]
    public void Normalizer_never_accepts_a_path_with_a_reparse_point_on_it()
    {
        var gen = from segs in Gen.Choose(1, 6).SelectMany(n => Gen.ArrayOf(Segment, n))
                  from bad in Gen.Choose(0, segs.Length - 1)
                  from extraLeaf in Gen.Elements(true, false)
                  select (segs, bad, extraLeaf);
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), t =>
        {
            var probe = new FakeProbe().Dir(@"D:\");
            var p = @"D:";
            for (var i = 0; i < t.segs.Length; i++)
            {
                p += "\\" + t.segs[i];
                probe.Add(p, null, true, i == t.bad, 1);
            }

            var target = t.extraLeaf ? p + "\\leaf.txt" : p;
            return new PathNormalizer(probe).Resolve(target, true, out _) == RejectCodes.ReparsePoint;
        }));
    }

    [Fact]
    public void Forbidden_zone_is_never_allowed_and_full_access_is_never_more_permissive_in_M1()
    {
        var zone = from z in Gen.Elements(Enum.GetValues<Zone>())
                   from root in Gen.Elements(true, false)
                   from inWork in Gen.Elements(true, false)
                   from isWork in Gen.Elements(true, false)
                   from self in Gen.Frequency((1, Gen.Constant(true)), (4, Gen.Constant(false)))
                   from containsSelf in Gen.Frequency((1, Gen.Constant(true)), (4, Gen.Constant(false)))
                   from containsRoot in Gen.Frequency((1, Gen.Constant(true)), (4, Gen.Constant(false)))
                   select new ZoneInfo(z, null)
                   {
                       IsRoot = root,
                       InWorkDir = inWork,
                       IsWorkDir = isWork,
                       IsSelf = self && z == Zone.Z0Forbidden,
                       ContainsSelf = containsSelf && !(self && z == Zone.Z0Forbidden),
                       ContainsZoneRoot = containsRoot && !root,
                   };
        var gen = from a in Gen.Elements(Enum.GetValues<GuardAction>())
                  from s in zone
                  from d in zone
                  select (a, s, d);
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), t =>
        {
            var req = new ActionRequest(t.a, t.s, t.d);
            var sandbox = ActionMatrix.Decide(req, PermissionMode.Sandbox);
            var full = ActionMatrix.Decide(req, PermissionMode.FullAccess);
            var z0Safe = t.s.Zone != Zone.Z0Forbidden || !sandbox.IsAllowed && sandbox.Kind != VerdictKind.Card;
            var dstSafe = t.a != GuardAction.Move || t.d.Zone != Zone.Z0Forbidden || !sandbox.IsAllowed;
            var notLooser = !full.IsAllowed || (sandbox.IsAllowed && sandbox.Kind == full.Kind);
            // 自身文件：永远拒绝，不出卡片（源或移动目的地）；包含自身目录的上级目录对所有变更动作永远拒绝
            var mutating = t.a is GuardAction.CreateFile or GuardAction.CreateDir or GuardAction.WriteFile or GuardAction.Move or GuardAction.RequestDelete;
            var selfInvolved = t.a != GuardAction.RunCommand
                && (t.s.IsSelf || (mutating && t.s.ContainsSelf) || (t.a == GuardAction.Move && (t.d.IsSelf || t.d.ContainsSelf)));
            var selfSafe = !selfInvolved || (sandbox.Kind == VerdictKind.Deny && full.Kind == VerdictKind.Deny);
            return z0Safe && dstSafe && notLooser && selfSafe;
        }));
    }

    [Fact]
    public void Cards_only_reach_deletion_through_explicit_confirmation_events()
    {
        var gen = Gen.ListOf(Gen.Elements(Enum.GetValues<CardEvent>()), 12)
            .SelectMany(evs => Gen.Elements(CardLocation.InPlace, CardLocation.Quarantined).Select(loc => (evs, loc)));
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), t =>
        {
            var state = CardState.Pending;
            var action = CardAction.None;
            var sawConfirm = false;
            var sawPermanent1 = false;
            var sawPermanent2 = false;
            foreach (var e in t.evs)
            {
                var step = CardMachine.Next(state, t.loc, action, e, isDirectory: false);
                if (step == null)
                {
                    continue;
                }

                sawConfirm |= e == CardEvent.Confirm;
                sawPermanent1 |= e == CardEvent.RequestPermanent;
                sawPermanent2 |= e == CardEvent.ConfirmPermanent;
                state = step.State;
                action = step.Action;
                if (state == CardState.Recycled && !sawConfirm)
                {
                    return false;
                }

                if (state == CardState.PermanentlyDeleted && !(sawPermanent1 && sawPermanent2))
                {
                    return false;
                }
            }

            return true;
        }));
    }

    [Fact]
    public void Nobody_but_the_shell_can_reach_full_access()
    {
        var cmd = from k in Gen.Elements(Enum.GetValues<ModeCommandKind>())
                  from actor in Gen.Elements(ModeMachine.ShellActor, "brain", "guard", "")
                  from hours in Gen.Choose(0, 200)
                  select new ModeCommand(k, actor, hours == 0 ? null : TimeSpan.FromHours(hours));
        var gen = Gen.ListOf(cmd, 10).Select(cmds => (cmds, 0));
        var t0 = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), t =>
        {
            var s = ModeState.Initial(t0);
            foreach (var c in t.cmds)
            {
                var before = s.Mode;
                var r = ModeMachine.Apply(s, c, t0);
                s = r.State;
                if (s.Mode == PermissionMode.FullAccess && before != PermissionMode.FullAccess
                    && (c.Actor != ModeMachine.ShellActor || c.Kind != ModeCommandKind.SetFullAccess))
                {
                    return false;
                }

                if (c.Kind is ModeCommandKind.EmergencyStop or ModeCommandKind.IntegrityFailure && r.Ok && s.Mode != PermissionMode.Sandbox)
                {
                    return false;
                }
            }

            return true;
        }));
    }

    [Fact]
    public void Semantic_review_can_only_block_tickets_never_approve_out_of_policy()
    {
        var t0 = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var gen = from zone in Gen.Elements(Enum.GetValues<Zone>())
                  from verdict in Gen.Elements(Enum.GetValues<SemanticVerdict>())
                  from ageMin in Gen.Choose(-10, 300)
                  from used in Gen.Choose(0, 3)
                  from revoked in Gen.Elements(true, false)
                  from src in Gen.Elements(Enum.GetValues<TicketSource>())
                  select (zone, verdict, ageMin, used, revoked, src);
        Check.One(Cfg, Prop.ForAll(gen.ToArbitrary(), t =>
        {
            var ticket = new InstructionTicket { Id = "T", Source = t.src, IssuedAt = t0, Text = "x", MaxItems = 2, UsedCount = t.used, Revoked = t.revoked };
            var r = TicketPolicy.Check(ticket, @"D:\d\a.zip", t.zone, PermissionMode.Sandbox, t0.AddMinutes(t.ageMin), t.verdict);
            // v0.9.2：没配置审查模型时跳过语义核对；配了而判为拦截或判断不了时永不放行
            var mayApprove = t.zone == Zone.Z2Managed && t.verdict is SemanticVerdict.Pass or SemanticVerdict.NotConfigured && t.ageMin is >= -1 and <= 120
                && t.used < 2 && !t.revoked && t.src is TicketSource.Console or TicketSource.OwnerQq;
            return (r == TicketCheck.Approved) == mayApprove;
        }));
    }
}
