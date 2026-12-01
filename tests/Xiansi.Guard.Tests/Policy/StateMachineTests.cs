using System.Text.Json;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Tests.Policy;

public sealed class ModeMachineTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    private static ModeTransition A(ModeState s, ModeCommandKind k, string actor = ModeMachine.ShellActor, TimeSpan? d = null) =>
        ModeMachine.Apply(s, new ModeCommand(k, actor, d, "why"), T0);

    [Fact]
    public void Default_is_sandbox()
    {
        var s = ModeState.Initial(T0);
        Assert.Equal(PermissionMode.Sandbox, s.Mode);
        Assert.Null(ModeMachine.BlockReason(s));
        Assert.Equal(T0, s.ChangedAt);
    }

    [Fact]
    public void Tick_reverts_expired_full_access_only()
    {
        var full = new ModeState { Mode = PermissionMode.FullAccess, ExpiresAt = T0 };
        Assert.Equal(PermissionMode.Sandbox, ModeMachine.Tick(full, T0).Mode);
        var notYet = full with { ExpiresAt = T0.AddHours(1) };
        Assert.Same(notYet, ModeMachine.Tick(notYet, T0));
        var forever = full with { ExpiresAt = null };
        Assert.Same(forever, ModeMachine.Tick(forever, T0));
        var sandbox = new ModeState { ExpiresAt = T0.AddHours(-1) };
        Assert.Same(sandbox, ModeMachine.Tick(sandbox, T0));
    }

    [Fact]
    public void Only_shell_can_change_mode()
    {
        foreach (var k in new[] { ModeCommandKind.SetSandbox, ModeCommandKind.SetFullAccess, ModeCommandKind.EmergencyStop, ModeCommandKind.Resume, ModeCommandKind.IntegrityAccepted })
        {
            var t = A(ModeState.Initial(T0), k, actor: "brain");
            Assert.False(t.Ok);
            Assert.Equal(ModeMachine.NotShell, t.Code);
        }
    }

    [Fact]
    public void Full_access_preconditions()
    {
        var s = ModeState.Initial(T0);
        // v0.9.2：开全权限不再要求先配置审查模型
        Assert.True(A(s, ModeCommandKind.SetFullAccess).Ok);
        Assert.Equal(ModeMachine.Locked, A(s with { IntegrityLocked = true }, ModeCommandKind.SetFullAccess).Code);
        Assert.Equal(ModeMachine.Stopped, A(s with { EmergencyStopped = true }, ModeCommandKind.SetFullAccess).Code);
        Assert.Equal(ModeMachine.BadDuration, A(s, ModeCommandKind.SetFullAccess, d: TimeSpan.FromMinutes(30)).Code);
        Assert.Equal(ModeMachine.BadDuration, A(s, ModeCommandKind.SetFullAccess, d: TimeSpan.FromHours(169)).Code);
        var timed = A(s, ModeCommandKind.SetFullAccess, d: TimeSpan.FromHours(3));
        Assert.True(timed.Ok);
        Assert.Equal(T0.AddHours(3), timed.State.ExpiresAt);
        var forever = A(s, ModeCommandKind.SetFullAccess);
        Assert.Equal(PermissionMode.FullAccess, forever.State.Mode);
        Assert.Null(forever.State.ExpiresAt);
        Assert.Equal(PermissionMode.Sandbox, A(forever.State, ModeCommandKind.SetSandbox).State.Mode);
    }

    [Fact]
    public void Emergency_stop_and_resume()
    {
        var full = new ModeState { Mode = PermissionMode.FullAccess };
        var stopped = A(full, ModeCommandKind.EmergencyStop).State;
        Assert.Equal(PermissionMode.Sandbox, stopped.Mode);
        Assert.Equal(ModeMachine.Stopped, ModeMachine.BlockReason(stopped));
        var resumed = A(stopped, ModeCommandKind.Resume).State;
        Assert.Null(ModeMachine.BlockReason(resumed));
        Assert.Equal(PermissionMode.Sandbox, resumed.Mode);
    }

    [Fact]
    public void Integrity_failure_and_acceptance()
    {
        var full = new ModeState { Mode = PermissionMode.FullAccess, ExpiresAt = T0.AddHours(5) };
        var locked = A(full, ModeCommandKind.IntegrityFailure, actor: ModeMachine.GuardActor);
        Assert.True(locked.Ok);
        Assert.Equal(PermissionMode.Sandbox, locked.State.Mode);
        Assert.Equal("why", locked.State.LockReason);
        Assert.Equal(ModeMachine.Locked, ModeMachine.BlockReason(locked.State with { EmergencyStopped = true }));
        Assert.Equal(ModeMachine.NotLocked, A(full, ModeCommandKind.IntegrityAccepted).Code);
        var ok = A(locked.State, ModeCommandKind.IntegrityAccepted);
        Assert.True(ok.Ok);
        Assert.False(ok.State.IntegrityLocked);
        Assert.Null(ok.State.LockReason);
    }

    [Fact]
    public void Unknown_command_is_refused() =>
        Assert.Equal(ModeMachine.UnknownCommand, A(ModeState.Initial(T0), (ModeCommandKind)99).Code);
}

public sealed class CardMachineTests
{
    private static CardStep? N(CardState s, CardEvent e, CardLocation l = CardLocation.InPlace, CardAction a = CardAction.None, bool dir = false) =>
        CardMachine.Next(s, l, a, e, dir);

    [Fact]
    public void Pending_transitions()
    {
        Assert.Equal(new CardStep(CardState.Executing, CardAction.Recycle), N(CardState.Pending, CardEvent.Confirm));
        Assert.Equal(new CardStep(CardState.AwaitingPermanentConfirm, CardAction.None), N(CardState.Pending, CardEvent.RequestPermanent));
        Assert.Null(N(CardState.Pending, CardEvent.RequestPermanent, dir: true));
        Assert.Equal(new CardStep(CardState.Rejected, CardAction.None), N(CardState.Pending, CardEvent.Reject));
        Assert.Equal(new CardStep(CardState.Executing, CardAction.RestoreFromQuarantine), N(CardState.Pending, CardEvent.Reject, CardLocation.Quarantined));
        Assert.Null(N(CardState.Pending, CardEvent.Restore));
        Assert.Equal(new CardStep(CardState.Executing, CardAction.RestoreFromQuarantine), N(CardState.Pending, CardEvent.Restore, CardLocation.Quarantined));
        Assert.Equal(CardState.Voided, N(CardState.Pending, CardEvent.Mismatch)!.State);
        Assert.Null(N(CardState.Pending, CardEvent.Succeeded));
        Assert.Null(N(CardState.Pending, CardEvent.ConfirmPermanent));
    }

    [Fact]
    public void Awaiting_permanent_transitions()
    {
        var s = CardState.AwaitingPermanentConfirm;
        Assert.Equal(new CardStep(CardState.Executing, CardAction.PermanentDelete), N(s, CardEvent.ConfirmPermanent));
        Assert.Equal(CardState.Pending, N(s, CardEvent.CancelPermanent)!.State);
        Assert.Equal(CardState.Rejected, N(s, CardEvent.Reject)!.State);
        Assert.Equal(CardAction.RestoreFromQuarantine, N(s, CardEvent.Restore, CardLocation.Quarantined)!.Action);
        Assert.Equal(CardState.Voided, N(s, CardEvent.Mismatch)!.State);
        Assert.Null(N(s, CardEvent.Confirm));
    }

    [Fact]
    public void Executing_transitions()
    {
        var s = CardState.Executing;
        Assert.Equal(CardState.Recycled, N(s, CardEvent.Succeeded, a: CardAction.Recycle)!.State);
        Assert.Equal(CardState.PermanentlyDeleted, N(s, CardEvent.Succeeded, a: CardAction.PermanentDelete)!.State);
        Assert.Equal(CardState.Restored, N(s, CardEvent.Succeeded, a: CardAction.RestoreFromQuarantine)!.State);
        Assert.Null(N(s, CardEvent.Succeeded, a: CardAction.None));
        Assert.Equal(CardState.Pending, N(s, CardEvent.Failed, a: CardAction.Recycle)!.State);
        Assert.Equal(CardState.Voided, N(s, CardEvent.Mismatch, a: CardAction.Recycle)!.State);
        Assert.Equal(CardState.DeletedUnverified, N(s, CardEvent.DeletedUnverified, a: CardAction.Recycle)!.State);
        Assert.Null(N(s, CardEvent.DeletedUnverified, a: CardAction.PermanentDelete));
        Assert.Null(N(s, CardEvent.Confirm, a: CardAction.Recycle));
    }

    [Theory]
    [InlineData(CardState.Recycled)]
    [InlineData(CardState.PermanentlyDeleted)]
    [InlineData(CardState.Rejected)]
    [InlineData(CardState.Restored)]
    [InlineData(CardState.Voided)]
    [InlineData(CardState.DeletedUnverified)]
    public void Terminal_states_accept_nothing(CardState s)
    {
        Assert.True(CardMachine.IsTerminal(s));
        foreach (var e in Enum.GetValues<CardEvent>())
        {
            Assert.Null(N(s, e));
        }
    }

    [Theory]
    [InlineData(CardState.Pending)]
    [InlineData(CardState.AwaitingPermanentConfirm)]
    [InlineData(CardState.Executing)]
    public void Non_terminal(CardState s) => Assert.False(CardMachine.IsTerminal(s));
}

public sealed class EscalationCardMachineTests
{
    private static CardStep? N(CardState s, CardEvent e, CardAction a = CardAction.None) =>
        CardMachine.Next(s, CardLocation.InPlace, a, e, isDirectory: false, CardKind.Escalation);

    [Fact]
    public void Pending_escalation()
    {
        Assert.Equal(new CardStep(CardState.Executing, CardAction.RunEscalated), N(CardState.Pending, CardEvent.Confirm));
        Assert.Equal(CardState.Rejected, N(CardState.Pending, CardEvent.Reject)!.State);
        Assert.Equal(CardState.Voided, N(CardState.Pending, CardEvent.Mismatch)!.State);
        // 越权卡片没有永久删除、没有恢复
        Assert.Null(N(CardState.Pending, CardEvent.RequestPermanent));
        Assert.Null(N(CardState.Pending, CardEvent.Restore));
        Assert.Null(N(CardState.Pending, CardEvent.Succeeded));
    }

    [Fact]
    public void Executing_escalation()
    {
        Assert.Equal(CardState.Executed, N(CardState.Executing, CardEvent.Succeeded, CardAction.RunEscalated)!.State);
        Assert.Equal(CardState.Pending, N(CardState.Executing, CardEvent.Failed, CardAction.RunEscalated)!.State);
        Assert.Equal(CardState.Voided, N(CardState.Executing, CardEvent.Mismatch, CardAction.RunEscalated)!.State);
        Assert.Null(N(CardState.Executing, CardEvent.Confirm, CardAction.RunEscalated));
        // 执行中但动作不是「执行越权」：不合法
        Assert.Null(N(CardState.Executing, CardEvent.Succeeded, CardAction.Recycle));
    }

    [Theory]
    [InlineData(CardState.Executed)]
    [InlineData(CardState.Rejected)]
    [InlineData(CardState.Voided)]
    [InlineData(CardState.AwaitingPermanentConfirm)]
    public void Approval_is_never_reusable(CardState s)
    {
        foreach (var e in Enum.GetValues<CardEvent>())
        {
            Assert.Null(N(s, e, CardAction.RunEscalated));
        }
    }

    [Fact]
    public void Executed_is_terminal()
    {
        Assert.True(CardMachine.IsTerminal(CardState.Executed));
        foreach (var e in Enum.GetValues<CardEvent>())
        {
            Assert.Null(CardMachine.Next(CardState.Executed, CardLocation.InPlace, CardAction.None, e, false));
        }
    }
}

public sealed class TicketPolicyTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    private static InstructionTicket T(TicketSource src = TicketSource.Console) => new()
    {
        Id = "T1",
        Source = src,
        IssuedAt = T0,
        Text = "删掉下载里的安装包",
        ScopeRoots = [@"D:\Downloads"],
        Extensions = [".exe"],
        MaxItems = 2,
    };

    private static TicketCheck C(InstructionTicket? t, string path = @"D:\Downloads\a.exe", Zone z = Zone.Z2Managed, DateTimeOffset? now = null, SemanticVerdict v = SemanticVerdict.Pass) =>
        TicketPolicy.Check(t, path, z, PermissionMode.Sandbox, now ?? T0.AddMinutes(5), v);

    [Fact]
    public void All_checks()
    {
        Assert.Equal(TicketCheck.Approved, C(T()));
        Assert.Equal(TicketCheck.Approved, C(T(TicketSource.OwnerQq)));
        Assert.Equal(TicketCheck.Missing, C(null));
        Assert.Equal(TicketCheck.BadSource, C(T(TicketSource.Unknown)));
        Assert.Equal(TicketCheck.BadSource, C(T((TicketSource)9)));
        Assert.Equal(TicketCheck.NotYetValid, C(T(), now: T0.AddMinutes(-5)));
        Assert.Equal(TicketCheck.Approved, C(T(), now: T0.AddSeconds(-30)));
        Assert.Equal(TicketCheck.Expired, C(T(), now: T0.AddHours(2).AddSeconds(1)));
        Assert.Equal(TicketCheck.Approved, C(T(), now: T0.AddHours(2)));
        Assert.Equal(TicketCheck.Revoked, C(T() with { Revoked = true }));
        Assert.Equal(TicketCheck.Exhausted, C(T() with { UsedCount = 2 }));
        Assert.Equal(TicketCheck.OutOfZone, C(T(), z: Zone.Z3Free));
        Assert.Equal(TicketCheck.OutOfZone, C(T(), z: Zone.Z0Forbidden));
        Assert.Equal(TicketCheck.OutOfScope, C(T(), path: @"D:\Desktop\a.exe"));
        Assert.Equal(TicketCheck.OutOfScope, C(T(), path: @"D:\Downloads\a.jpg"));
        Assert.Equal(TicketCheck.Approved, C(T() with { ScopeRoots = [], Extensions = [] }, path: @"D:\Desktop\a.jpg"));
        Assert.Equal(TicketCheck.Approved, C(T(), path: @"D:\Downloads\A.EXE"));
        Assert.Equal(TicketCheck.Approved, C(T(), v: SemanticVerdict.NotConfigured));
        Assert.Equal(TicketCheck.SemanticBlocked, C(T(), v: SemanticVerdict.Block));
        Assert.Equal(TicketCheck.SemanticBlocked, C(T(), v: SemanticVerdict.Unsure));
        // RT-09：带扩展名过滤的票据不匹配文件夹；被 Guard 近期移动/改名过的项退回卡片
        Assert.Equal(TicketCheck.OutOfScope, TicketPolicy.Check(T(), @"D:\Downloads\dir.exe", Zone.Z2Managed, PermissionMode.Sandbox, T0.AddMinutes(5), SemanticVerdict.Pass, isDirectory: true));
        Assert.Equal(TicketCheck.Approved, TicketPolicy.Check(T() with { Extensions = [] }, @"D:\Downloads\dir", Zone.Z2Managed, PermissionMode.Sandbox, T0.AddMinutes(5), SemanticVerdict.Pass, isDirectory: true));
        Assert.Equal(TicketCheck.RecentlyMoved, TicketPolicy.Check(T(), @"D:\Downloads\a.exe", Zone.Z2Managed, PermissionMode.Sandbox, T0.AddMinutes(5), SemanticVerdict.Pass, recentlyMovedByGuard: true));
    }
}

public sealed class AutoRuleTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Validation()
    {
        var ok = new AutoRule { Id = "R", Extensions = [".tmp"], MinAgeDays = 7, MaxSizeBytes = 10 };
        Assert.Null(AutoRulePolicy.Validate(ok));
        Assert.Equal("rule_zone_must_be_managed", AutoRulePolicy.Validate(ok with { Zones = [] }));
        Assert.Equal("rule_zone_must_be_managed", AutoRulePolicy.Validate(ok with { Zones = [Zone.Z2Managed, Zone.Z0Forbidden] }));
        Assert.Equal("rule_bad_extension", AutoRulePolicy.Validate(ok with { Extensions = [.. Enumerable.Range(0, 33).Select(i => ".e" + i)] }));
        Assert.Equal("rule_bad_extension", AutoRulePolicy.Validate(ok with { Extensions = ["."] }));
        Assert.Equal("rule_bad_extension", AutoRulePolicy.Validate(ok with { Extensions = ["." + new string('x', 16)] }));
        Assert.Equal("rule_bad_extension", AutoRulePolicy.Validate(ok with { Extensions = ["tmp"] }));
        Assert.Equal("rule_bad_extension", AutoRulePolicy.Validate(ok with { Extensions = [".TMP"] }));
        Assert.Equal("rule_bad_age", AutoRulePolicy.Validate(ok with { MinAgeDays = -1 }));
        Assert.Equal("rule_bad_age", AutoRulePolicy.Validate(ok with { MinAgeDays = 3651 }));
        Assert.Equal("rule_bad_size", AutoRulePolicy.Validate(ok with { MaxSizeBytes = -1 }));
        Assert.Null(AutoRulePolicy.Validate(ok with { MaxSizeBytes = null, Extensions = [] }));
    }

    [Fact]
    public void Matching()
    {
        var r = new AutoRule { Id = "R", Extensions = [".tmp"], MinAgeDays = 7, MaxSizeBytes = 10 };
        bool M(AutoRule rule, Zone z = Zone.Z2Managed, string p = @"D:\d\a.TMP", bool dir = false, long size = 5, int ageDays = 8) =>
            AutoRulePolicy.Matches(rule, z, p, dir, size, Now.AddDays(-ageDays), Now);
        Assert.True(M(r));
        Assert.False(M(r with { Enabled = false }));
        Assert.False(M(r, dir: true));
        Assert.False(M(r, z: Zone.Z3Free));
        Assert.False(M(r, p: @"D:\d\a.txt"));
        Assert.False(M(r, ageDays: 6));
        Assert.False(M(r, size: 11));
        Assert.True(M(r, size: 10));
        Assert.True(M(r with { Extensions = [], MaxSizeBytes = null }, p: @"D:\d\x.iso", size: long.MaxValue));
        // MinAgeDays=0 不因微小时间偏差拒绝；被 Guard 近期改名/移动的项不匹配自动规则
        Assert.True(AutoRulePolicy.Matches(r with { MinAgeDays = 0 }, Zone.Z2Managed, @"D:\d\a.tmp", false, 5, Now.AddSeconds(5), Now));
        Assert.False(AutoRulePolicy.Matches(r, Zone.Z2Managed, @"D:\d\a.tmp", false, 5, Now.AddDays(-8), Now, recentlyMovedByGuard: true));
    }
}

public sealed class SmallPolicyTests
{
    private static readonly Fingerprint F = new(1, "id", 10, 100, "h");

    [Fact]
    public void Fingerprint_compare()
    {
        Assert.Equal(FingerprintDiff.Same, FingerprintPolicy.Compare(F, F with { }));
        Assert.Equal(FingerprintDiff.Identity, FingerprintPolicy.Compare(F, F with { VolumeSerial = 2 }));
        Assert.Equal(FingerprintDiff.Identity, FingerprintPolicy.Compare(F, F with { FileId = "other" }));
        Assert.Equal(FingerprintDiff.Size, FingerprintPolicy.Compare(F, F with { Size = 11 }));
        Assert.Equal(FingerprintDiff.LastWrite, FingerprintPolicy.Compare(F, F with { LastWriteUtcTicks = 101 }));
        Assert.Equal(FingerprintDiff.Content, FingerprintPolicy.Compare(F, F with { ContentHash = "x" }));
    }

    [Fact]
    public void Sliding_window_and_quota()
    {
        var t = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var w = new SlidingWindow(TimeSpan.FromMinutes(1));
        Assert.Equal(TimeSpan.FromMinutes(1), w.Window);
        Assert.Equal(0, w.Count(t));
        w.Add(t);
        w.Add(t.AddSeconds(30));
        Assert.Equal(2, w.Count(t.AddSeconds(59)));
        Assert.Equal(1, w.Count(t.AddSeconds(60)));
        Assert.Equal(0, w.Count(t.AddSeconds(120)));

        var l = new BreakerLimits { DeleteRequestsPerHour = 2, SameErrorPer10Min = 3, CallsPerMinute = 4 };
        Assert.Equal(QuotaOutcome.Ok, QuotaPolicy.CheckCall(3, l));
        Assert.Equal(QuotaOutcome.RateLimited, QuotaPolicy.CheckCall(4, l));
        Assert.Equal(QuotaOutcome.Ok, QuotaPolicy.CheckDelete(1, l));
        Assert.Equal(QuotaOutcome.TripDeleteFlood, QuotaPolicy.CheckDelete(2, l));
        Assert.Equal(QuotaOutcome.Ok, QuotaPolicy.CheckError(2, l));
        Assert.Equal(QuotaOutcome.TripRepeatedError, QuotaPolicy.CheckError(3, l));
        Assert.Equal(200, new BreakerLimits().DeleteRequestsPerHour);
    }

    [Theory]
    [InlineData(IntentKind.QuarantineMove, true, true, true, ReconcileOutcome.RolledForward)]
    [InlineData(IntentKind.RestoreMove, true, false, false, ReconcileOutcome.RolledBack)]
    [InlineData(IntentKind.SnapshotDelete, true, true, false, ReconcileOutcome.RolledBack)]
    [InlineData(IntentKind.Move, false, false, false, ReconcileOutcome.NeedsAttention)]
    [InlineData(IntentKind.Move, false, true, false, ReconcileOutcome.NeedsAttention)]
    [InlineData(IntentKind.PermanentDelete, true, false, false, ReconcileOutcome.RolledBack)]
    [InlineData(IntentKind.PermanentDelete, false, false, false, ReconcileOutcome.RolledForward)]
    [InlineData(IntentKind.WriteViaTemp, true, false, false, ReconcileOutcome.RolledBack)]
    [InlineData(IntentKind.WriteViaTemp, false, true, true, ReconcileOutcome.RolledForward)]
    [InlineData(IntentKind.CreateDir, false, true, false, ReconcileOutcome.RolledBack)]
    [InlineData(IntentKind.WriteInPlace, true, false, false, ReconcileOutcome.RolledBack)]
    [InlineData(IntentKind.WriteInPlace, false, false, false, ReconcileOutcome.NeedsAttention)]
    [InlineData((IntentKind)99, true, true, true, ReconcileOutcome.NeedsAttention)]
    public void Reconcile_decisions(IntentKind k, bool src, bool tgt, bool id, ReconcileOutcome expected) =>
        Assert.Equal(expected, ReconcilePolicy.Decide(k, src, tgt, id, null));

    [Fact]
    public void Reconcile_recycle()
    {
        Assert.Equal(ReconcileOutcome.RolledBack, ReconcilePolicy.Decide(IntentKind.Recycle, true, false, false, null));
        Assert.Equal(ReconcileOutcome.RolledForward, ReconcilePolicy.Decide(IntentKind.Recycle, false, false, false, true));
        // RT-01b：无法证实进回收站（null）绝不静默按已回收补完，必须告警
        Assert.Equal(ReconcileOutcome.NeedsAttention, ReconcilePolicy.Decide(IntentKind.Recycle, false, false, false, null));
        Assert.Equal(ReconcileOutcome.NeedsAttention, ReconcilePolicy.Decide(IntentKind.Recycle, false, false, false, false));
    }
}

public sealed class ArgSchemaTests
{
    private static readonly ArgSchema S = new(
        new ArgSpec("s", ArgType.String) { MinLength = 2, MaxLength = 5, Description = "字符串" },
        new ArgSpec("e", ArgType.String, false) { Enum = ["a", "b"] },
        new ArgSpec("i", ArgType.Integer, false) { Min = 1, Max = 10 },
        new ArgSpec("b", ArgType.Boolean, false),
        new ArgSpec("arr", ArgType.StringArray, false) { MaxItems = 2, MaxLength = 3 });

    private static Dictionary<string, JsonElement> A(object o) =>
        JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(JsonSerializer.Serialize(o))!;

    [Fact]
    public void Accepts_valid()
    {
        Assert.Null(S.Validate(A(new { s = "abc" })));
        Assert.Null(S.Validate(A(new { s = "abc", e = "a", i = 10, b = false, arr = new[] { "x", "yz" } })));
        Assert.Null(S.Validate(A(new { s = "abc", b = true, e = (string?)null })));
        Assert.Null(new ArgSchema().Validate(null));
    }

    [Theory]
    [InlineData("""{"s":"abc","zzz":1}""", "arg_unknown: zzz")]
    [InlineData("""{}""", "arg_missing: s")]
    [InlineData("""{"s":null}""", "arg_missing: s")]
    [InlineData("""{"s":1}""", "arg_type: s")]
    [InlineData("""{"s":"a"}""", "arg_length: s")]
    [InlineData("""{"s":"abcdef"}""", "arg_length: s")]
    [InlineData("""{"s":"a\u0000b"}""", "arg_nul: s")]
    [InlineData("""{"s":"abc","e":"c"}""", "arg_enum: e")]
    [InlineData("""{"s":"abc","i":"1"}""", "arg_type: i")]
    [InlineData("""{"s":"abc","i":1.5}""", "arg_type: i")]
    [InlineData("""{"s":"abc","i":0}""", "arg_range: i")]
    [InlineData("""{"s":"abc","i":11}""", "arg_range: i")]
    [InlineData("""{"s":"abc","b":"true"}""", "arg_type: b")]
    [InlineData("""{"s":"abc","arr":"x"}""", "arg_type: arr")]
    [InlineData("""{"s":"abc","arr":["a","b","c"]}""", "arg_too_many_items: arr")]
    [InlineData("""{"s":"abc","arr":[1]}""", "arg_type: arr")]
    [InlineData("""{"s":"abc","arr":["toolong"]}""", "arg_length: arr")]
    public void Rejects(string json, string error) =>
        Assert.Equal(error, S.Validate(JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)));

    [Fact]
    public void Clips_long_unknown_keys()
    {
        var key = new string('k', 100);
        var err = S.Validate(A(new Dictionary<string, object> { ["s"] = "abc", [key] = 1 }));
        Assert.StartsWith("arg_unknown: " + new string('k', 64) + "…", err);
    }

    [Fact]
    public void Unknown_type_is_rejected()
    {
        var odd = new ArgSchema(new ArgSpec("x", (ArgType)99));
        Assert.Equal("arg_type: x", odd.Validate(A(new { x = 1 })));
        var nonEmpty = new ArgSchema(new ArgSpec("ids", ArgType.StringArray) { MinItems = 1, MaxItems = 2 });
        Assert.Equal("arg_too_few_items: ids", nonEmpty.Validate(A(new { ids = Array.Empty<string>() })));
        Assert.Null(nonEmpty.Validate(A(new { ids = new[] { "a" } })));
    }

    [Fact]
    public void Json_schema_is_closed()
    {
        var js = S.ToJsonSchema();
        Assert.False(js.GetProperty("additionalProperties").GetBoolean());
        Assert.Equal("object", js.GetProperty("type").GetString());
        Assert.Equal(["s"], js.GetProperty("required").EnumerateArray().Select(e => e.GetString()!).ToArray());
        var p = js.GetProperty("properties");
        Assert.Equal("string", p.GetProperty("s").GetProperty("type").GetString());
        Assert.Equal(5, p.GetProperty("s").GetProperty("maxLength").GetInt32());
        Assert.Equal("字符串", p.GetProperty("s").GetProperty("description").GetString());
        Assert.Equal(2, p.GetProperty("e").GetProperty("enum").GetArrayLength());
        Assert.Equal("integer", p.GetProperty("i").GetProperty("type").GetString());
        Assert.Equal("boolean", p.GetProperty("b").GetProperty("type").GetString());
        Assert.Equal("array", p.GetProperty("arr").GetProperty("type").GetString());
        Assert.Equal(2, p.GetProperty("arr").GetProperty("maxItems").GetInt32());
        Assert.Equal(S.Specs.Count, p.EnumerateObject().Count());
    }
}
