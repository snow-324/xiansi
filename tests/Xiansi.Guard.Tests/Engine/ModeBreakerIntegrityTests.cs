using Microsoft.Data.Sqlite;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Engine;

/// <summary>权限模式、紧急停止、熔断、完整性（配置哈希与审计链）。</summary>
public sealed class ModeBreakerIntegrityTests : IDisposable
{
    private readonly TempGuard g = new(new BreakerLimits { DeleteRequestsPerHour = 3, SameErrorPer10Min = 4, CallsPerMinute = 50 });

    public void Dispose() => g.Dispose();

    [Fact]
    public void Full_access_interface_is_refused_in_sandbox()
    {
        var r = g.Call("run_command", ("command", "Remove-Item -Recurse C:\\Users"));
        Assert.Equal("requires_full_access", r.Code);
    }

    [Fact]
    public void Full_access_can_be_enabled_without_reviewer_but_run_command_is_still_unimplemented()
    {
        // v0.9.2 第 38 条：开全权限不再要求先配置审查模型
        Assert.False(g.Reviewer.IsConfigured);
        Assert.Equal("FullAccess", Str(g.Ap("mode.set", ("mode", "full_access"), ("hours", 2)), "mode"));
        Assert.Equal("not_implemented", g.Call("run_command", ("command", "dir")).Code);
    }

    [Fact]
    public void Full_access_unimplemented_parts_are_refused_and_it_reverts_automatically()
    {
        g.Reviewer.IsConfigured = true;
        var on = g.Ap("mode.set", ("mode", "full_access"), ("hours", 2));
        Assert.Equal("FullAccess", Str(on, "mode"));
        Assert.Equal("not_implemented", g.Call("run_command", ("command", "dir")).Code);
        // 全权限的放宽尚未实现：禁区依然按沙箱规则出越权卡片，自身文件依然拒绝
        TempGuard.Escalated(g.Call("stat", ("path", g.MakeFile(g.Forbidden, "f.txt"))), "zone_denied");
        Assert.Equal("self_files_denied", g.Call("stat", ("path", g.MakeFile(g.Data, "f.txt"))).Code);
        g.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal("Sandbox", Str(g.Call("guard_status"), "mode"));
        Assert.Equal("requires_full_access", g.Call("run_command", ("command", "dir")).Code);
    }

    [Fact]
    public void Brain_cannot_switch_mode_or_reach_approval_methods()
    {
        foreach (var m in Xiansi.Guard.Engine.GuardEngine.ApprovalMethods.Select(a => a.Method))
        {
            Assert.Equal("unknown_tool", g.Call(m).Code);
        }

        Assert.Equal("unknown_tool", g.Call("set_mode", ("mode", "full_access")).Code);
    }

    [Fact]
    public void Emergency_stop_blocks_everything_and_returns_to_sandbox()
    {
        g.Reviewer.IsConfigured = true;
        g.Ap("mode.set", ("mode", "full_access"));
        g.Ap("emergency.stop");
        Assert.Equal("Sandbox", Str(g.Ap("mode.get"), "mode"));
        Assert.Equal("emergency_stopped", g.Call("list_dir", ("path", g.Downloads)).Code);
        Assert.Equal("emergency_stopped", g.Ap("mode.set", ("mode", "full_access")).Code);
        g.Ap("emergency.resume");
        Assert.False(g.Call("list_dir", ("path", g.Downloads)).IsError);
    }

    [Fact]
    public void Mode_survives_restart()
    {
        g.Reviewer.IsConfigured = true;
        g.Ap("mode.set", ("mode", "full_access"), ("hours", 5));
        g.Restart();
        Assert.Equal("FullAccess", Str(g.Ap("mode.get"), "mode"));
        g.Ap("mode.set", ("mode", "sandbox"));
        g.Restart();
        Assert.Equal("Sandbox", Str(g.Ap("mode.get"), "mode"));
    }

    [Fact]
    public void Delete_flood_trips_breaker_until_reset()
    {
        for (var i = 0; i < 3; i++)
        {
            Assert.False(g.Call("request_delete_file", ("path", g.MakeFile(g.Downloads, $"{i}.tmp")), ("reason", "x")).IsError);
        }

        var r = g.Call("request_delete_file", ("path", g.MakeFile(g.Downloads, "4.tmp")), ("reason", "x"));
        Assert.Equal("breaker_tripped", r.Code);
        Assert.Equal("breaker_tripped", g.Call("list_dir", ("path", g.Downloads)).Code);
        Assert.Contains(g.Ap("alerts.list").Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "breaker");
        g.Ap("breakers.reset", ("name", "delete_flood"));
        Assert.False(g.Call("list_dir", ("path", g.Downloads)).IsError);
        // 窗口仍在：再申请依然触发
        Assert.Equal("breaker_tripped", g.Call("request_delete_file", ("path", g.MakeFile(g.Downloads, "5.tmp")), ("reason", "x")).Code);
        g.Ap("breakers.reset", ("name", "delete_flood"));
        g.Clock.Advance(TimeSpan.FromHours(1));
        Assert.False(g.Call("request_delete_file", ("path", g.MakeFile(g.Downloads, "6.tmp")), ("reason", "x")).IsError);
    }

    [Fact]
    public void Repeated_error_trips_breaker()
    {
        for (var i = 0; i < 4; i++)
        {
            Assert.Equal("path_dot_segment", g.Call("stat", ("path", g.Downloads + @"\..\x")).Code);
        }

        Assert.Equal("breaker_tripped", g.Call("stat", ("path", g.Downloads)).Code);
        g.Ap("breakers.reset", ("name", "repeated_error"));
        Assert.False(g.Call("stat", ("path", g.Downloads)).IsError);
    }

    [Fact]
    public void Rate_limit_rejects_bursts()
    {
        var limited = 0;
        for (var i = 0; i < 60; i++)
        {
            if (g.Call("stat", ("path", g.Downloads)).Code == "rate_limited")
            {
                limited++;
            }
        }

        Assert.Equal(10, limited);
        g.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.False(g.Call("stat", ("path", g.Downloads)).IsError);
    }

    [Fact]
    public void Game_check_interface_is_consulted()
    {
        g.StopEngine();
        using (var e = Xiansi.Guard.Engine.GuardEngine.Start(g.Settings, new Xiansi.Guard.Engine.GuardServices
        {
            Fs = g.Fs,
            RecycleBin = g.Bin,
            Clock = g.Clock,
            Game = new AlwaysGaming(),
        }))
        {
            Assert.Equal("user_gaming", e.CallTool("stat", Args(("path", g.Downloads)), g.Ctx).Code);
        }

        g.Restart();
    }

    private sealed class AlwaysGaming : Xiansi.Guard.Platform.IGameActivityProbe
    {
        public bool IsUserGaming() => true;
    }

    [Fact]
    public void Tampered_config_locks_guard_until_you_accept()
    {
        var cfg = g.Config with { Zones = g.Config.Zones with { Free = [g.Playground, g.Forbidden] } };
        g.WriteConfig(cfg);
        g.Restart();
        var m = g.Ap("mode.get");
        Assert.True(m.Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("config_hash_mismatch", Str(m, "lock_reason"));
        Assert.Equal("integrity_locked", g.Call("stat", ("path", g.Downloads)).Code);
        Assert.Equal("integrity_locked", g.Ap("mode.set", ("mode", "full_access")).Code);
        Assert.False(g.Ap("integrity.accept").IsError);
        Assert.False(g.Call("stat", ("path", g.Downloads)).IsError);
        g.Restart();
        Assert.False(g.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
    }

    [Fact]
    public void Accepting_an_invalid_config_is_refused_and_stays_locked()
    {
        g.WriteConfig(g.Config with { Zones = g.Config.Zones with { Free = [g.Playground, g.Forbidden] } });
        g.Restart();
        File.WriteAllText(g.ConfigPath, "{ broken");
        var r = g.Ap("integrity.accept");
        Assert.Equal("internal_error", r.Code);
        Assert.True(g.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        g.WriteConfig();
        Assert.False(g.Ap("integrity.accept").IsError);
    }

    [Fact]
    public void Tampered_audit_row_is_detected_at_startup()
    {
        g.Call("stat", ("path", g.Downloads));
        g.Call("stat", ("path", g.Desktop));
        g.StopEngine();
        Tamper("UPDATE audit SET payload = replace(payload, 'Desktop', 'Elsewhere') WHERE seq = (SELECT MAX(seq) FROM audit)");
        g.Restart();
        var m = g.Ap("mode.get");
        Assert.True(m.Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("audit_hash_mismatch", Str(m, "lock_reason"));
        Assert.False(g.Ap("integrity.accept").IsError);
        g.Restart();
        Assert.False(g.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.Equal("ok", Str(g.Ap("integrity.verify"), "audit"));
    }

    [Fact]
    public void Truncated_audit_tail_is_detected_via_anchor()
    {
        g.Call("stat", ("path", g.Downloads));
        g.StopEngine();
        Tamper("DELETE FROM audit WHERE seq = (SELECT MAX(seq) FROM audit)");
        g.Restart();
        Assert.Contains("audit_truncated", Str(g.Ap("mode.get"), "lock_reason"));
    }

    [Fact]
    public void Deleted_anchor_is_detected()
    {
        g.Call("stat", ("path", g.Downloads));
        g.StopEngine();
        File.Delete(Path.Combine(g.Data, "audit", "anchor.json"));
        g.Restart();
        Assert.Contains("audit_anchor_missing", Str(g.Ap("mode.get"), "lock_reason"));
    }

    [Fact]
    public void Audit_chain_is_valid_after_normal_work()
    {
        g.Call("request_delete_file", ("path", g.MakeFile(g.Downloads, "a.tmp")), ("reason", "x"));
        g.Restart();
        Assert.Equal("ok", Str(g.Ap("integrity.verify"), "audit"));
        Assert.Equal("ok", Str(g.Ap("integrity.verify"), "config"));
    }

    [Fact]
    public void Database_is_exclusively_locked_while_guard_runs()
    {
        using var other = new SqliteConnection($"Data Source={Path.Combine(g.Data, "guard.db")};Pooling=False;Default Timeout=1");
        other.Open();
        using var cmd = other.CreateCommand();
        cmd.CommandText = "INSERT INTO meta(key,value) VALUES('evil','1')";
        Assert.Throws<SqliteException>(() => cmd.ExecuteNonQuery());
    }

    [Fact]
    public void Invalid_config_prevents_start()
    {
        g.StopEngine();
        // 隔离区不在禁区里：拒绝启动
        var bad = g.Config with { QuarantineRoots = [Path.Combine(g.Downloads, "q")] };
        g.WriteConfig(bad);
        Assert.Throws<InvalidDataException>(() => g.StartEngine().Dispose());
        File.WriteAllText(g.ConfigPath, """{"version":1,"zones":{},"snapshot_root":"D:\\x","unexpected":1}""");
        Assert.ThrowsAny<Exception>(() => g.StartEngine().Dispose());
        g.WriteConfig();
        g.Restart();
    }

    private void Tamper(string sql)
    {
        using var c = new SqliteConnection($"Data Source={Path.Combine(g.Data, "guard.db")};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
