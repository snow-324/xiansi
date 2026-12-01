using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;
using Xiansi.Supervisor.Autostart;
using Xiansi.Supervisor.Restart;

namespace Xiansi.Supervisor.Tests;

public sealed class RestartPolicyTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Backoff_doubles_with_each_consecutive_crash_and_is_capped()
    {
        var p = new RestartPolicy(new RestartOptions { Base = TimeSpan.FromMilliseconds(500), Max = TimeSpan.FromSeconds(4), CrashLimit = 100 });
        var delays = new List<double>();
        for (var i = 0; i < 6; i++)
        {
            p.RecordStart("core", T0.AddSeconds(i));
            delays.Add(p.OnExit("core", T0.AddSeconds(i).AddMilliseconds(100), true).Delay.TotalMilliseconds);
        }

        Assert.Equal([500, 1000, 2000, 4000, 4000, 4000], delays);
    }

    [Fact]
    public void A_stable_run_resets_the_backoff()
    {
        var p = new RestartPolicy(new RestartOptions { StableAfter = TimeSpan.FromMinutes(2), CrashLimit = 100 });
        p.RecordStart("core", T0);
        Assert.Equal(500, p.OnExit("core", T0.AddSeconds(1), true).Delay.TotalMilliseconds);
        p.RecordStart("core", T0.AddSeconds(2));
        Assert.Equal(1000, p.OnExit("core", T0.AddSeconds(3), true).Delay.TotalMilliseconds);
        p.RecordStart("core", T0.AddSeconds(4));
        // 稳定跑了 5 分钟再崩：从头算
        Assert.Equal(500, p.OnExit("core", T0.AddMinutes(5), true).Delay.TotalMilliseconds);
    }

    [Fact]
    public void Each_process_has_its_own_backoff()
    {
        var p = new RestartPolicy(new RestartOptions { CrashLimit = 100 });
        p.RecordStart("core", T0);
        p.RecordStart("shell", T0);
        p.OnExit("core", T0.AddSeconds(1), true);
        p.OnExit("core", T0.AddSeconds(2), true);
        Assert.Equal(500, p.OnExit("shell", T0.AddSeconds(3), false).Delay.TotalMilliseconds);
    }

    [Theory]
    [InlineData(4, false)]
    [InlineData(5, true)]
    [InlineData(6, true)]
    public void Five_crashes_within_ten_minutes_means_safe_mode(int crashes, bool safe)
    {
        var p = new RestartPolicy();
        var last = default(RestartDecision);
        for (var i = 0; i < crashes; i++)
        {
            p.RecordStart("core", T0.AddMinutes(i));
            last = p.OnExit(i % 2 == 0 ? "core" : "guard", T0.AddMinutes(i).AddSeconds(1), true);
        }

        Assert.Equal(safe, last!.EnterSafeMode);
        Assert.Equal(crashes, last.CrashesInWindow);
    }

    [Fact]
    public void Crashes_older_than_the_window_do_not_count()
    {
        var p = new RestartPolicy();
        for (var i = 0; i < 4; i++)
        {
            p.OnExit("core", T0.AddMinutes(i), true);
        }

        // 第 5 次发生在 10 分 30 秒：第 1 次（0 分）已出窗口，窗口里是 1、2、3 分钟的 + 本次 = 4 次
        var d = p.OnExit("core", T0.AddMinutes(10).AddSeconds(30), true);
        Assert.False(d.EnterSafeMode);
        Assert.Equal(4, d.CrashesInWindow);
    }

    [Fact]
    public void Window_boundary_is_exactly_ten_minutes()
    {
        var p = new RestartPolicy();
        for (var i = 0; i < 4; i++)
        {
            p.OnExit("core", T0, true);
        }

        // 恰好 10 分钟时仍在窗口内
        Assert.True(p.OnExit("core", T0.AddMinutes(10), true).EnterSafeMode);
        var q = new RestartPolicy();
        for (var i = 0; i < 4; i++)
        {
            q.OnExit("core", T0, true);
        }

        Assert.False(q.OnExit("core", T0.AddMinutes(10).AddMilliseconds(1), true).EnterSafeMode);
    }

    [Fact]
    public void Shell_crashes_back_off_but_never_count_toward_safe_mode()
    {
        var p = new RestartPolicy();
        RestartDecision d = null!;
        for (var i = 0; i < 20; i++)
        {
            d = p.OnExit("shell", T0.AddSeconds(i), false);
        }

        Assert.False(d.EnterSafeMode);
        Assert.Equal(0, d.CrashesInWindow);
    }

    [Fact]
    public void Reset_clears_counts_and_backoff()
    {
        var p = new RestartPolicy();
        for (var i = 0; i < 5; i++)
        {
            p.OnExit("core", T0.AddSeconds(i), true);
        }

        p.Reset();
        Assert.Equal(0, p.CrashesInWindow(T0.AddSeconds(6)));
        var d = p.OnExit("core", T0.AddSeconds(7), true);
        Assert.Equal(500, d.Delay.TotalMilliseconds);
        Assert.False(d.EnterSafeMode);
    }
}

public sealed class SupervisorStateTests
{
    [Fact]
    public void State_persists_and_a_corrupt_file_is_ignored()
    {
        using var t = new M2Temp("state");
        var dir = t.Dir("s");
        var s = new SupervisorState(dir);
        s.SafeMode = true;
        Assert.True(new SupervisorState(dir).SafeMode);
        File.WriteAllText(Path.Combine(dir, "state.json"), "{{{ not json");
        Assert.False(new SupervisorState(dir).SafeMode);
    }

    [Fact]
    public void Start_counting_uses_a_window()
    {
        using var t = new M2Temp("state");
        var s = new SupervisorState(t.Dir("s"));
        var t0 = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        Assert.Equal(1, s.RecordStart(t0, TimeSpan.FromMinutes(10)));
        Assert.Equal(2, s.RecordStart(t0.AddMinutes(5), TimeSpan.FromMinutes(10)));
        Assert.Equal(2, s.RecordStart(t0.AddMinutes(14), TimeSpan.FromMinutes(10))); // 第一次已出窗口
        s.ClearStarts();
        Assert.Equal(1, s.RecordStart(t0.AddMinutes(15), TimeSpan.FromMinutes(10)));
    }
}

public sealed class OptionsTests
{
    [Fact]
    public void Pipe_names_and_instance_key()
    {
        var o = new SupervisorOptions { GuardExe = "", CoreExe = "", ShellExe = "" };
        Assert.Equal("xiansi.guard.mcp", o.McpPipe);
        Assert.Equal("xiansi.guard.approval", o.ApprovalPipe);
        var t = o with { PipeSuffix = "x" };
        Assert.Equal("xiansi.guard.mcp.x", t.McpPipe);
        // 单实例键由数据根目录决定，大小写无关
        Assert.Equal((o with { DataRoot = @"C:\A" }).InstanceKey(), (o with { DataRoot = @"c:\a" }).InstanceKey());
        Assert.NotEqual((o with { DataRoot = @"C:\A" }).InstanceKey(), (o with { DataRoot = @"C:\B" }).InstanceKey());
        Assert.Equal(Path.Combine(@"D:\Xiansi\data", "guard", "config", "guard.json"), o.GuardConfigPath);
    }
}

public sealed class AutostartTests : IDisposable
{
    private readonly M2Temp _t = new("auto");
    private readonly string _key = @"Software\Xiansi\_test\Run-" + Guid.NewGuid().ToString("N")[..8];

    public void Dispose()
    {
        Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(@"Software\Xiansi\_test", throwOnMissingSubKey: false);
        _t.Dispose();
    }

    private sealed class MemoryStore : IRunKeyStore
    {
        public Dictionary<string, string> Values { get; } = [];

        public string? Get(string name) => Values.GetValueOrDefault(name);

        public void Set(string name, string command) => Values[name] = command;

        public bool Remove(string name) => Values.Remove(name);
    }

    private string FakeExe()
    {
        var p = _t.Path_("Xiansi.Supervisor.exe");
        File.WriteAllText(p, string.Empty);
        return p;
    }

    [Fact]
    public void Install_writes_a_quoted_command_with_boot_reason_and_is_idempotent()
    {
        var store = new MemoryStore();
        var i = new AutostartInstaller(store);
        var r = i.Install(FakeExe());
        Assert.True(r.Changed);
        var cmd = store.Values[AutostartInstaller.ValueName];
        Assert.StartsWith("\"" + FakeExe() + "\" run --start-reason boot", cmd);
        Assert.False(i.Install(FakeExe()).Changed);
        Assert.Equal(cmd, i.Current());
    }

    [Fact]
    public void Install_refuses_a_missing_exe_and_changes_nothing()
    {
        var store = new MemoryStore();
        var r = new AutostartInstaller(store).Install(_t.Path_("nope.exe"));
        Assert.False(r.Changed);
        Assert.Empty(store.Values);
    }

    [Fact]
    public void Install_changes_the_value_when_the_exe_moves_and_uninstall_removes_only_ours()
    {
        var store = new MemoryStore();
        store.Values["SomethingElse"] = "keep";
        var i = new AutostartInstaller(store);
        i.Install(FakeExe());
        var other = _t.Path_("sub");
        Directory.CreateDirectory(other);
        var moved = Path.Combine(other, "Xiansi.Supervisor.exe");
        File.WriteAllText(moved, string.Empty);
        Assert.True(i.Install(moved).Changed);
        Assert.True(i.Uninstall().Changed);
        Assert.False(i.Uninstall().Changed);
        Assert.Equal("keep", Assert.Single(store.Values).Value);
    }

    [Fact]
    public void Data_root_can_be_part_of_the_command()
    {
        var cmd = AutostartInstaller.BuildCommand(FakeExe(), @"D:\Xiansi\_spike\m2-x");
        Assert.EndsWith("--data-root \"D:\\Xiansi\\_spike\\m2-x\"", cmd);
    }

    [Fact]
    public void Real_registry_store_round_trips_on_a_scratch_key_not_the_real_run_key()
    {
        // 验证真实的注册表读写代码，但键在 HKCU\Software\Xiansi\_test 下，绝不碰 HKCU\...\CurrentVersion\Run
        Assert.NotEqual(RegistryRunKeyStore.RealRunKey, _key);
        var store = new RegistryRunKeyStore(_key);
        var i = new AutostartInstaller(store);
        Assert.Null(i.Current());
        Assert.True(i.Install(FakeExe()).Changed);
        Assert.Equal(AutostartInstaller.BuildCommand(FakeExe()), new RegistryRunKeyStore(_key).Get(AutostartInstaller.ValueName));
        Assert.True(i.Uninstall().Changed);
        Assert.Null(store.Get(AutostartInstaller.ValueName));
        Assert.False(store.Remove("never-existed"));
    }

    [Fact]
    public void The_real_run_key_constant_is_the_documented_one()
    {
        Assert.Equal(@"Software\Microsoft\Windows\CurrentVersion\Run", RegistryRunKeyStore.RealRunKey);
    }
}

public sealed class OrchestratorStartTests : IDisposable
{
    private readonly OrchRig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Start_order_is_core_and_shell_first_then_guard_with_pids_and_tokens_on_stdin()
    {
        await _r.StartAsync();
        Assert.Equal(["core", "shell", "guard"], _r.Launcher.StartOrder());

        var boot = JsonNode.Parse(_r.Guard.Written[0])!.AsObject();
        Assert.Equal(_r.Core.Pid, boot["brain_pid"]!.GetValue<int>());
        Assert.Equal(_r.Shell.Pid, boot["shell_pid"]!.GetValue<int>());
        var mcp = boot["mcp_token"]!.GetValue<string>();
        var ap = boot["approval_token"]!.GetValue<string>();
        Assert.Equal(64, mcp.Length);
        Assert.NotEqual(mcp, ap);
    }

    [Fact]
    public async Task Guard_pid_and_the_matching_token_go_to_core_and_shell_over_stdin_and_nowhere_else()
    {
        await _r.StartAsync();
        var boot = JsonNode.Parse(_r.Guard.Written[0])!.AsObject();
        var coreReady = _r.Core.Last(Wire.GuardReady)!;
        Assert.Equal(_r.Guard.Pid, coreReady["guard_pid"]!.GetValue<int>());
        Assert.Equal(boot["mcp_token"]!.GetValue<string>(), coreReady["token"]!.GetValue<string>());
        Assert.Equal("xiansi.guard.mcp.t", coreReady["mcp_pipe"]!.GetValue<string>());
        var shellReady = _r.Shell.Last(Wire.GuardReady)!;
        Assert.Equal(_r.Guard.Pid, shellReady["guard_pid"]!.GetValue<int>());
        Assert.Equal(boot["approval_token"]!.GetValue<string>(), shellReady["token"]!.GetValue<string>());
        Assert.Equal("xiansi.guard.approval.t", shellReady["approval_pipe"]!.GetValue<string>());

        // 令牌不在任何命令行参数里，也不会进日志
        foreach (var c in _r.Launcher.Started)
        {
            Assert.DoesNotContain(c.Spec.Args, a => a.Contains(boot["mcp_token"]!.GetValue<string>()) || a.Contains(boot["approval_token"]!.GetValue<string>()));
        }

        Assert.DoesNotContain(_r.Log, l => l.Contains(boot["mcp_token"]!.GetValue<string>()) || l.Contains(boot["approval_token"]!.GetValue<string>()));
        // Core 拿不到审批令牌，Shell 拿不到 MCP 令牌
        Assert.DoesNotContain(_r.Core.Written, l => l.Contains(boot["approval_token"]!.GetValue<string>()));
        Assert.DoesNotContain(_r.Shell.Written, l => l.Contains(boot["mcp_token"]!.GetValue<string>()));
    }

    [Fact]
    public async Task Job_and_tuning_policy_guard_and_core_in_job_shell_not_core_tuned()
    {
        await _r.StartAsync();
        Assert.True(_r.Guard.Spec.InJob);
        Assert.True(_r.Core.Spec.InJob);
        Assert.False(_r.Shell.Spec.InJob);
        Assert.True(_r.Core.Spec.Tune);
        Assert.False(_r.Guard.Spec.Tune);
        Assert.False(_r.Shell.Spec.Tune);
    }

    [Fact]
    public async Task Shell_gets_a_hello_with_the_relaunch_command_for_when_supervisor_disappears()
    {
        await _r.StartAsync();
        var hello = _r.Shell.Last(Wire.Hello)!;
        Assert.Equal(@"C:\x\Xiansi.Supervisor.exe", hello["relaunch_exe"]!.GetValue<string>());
        Assert.Equal(["run", "--start-reason", "recover"], hello["relaunch_args"]!.AsArray().Select(a => a!.GetValue<string>()));
        Assert.Equal(Environment.ProcessId, hello["supervisor_pid"]!.GetValue<int>());
        Assert.Equal(Wire.Hello, Wire.Type(_r.Shell.Messages()[0])); // hello 在最前面
    }

    [Fact]
    public async Task Core_is_started_as_boot_only_for_the_first_launch_after_login()
    {
        await _r.StartAsync();
        Assert.Contains("boot", _r.Core.Spec.Args);
        _r.Core.Crash();
        await _r.Orch.DrainAsync();
        await _r.AdvanceAsync(TimeSpan.FromSeconds(1));
        Assert.Equal(2, _r.Launcher.Count("core"));
        var args = _r.Core.Spec.Args.ToList();
        Assert.Equal("restart", args[args.IndexOf("--start-reason") + 1]);
    }

    [Fact]
    public async Task Extra_arguments_reach_the_children()
    {
        using var r = new OrchRig();
        var o = new Orchestrator(r.Options with { CoreArgs = ["--test-short-alarm", "5"], GuardArgs = ["--game-probe", "off"], ShellHeadless = true, ShellArgs = ["--x"] },
            r.Launcher, r.Clock, r.State);
        await o.StartAsync();
        await o.DrainAsync();
        Assert.Contains("--test-short-alarm", r.Core.Spec.Args);
        Assert.Contains("--game-probe", r.Guard.Spec.Args);
        Assert.Contains("--headless", r.Shell.Spec.Args);
        Assert.Contains("--x", r.Shell.Spec.Args);
        o.Dispose();
    }

    [Fact]
    public async Task Guard_that_never_becomes_ready_is_killed_and_restarted()
    {
        _r.Launcher.GuardBecomesReady = false;
        var start = _r.Orch.StartAsync();
        await Task.Delay(300, TestContext.Current.CancellationToken); // Guard 已拉起，正在等它就绪
        var first = _r.Guard;
        // 等待 30 秒的就绪超时（手动时钟）
        _r.Clock.Advance(TimeSpan.FromSeconds(31));
        await start;
        await _r.Orch.DrainAsync();
        Assert.True(first.Killed);
        _r.Launcher.GuardBecomesReady = true;
        await _r.AdvanceAsync(TimeSpan.FromSeconds(1));
        Assert.Equal(2, _r.Launcher.Count("guard"));
    }
}

public sealed class OrchestratorRestartTests : IDisposable
{
    private readonly OrchRig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Core_crash_unregisters_then_restarts_and_reregisters_with_a_new_pid_and_a_new_token()
    {
        await _r.StartAsync();
        var oldCore = _r.Core;
        var firstToken = _r.Core.Last(Wire.GuardReady)!["token"]!.GetValue<string>();
        oldCore.Crash();
        await _r.Orch.DrainAsync();

        // 先注销旧的（旧令牌立即作废）
        Assert.Contains(_r.Launcher.ControlLog, c => c.Op == "unregister" && c.Role == "brain");
        Assert.Equal(1, _r.Launcher.Count("core")); // 退避中，还没重启
        await _r.AdvanceAsync(TimeSpan.FromMilliseconds(500));

        Assert.Equal(2, _r.Launcher.Count("core"));
        var newCore = _r.Core;
        Assert.NotEqual(oldCore.Pid, newCore.Pid);
        var reg = _r.Launcher.ControlLog.Last(c => c.Op == "register");
        Assert.Equal(("brain", newCore.Pid), (reg.Role, reg.Pid));
        var newToken = newCore.Last(Wire.GuardReady)!["token"]!.GetValue<string>();
        Assert.Equal(reg.Token, newToken);
        Assert.NotEqual(firstToken, newToken);
        Assert.Equal(_r.Guard.Pid, newCore.Last(Wire.GuardReady)!["guard_pid"]!.GetValue<int>());
        Assert.Equal(1, _r.Launcher.Count("guard")); // Guard 没被动过
    }

    [Fact]
    public async Task Shell_crash_reregisters_the_shell_role()
    {
        await _r.StartAsync();
        var old = _r.Shell;
        old.Crash();
        await _r.Orch.DrainAsync();
        Assert.Contains(_r.Launcher.ControlLog, c => c.Op == "unregister" && c.Role == "shell");
        await _r.AdvanceAsync(TimeSpan.FromMilliseconds(500));
        Assert.Equal(2, _r.Launcher.Count("shell"));
        var reg = _r.Launcher.ControlLog.Last(c => c.Op == "register");
        Assert.Equal(("shell", _r.Shell.Pid), (reg.Role, reg.Pid));
        Assert.Equal(reg.Token, _r.Shell.Last(Wire.GuardReady)!["token"]!.GetValue<string>());
        Assert.NotNull(_r.Shell.Last(Wire.Hello));
    }

    [Fact]
    public async Task Guard_crash_tells_peers_then_relaunches_with_current_pids_and_fresh_tokens()
    {
        await _r.StartAsync();
        var oldGuard = _r.Guard;
        var oldBoot = JsonNode.Parse(oldGuard.Written[0])!.AsObject();
        oldGuard.Crash();
        await _r.Orch.DrainAsync();
        Assert.NotNull(_r.Core.Last(Wire.GuardDown));
        Assert.NotNull(_r.Shell.Last(Wire.GuardDown));
        await _r.AdvanceAsync(TimeSpan.FromMilliseconds(500));

        Assert.Equal(2, _r.Launcher.Count("guard"));
        var boot = JsonNode.Parse(_r.Guard.Written[0])!.AsObject();
        Assert.Equal(_r.Core.Pid, boot["brain_pid"]!.GetValue<int>());
        Assert.Equal(_r.Shell.Pid, boot["shell_pid"]!.GetValue<int>());
        Assert.NotEqual(oldBoot["mcp_token"]!.GetValue<string>(), boot["mcp_token"]!.GetValue<string>());
        Assert.Equal(boot["mcp_token"]!.GetValue<string>(), _r.Core.All(Wire.GuardReady).Last()["token"]!.GetValue<string>());
        Assert.Equal(_r.Guard.Pid, _r.Shell.All(Wire.GuardReady).Last()["guard_pid"]!.GetValue<int>());
        Assert.Equal(1, _r.Launcher.Count("core"));
        Assert.Equal(1, _r.Launcher.Count("shell"));
    }

    [Fact]
    public async Task Backoff_is_exponential_in_real_launch_timing()
    {
        await _r.StartAsync();
        var expectedMs = new[] { 500, 1000, 2000, 4000 };
        for (var i = 0; i < expectedMs.Length; i++)
        {
            _r.Core.Crash();
            await _r.Orch.DrainAsync();
            var n = _r.Launcher.Count("core");
            await _r.AdvanceAsync(TimeSpan.FromMilliseconds(expectedMs[i] - 1));
            Assert.Equal(n, _r.Launcher.Count("core"));
            await _r.AdvanceAsync(TimeSpan.FromMilliseconds(1));
            Assert.Equal(n + 1, _r.Launcher.Count("core"));
        }
    }

    [Fact]
    public async Task A_failed_registration_does_not_hand_the_core_a_token()
    {
        await _r.StartAsync();
        _r.Launcher.RegisterOk = false;
        _r.Core.Crash();
        await _r.Orch.DrainAsync();
        await _r.AdvanceAsync(TimeSpan.FromMilliseconds(500));
        Assert.Equal(2, _r.Launcher.Count("core"));
        Assert.Empty(_r.Core.All(Wire.GuardReady));
        Assert.Contains(_r.Log, l => l.StartsWith("register: brain", StringComparison.Ordinal) && l.Contains("process_exited"));
    }

    [Fact]
    public async Task Crash_during_shutdown_is_not_restarted()
    {
        await _r.StartAsync();
        var stopped = false;
        _r.Orch.Stopped += () => stopped = true;
        await _r.Orch.ShutdownAsync();
        await _r.Orch.DrainAsync();
        await _r.AdvanceAsync(TimeSpan.FromSeconds(10));
        Assert.True(stopped);
        Assert.Equal(1, _r.Launcher.Count("core"));
        Assert.Equal(1, _r.Launcher.Count("guard"));
        Assert.NotNull(_r.Core.Last(Wire.Shutdown));
        Assert.NotNull(_r.Shell.Last(Wire.Shutdown));
        Assert.True(_r.Core.Killed && _r.Guard.Killed && _r.Shell.Killed);
    }
}

public sealed class OrchestratorSafeModeTests : IDisposable
{
    private readonly OrchRig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Five_crashes_in_ten_minutes_enter_safe_mode_only_the_shell_stays_and_the_user_is_told()
    {
        await _r.StartAsync();
        for (var i = 0; i < 4; i++)
        {
            _r.Core.Crash();
            await _r.Orch.DrainAsync();
            await _r.AdvanceAsync(TimeSpan.FromSeconds(30));
            Assert.False(_r.Orch.SafeMode);
        }

        _r.Core.Crash();
        await _r.Orch.DrainAsync();
        Assert.True(_r.Orch.SafeMode);
        Assert.True(_r.State.SafeMode);
        Assert.Equal(5, _r.Launcher.Count("core")); // 第 5 次崩溃之后没有再拉起
        await _r.AdvanceAsync(TimeSpan.FromMinutes(5));
        Assert.Equal(5, _r.Launcher.Count("core"));
        Assert.Null(_r.Orch.CorePid);
        Assert.NotNull(_r.Orch.ShellPid);
        Assert.NotNull(_r.Orch.GuardPid);

        var status = _r.Shell.All(Wire.Status).Last();
        Assert.True(status["safe_mode"]!.GetValue<bool>());
        Assert.Contains("安全模式", _r.Shell.Last(Wire.Notice)!["text"]!.GetValue<string>());
    }

    [Fact]
    public async Task Mixed_guard_and_core_crashes_count_together()
    {
        await _r.StartAsync();
        for (var i = 0; i < 4; i++)
        {
            (i % 2 == 0 ? _r.Core : _r.Guard).Crash();
            await _r.Orch.DrainAsync();
            await _r.AdvanceAsync(TimeSpan.FromSeconds(10));
        }

        Assert.False(_r.Orch.SafeMode);
        _r.Guard.Crash();
        await _r.Orch.DrainAsync();
        Assert.True(_r.Orch.SafeMode);
        Assert.Null(_r.Orch.CorePid);
    }

    [Fact]
    public async Task Crashes_spread_beyond_ten_minutes_do_not_trigger_safe_mode()
    {
        await _r.StartAsync();
        for (var i = 0; i < 8; i++)
        {
            _r.Core.Crash();
            await _r.Orch.DrainAsync();
            await _r.AdvanceAsync(TimeSpan.FromMinutes(3) + TimeSpan.FromSeconds(1));
        }

        Assert.False(_r.Orch.SafeMode);
        Assert.NotNull(_r.Orch.CorePid);
    }

    [Fact]
    public async Task Shell_crashes_do_not_trigger_safe_mode()
    {
        await _r.StartAsync();
        for (var i = 0; i < 8; i++)
        {
            _r.Shell.Crash();
            await _r.Orch.DrainAsync();
            await _r.AdvanceAsync(TimeSpan.FromSeconds(31));
        }

        Assert.False(_r.Orch.SafeMode);
        Assert.NotNull(_r.Orch.CorePid);
        Assert.NotNull(_r.Orch.ShellPid);
    }

    [Fact]
    public async Task Leaving_safe_mode_restarts_core_and_clears_the_counters()
    {
        await _r.StartAsync();
        for (var i = 0; i < 5; i++)
        {
            _r.Core.Crash();
            await _r.Orch.DrainAsync();
            await _r.AdvanceAsync(TimeSpan.FromSeconds(31));
        }

        Assert.True(_r.Orch.SafeMode);
        _r.Shell.Emit(Wire.Line(Wire.LeaveSafeMode));
        await _r.Orch.DrainAsync();
        Assert.False(_r.Orch.SafeMode);
        Assert.False(_r.State.SafeMode);
        Assert.NotNull(_r.Orch.CorePid);
        Assert.Equal(0, _r.Orch.CrashesInWindow);
        Assert.False(_r.Shell.All(Wire.Status).Last()["safe_mode"]!.GetValue<bool>());
        Assert.NotNull(_r.Core.Last(Wire.GuardReady));
    }

    [Fact]
    public async Task Guard_crashes_in_safe_mode_are_still_restarted_without_re_entering()
    {
        await _r.StartAsync();
        for (var i = 0; i < 5; i++)
        {
            _r.Core.Crash();
            await _r.Orch.DrainAsync();
            await _r.AdvanceAsync(TimeSpan.FromSeconds(31));
        }

        Assert.True(_r.Orch.SafeMode);
        var before = _r.Launcher.Count("guard");
        _r.Guard.Crash();
        await _r.Orch.DrainAsync();
        await _r.AdvanceAsync(TimeSpan.FromSeconds(31));
        Assert.Equal(before + 1, _r.Launcher.Count("guard"));
        Assert.Null(_r.Orch.CorePid);
    }

    [Fact]
    public async Task Persisted_safe_mode_starts_without_core_and_uses_a_placeholder_brain_pid()
    {
        using var r = new OrchRig(safeAtStart: true);
        await r.StartAsync();
        Assert.Equal(["shell", "guard"], r.Launcher.StartOrder());
        var boot = JsonNode.Parse(r.Guard.Written[0])!.AsObject();
        Assert.Equal(r.Shell.Pid, boot["brain_pid"]!.GetValue<int>()); // 占位
        Assert.True(JsonNode.Parse(r.Shell.Written[0])!["safe_mode"]!.GetValue<bool>());
        // 退出安全模式后 Core 被拉起，并经控制通道正式登记
        r.Shell.Emit(Wire.Line(Wire.LeaveSafeMode));
        await r.Orch.DrainAsync();
        Assert.Equal(1, r.Launcher.Count("core"));
        var reg = r.Launcher.ControlLog.Single(c => c.Op == "register");
        Assert.Equal(("brain", r.Core.Pid), (reg.Role, reg.Pid));
        // 这是离开安全模式后的第一次拉起，不是开机：不触发开机唤醒
        var args = r.Core.Spec.Args.ToList();
        Assert.Equal("restart", args[args.IndexOf("--start-reason") + 1]);
    }
}

public sealed class OrchestratorRelayTests : IDisposable
{
    private readonly OrchRig _r = new();

    public void Dispose() => _r.Dispose();

    [Fact]
    public async Task Emergency_stop_user_commands_and_resume_from_the_shell_reach_the_core_unchanged()
    {
        await _r.StartAsync();
        _r.Shell.Emit(Wire.Line(Wire.EmergencyStop));
        _r.Shell.Emit(Wire.Line(Wire.UserCommand, ("id", "c1"), ("text", "整理下载")));
        _r.Shell.Emit(Wire.Line(Wire.Resume));
        await _r.Orch.DrainAsync();
        Assert.NotNull(_r.Core.Last(Wire.EmergencyStop));
        Assert.Equal("整理下载", _r.Core.Last(Wire.UserCommand)!["text"]!.GetValue<string>());
        Assert.NotNull(_r.Core.Last(Wire.Resume));
        Assert.Contains(_r.Log, l => l.StartsWith("emergency_stop:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Core_status_goes_to_the_shell_and_is_replayed_to_a_restarted_shell()
    {
        await _r.StartAsync();
        var line = Wire.Line(Wire.CoreStatus, ("state", "sleeping"), ("mode", "FullAutonomous"));
        _r.Core.Emit(line);
        await _r.Orch.DrainAsync();
        Assert.Equal("sleeping", _r.Shell.Last(Wire.CoreStatus)!["state"]!.GetValue<string>());
        _r.Shell.Crash();
        await _r.Orch.DrainAsync();
        await _r.AdvanceAsync(TimeSpan.FromMilliseconds(500));
        Assert.Equal("sleeping", _r.Shell.Last(Wire.CoreStatus)!["state"]!.GetValue<string>());
    }

    [Fact]
    public async Task Commands_while_core_is_down_get_a_notice_instead_of_vanishing()
    {
        await _r.StartAsync();
        _r.Core.Crash();
        await _r.Orch.DrainAsync();
        _r.Shell.Emit(Wire.Line(Wire.UserCommand, ("id", "c"), ("text", "hi")));
        await _r.Orch.DrainAsync();
        Assert.NotNull(_r.Shell.Last(Wire.Notice));
    }

    [Fact]
    public async Task Quit_from_the_shell_shuts_everything_down_and_nothing_is_restarted()
    {
        await _r.StartAsync();
        var stopped = new TaskCompletionSource();
        _r.Orch.Stopped += () => stopped.TrySetResult();
        _r.Shell.Emit(Wire.Line(Wire.Quit));
        await stopped.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        await _r.AdvanceAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(1, _r.Launcher.Count("guard"));
        Assert.NotNull(_r.Shell.Last(Wire.Shutdown));
    }

    [Fact]
    public async Task Garbage_and_unknown_lines_from_children_are_ignored()
    {
        await _r.StartAsync();
        _r.Shell.Emit("not json");
        _r.Shell.Emit("{\"t\":\"who_knows\"}");
        _r.Core.Emit("{\"t\":\"log\",\"kind\":\"x\",\"detail\":\"y\"}");
        _r.Core.Emit("!stderr something");
        await _r.Orch.DrainAsync();
        Assert.NotNull(_r.Orch.CorePid);
        Assert.NotNull(_r.Orch.ShellPid);
    }
}
