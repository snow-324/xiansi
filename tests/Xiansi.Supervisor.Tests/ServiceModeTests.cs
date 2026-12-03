using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;
using Xiansi.Supervisor.Restart;
using Xiansi.Supervisor.Services;

namespace Xiansi.Supervisor.Tests;

public sealed class ServiceModeTests
{
    private sealed class FakeGuardServiceProbe : IGuardServiceProbe
    {
        public GuardServiceSnapshot Next { get; set; } = new(GuardServiceState.Running, 8801);

        public int QueryCount { get; private set; }

        public string? LastServiceName { get; private set; }

        public GuardServiceSnapshot Query(string serviceName)
        {
            QueryCount++;
            LastServiceName = serviceName;
            return Next;
        }
    }

    private sealed class ServiceRig : IDisposable
    {
        public M2Temp Temp = new("sup-svc");
        public ManualTimeProvider Clock = new();
        public FakeLauncher Launcher = new();
        public FakeGuardServiceProbe Probe = new();
        public SupervisorState State;
        public List<string> Log = [];
        public Orchestrator Orch;
        public SupervisorOptions Options;

        public ServiceRig(GuardServiceSnapshot? initial = null, TimeSpan? pollInterval = null)
        {
            if (initial != null)
            {
                Probe.Next = initial;
            }

            State = new SupervisorState(Temp.Dir("supervisor"));
            Options = new SupervisorOptions
            {
                DataRoot = Temp.Root,
                GuardExe = "guard.exe",
                CoreExe = "core.exe",
                ShellExe = "shell.exe",
                GuardMode = GuardRunMode.Service,
                GuardServiceName = "XiansiGuard",
                ServicePollInterval = pollInterval ?? TimeSpan.FromSeconds(5),
                PipeSuffix = "svc",
                Restart = new RestartOptions(),
            };
            Orch = new Orchestrator(
                Options,
                Launcher,
                Clock,
                State,
                (k, d) =>
                {
                    lock (Log)
                    {
                        Log.Add(k + ": " + d);
                    }
                },
                Probe);
        }

        public async Task StartAsync()
        {
            await Orch.StartAsync();
            await Orch.DrainAsync();
        }

        public async Task AdvanceAsync(TimeSpan by)
        {
            Clock.Advance(by);
            await Orch.DrainAsync();
        }

        public FakeChild Core => Launcher.Latest("core");

        public FakeChild Shell => Launcher.Latest("shell");

        public void Dispose()
        {
            Orch.Dispose();
            Temp.Dispose();
        }
    }

    [Fact]
    public async Task Service_mode_does_not_launch_guard_child_and_notifies_running_status()
    {
        using var rig = new ServiceRig(new GuardServiceSnapshot(GuardServiceState.Running, 9001));
        await rig.StartAsync();

        Assert.Equal(GuardRunMode.Service, rig.Orch.GuardMode);
        Assert.Equal(0, rig.Launcher.Count("guard"));
        Assert.Equal(1, rig.Launcher.Count("core"));
        Assert.Equal(1, rig.Launcher.Count("shell"));
        Assert.Equal(9001, rig.Orch.GuardPid);
        Assert.Equal("XiansiGuard", rig.Probe.LastServiceName);
        Assert.True(rig.Orch.LastGuardServiceStatus?.IsRunning);

        var coreReady = rig.Core.Last(Wire.GuardReady);
        Assert.NotNull(coreReady);
        Assert.Equal("service", coreReady!["guard_mode"]?.GetValue<string>());
        Assert.Equal(9001, coreReady["guard_pid"]?.GetValue<int>());
        Assert.Equal(rig.Options.McpPipe, coreReady["mcp_pipe"]?.GetValue<string>());

        var shellReady = rig.Shell.Last(Wire.GuardReady);
        Assert.NotNull(shellReady);
        Assert.Equal("service", shellReady!["guard_mode"]?.GetValue<string>());
        Assert.Equal(rig.Options.ApprovalPipe, shellReady["approval_pipe"]?.GetValue<string>());

        var status = rig.Shell.Last(Wire.Status);
        Assert.NotNull(status);
        Assert.Equal("running", status!["guard_service_state"]?.GetValue<string>());
        Assert.Null(status["guard_service_alert"]);
    }

    [Fact]
    public async Task Service_mode_reports_stopped_and_recovery_without_launching_guard()
    {
        using var rig = new ServiceRig(new GuardServiceSnapshot(GuardServiceState.Running, 9001));
        await rig.StartAsync();

        // 模拟服务异常停止
        rig.Probe.Next = new GuardServiceSnapshot(GuardServiceState.Stopped, null);
        await rig.AdvanceAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(0, rig.Launcher.Count("guard"));
        Assert.Null(rig.Orch.GuardPid);
        Assert.Equal(GuardServiceState.Stopped, rig.Orch.LastGuardServiceStatus?.State);

        Assert.NotNull(rig.Core.Last(Wire.GuardDown));
        Assert.NotNull(rig.Shell.Last(Wire.GuardDown));
        var downStatus = rig.Shell.Last(Wire.Status);
        Assert.NotNull(downStatus);
        Assert.Equal("stopped", downStatus!["guard_service_state"]?.GetValue<string>());
        Assert.Contains("已停止", downStatus["guard_service_alert"]?.GetValue<string>() ?? string.Empty);

        var notice = rig.Shell.Last(Wire.Notice);
        Assert.NotNull(notice);
        Assert.Contains("XiansiGuard", notice!["text"]?.GetValue<string>() ?? string.Empty);

        // 模拟管理员手工重启服务后恢复（新 PID）
        rig.Probe.Next = new GuardServiceSnapshot(GuardServiceState.Running, 9123);
        await rig.AdvanceAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(0, rig.Launcher.Count("guard"));
        Assert.Equal(9123, rig.Orch.GuardPid);
        var recoveredReady = rig.Core.Last(Wire.GuardReady);
        Assert.NotNull(recoveredReady);
        Assert.Equal(9123, recoveredReady!["guard_pid"]?.GetValue<int>());

        var recoveredStatus = rig.Shell.Last(Wire.Status);
        Assert.NotNull(recoveredStatus);
        Assert.Equal("running", recoveredStatus!["guard_service_state"]?.GetValue<string>());
        Assert.Null(recoveredStatus["guard_service_alert"]);
    }

    [Fact]
    public async Task Service_mode_reports_not_installed_at_startup_and_keeps_core_shell_managed()
    {
        using var rig = new ServiceRig(new GuardServiceSnapshot(GuardServiceState.NotInstalled, null, 1060, "OpenService failed (win32=1060)"));
        await rig.StartAsync();

        Assert.Equal(0, rig.Launcher.Count("guard"));
        Assert.Equal(1, rig.Launcher.Count("core"));
        Assert.Equal(1, rig.Launcher.Count("shell"));

        var status = rig.Shell.Last(Wire.Status);
        Assert.NotNull(status);
        Assert.Equal("not_installed", status!["guard_service_state"]?.GetValue<string>());
        Assert.Contains("未安装", status["guard_service_alert"]?.GetValue<string>() ?? string.Empty);

        // Shutdown 只停止 Core 和 Shell，绝不触碰 Guard 服务
        var stopped = false;
        rig.Orch.Stopped += () => stopped = true;
        await rig.Orch.ShutdownAsync();
        Assert.True(stopped);
        Assert.True(rig.Core.Killed);
        Assert.True(rig.Shell.Killed);
        Assert.Equal(0, rig.Launcher.Count("guard"));
    }

    [Fact]
    public void ParseGuardMode_and_cli_options_preserve_console_default_and_support_service()
    {
        Assert.Equal(GuardRunMode.Console, Program.ParseGuardMode(null));
        Assert.Equal(GuardRunMode.Console, Program.ParseGuardMode("console"));
        Assert.Equal(GuardRunMode.Service, Program.ParseGuardMode("service"));
        Assert.Equal(GuardRunMode.Service, Program.ParseGuardMode("SERVICE"));
        Assert.Throws<ArgumentException>(() => Program.ParseGuardMode("invalid"));

        var parsed = Program.ParseOptions(["--guard-mode", "service", "--guard-service-name", "XiansiGuard", "--service-poll-ms", "3000"]);
        Assert.Equal("service", parsed["guard-mode"][0]);
        Assert.Equal("XiansiGuard", parsed["guard-service-name"][0]);
        Assert.Equal("3000", parsed["service-poll-ms"][0]);
    }
}
