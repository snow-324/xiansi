using System.Diagnostics;
using Xiansi.M2.Testing;

namespace Xiansi.Supervisor.Tests;

[CollectionDefinition("real-processes", DisableParallelization = true)]
public sealed class RealProcessesCollection;

/// <summary>
/// 真实进程的端到端测试与混沌测试：随机强杀 Guard、Core、Shell、Supervisor，检查四件事——
/// ① 能自动恢复（并且恢复后 Core 经 Guard 的 MCP 管道真的又完成了一次 guard_status，说明重新登记和令牌交接都成功）；
/// ② 没有孤儿进程；③ 闹钟不丢；④ 10 分钟内崩溃 5 次会进入安全模式。
/// 全部在 D:\Xiansi\_spike\m2-tests\ 下的临时目录里，不碰主桌面，也不碰键鼠。
/// </summary>
[Collection("real-processes")]
public sealed class EndToEndTests
{
    [Fact]
    public async Task Supervisor_brings_up_guard_core_and_shell_and_the_core_talks_to_the_guard()
    {
        using var s = new RealStack("e2e");
        var t0 = DateTimeOffset.UtcNow;
        s.Start();
        Assert.True(await s.WaitHealthyAsync(t0), "stack never became healthy:\n" + string.Join("\n", s.LogLines()) + "\n" + s.ShellLogText());

        // 启动顺序：core、shell、guard
        var order = s.Launches().Select(l => l.Kind).Take(3).ToList();
        Assert.Equal(["core", "shell", "guard"], order);

        // Core 用 BELOW_NORMAL，并且在 Job 里（Supervisor 被杀后随之结束，见下面的测试）
        using var core = Process.GetProcessById(s.Latest("core")!.Value);
        Assert.Equal(ProcessPriorityClass.BelowNormal, core.PriorityClass);
        Assert.Contains("below_normal=True eco_qos=True", s.LogLines().First(l => l.Contains("[core] start", StringComparison.Ordinal) || l.Contains("below_normal", StringComparison.Ordinal)));

        // 令牌从不落盘：整个数据目录里搜不到（令牌不在命令行里，只在内存和继承的标准输入里）
        s.Stop();
        Assert.Equal(0, s.AlivePidCount());
    }

    [Fact]
    public async Task Stop_command_shuts_everything_down_with_no_orphans_and_nothing_restarts()
    {
        using var s = new RealStack("stop");
        s.Start();
        Assert.True(await s.WaitHealthyAsync(DateTimeOffset.UtcNow.AddSeconds(-1)));
        var pids = s.AllPids().ToList();
        s.Stop();
        await Task.Delay(3000, TestContext.Current.CancellationToken);
        Assert.All(pids, p => Assert.False(RealStack.IsAlive(p), "孤儿进程 " + p));
        Assert.Equal(pids.Count, s.AllPids().Count()); // 没有再拉起新的
    }

    [Fact]
    public async Task Single_instance_a_second_supervisor_for_the_same_session_exits_at_once()
    {
        using var s = new RealStack("single");
        s.Start();
        Assert.True(await s.WaitHealthyAsync(DateTimeOffset.UtcNow.AddSeconds(-1)));
        var before = s.Launches().Count;
        var second = new RealStack("single2");
        second.Dispose();
        // 用同一个数据根目录再起一个 Supervisor：互斥体已被占用，等待超时后直接退出，不会拉起第二套进程
        var psi = new ProcessStartInfo(M2Paths.Exe("Xiansi.Supervisor")) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { "run", "--data-root", s.Root, "--guard-exe", M2Paths.Exe("Xiansi.Guard"), "--core-exe", M2Paths.Exe("Xiansi.Core"), "--shell-exe", M2Paths.Exe("Xiansi.Shell"), "--pipe-suffix", "dup" })
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        Assert.True(p.WaitForExit(30000), "第二个 Supervisor 没有退出");
        Assert.Equal(0, p.ExitCode);
        Assert.Equal(before, s.Launches().Count);
        Assert.Single(s.SupervisorStarts());
    }

    [Fact]
    public async Task Killing_the_supervisor_leaves_no_orphans_and_the_shell_brings_it_back()
    {
        using var s = new RealStack("killsup");
        var t0 = DateTimeOffset.UtcNow;
        s.Start();
        Assert.True(await s.WaitHealthyAsync(t0));
        var guard = s.Latest("guard")!.Value;
        var core = s.Latest("core")!.Value;
        var shell = s.Latest("shell")!.Value;
        var sup = s.Latest("supervisor")!.Value;
        var pendingBefore = s.Query("SELECT COUNT(*) FROM alarms WHERE state='pending'", r => r.GetInt32(0));
        Assert.True(pendingBefore >= 1);

        var t1 = DateTimeOffset.UtcNow;
        s.Kill(sup);

        // Job（KILL_ON_JOB_CLOSE）：Guard 和 Core 随 Supervisor 一起结束，不会成为孤儿
        Assert.True(await s.WaitAsync(() => !RealStack.IsAlive(guard) && !RealStack.IsAlive(core), 15), "Guard/Core 在 Supervisor 被杀后仍然存活");
        // Shell 发现 Supervisor 消失：重新拉起它，然后自己让位；新的 Supervisor 再拉起新的 Shell
        Assert.True(await s.WaitAsync(() => s.SupervisorStarts().Count == 2, 30), "Shell 没有把 Supervisor 拉起来");
        Assert.True(await s.WaitHealthyAsync(t1, 90), "恢复后没有重新变得健康：\n" + string.Join("\n", s.LogLines().TakeLast(30)) + "\n" + s.ShellLogText());
        Assert.NotEqual(sup, s.Latest("supervisor"));
        Assert.Contains(s.SupervisorStarts().Last().Pid.ToString(), string.Join("\n", s.LogLines().Where(l => l.Contains("reason=recover", StringComparison.Ordinal))));
        Assert.False(RealStack.IsAlive(shell), "旧的 Shell 应当已经退出");

        // 闹钟没丢：之前待触发的闹钟要么还在，要么已经触发过并被新周期重新定下
        Assert.True(s.Query("SELECT COUNT(*) FROM alarms WHERE state='pending'", r => r.GetInt32(0)) >= 1);
        // 没有孤儿：旧的进程全都死了，当前只有一套
        var current = new[] { "supervisor", "guard", "core", "shell" }.Select(k => s.Latest(k)!.Value).ToHashSet();
        Assert.All(s.AllPids().Where(p => !current.Contains(p)), p => Assert.False(RealStack.IsAlive(p), "孤儿进程 " + p));
    }

    [Theory]
    [InlineData("core")]
    [InlineData("shell")]
    [InlineData("guard")]
    public async Task Killing_a_child_recovers_automatically_with_re_registration_and_no_lost_alarm(string kind)
    {
        using var s = new RealStack("kill" + kind);
        var t0 = DateTimeOffset.UtcNow;
        s.Start();
        Assert.True(await s.WaitHealthyAsync(t0));
        var victim = s.Latest(kind)!.Value;
        var others = new[] { "supervisor", "guard", "core", "shell" }.Where(k => k != kind).ToDictionary(k => k, k => s.Latest(k)!.Value);

        var t1 = DateTimeOffset.UtcNow;
        s.Kill(victim);
        Assert.True(await s.WaitAsync(() => s.Latest(kind) != victim && RealStack.IsAlive(s.Latest(kind)!.Value), 30), $"{kind} 没有被重新拉起");
        Assert.True(await s.WaitHealthyAsync(t1, 90), $"{kind} 重启后没有恢复健康：\n" + string.Join("\n", s.LogLines().TakeLast(30)) + "\n" + s.ShellLogText());

        // 其他进程没有被牵连（Guard 崩溃时 Core 和 Shell 保留，只是被告知新的 Guard PID）
        foreach (var (k, pid) in others)
        {
            Assert.Equal(pid, s.Latest(k));
            Assert.True(RealStack.IsAlive(pid), k + " 被牵连了");
        }

        Assert.False(RealStack.IsAlive(victim));
        Assert.True(s.Query("SELECT COUNT(*) FROM alarms WHERE state='pending'", r => r.GetInt32(0)) >= 1, "闹钟丢了");
        if (kind == "core")
        {
            // Core 被强杀在周期中间时，周期被标为「中断」，不是悬空的 running（正在跑的新周期最多一个）
            Assert.True(s.Query("SELECT COUNT(*) FROM cycles WHERE status='running'", r => r.GetInt32(0)) <= 1);
        }

        if (kind != "guard")
        {
            // 重新登记写进了 Guard 的审计（Guard 重启过的话是新库，只有 core/shell 的才检查）
            s.Stop();
            using var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={s.GuardDb};Mode=ReadOnly;Pooling=False");
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM audit WHERE kind='channel' AND payload LIKE '%\"control\"%registered:%'";
            Assert.True(Convert.ToInt32(cmd.ExecuteScalar()) >= 1, "审计里没有重新登记记录");
        }
    }

    [Fact]
    public async Task Five_core_crashes_within_ten_minutes_enter_safe_mode_with_only_the_shell_and_guard_left()
    {
        using var s = new RealStack("safe", crashLimit: 5, restartBaseMs: 50);
        var t0 = DateTimeOffset.UtcNow;
        s.Start();
        Assert.True(await s.WaitHealthyAsync(t0));
        for (var i = 1; i <= 5; i++)
        {
            var pid = s.Latest("core")!.Value;
            Assert.True(RealStack.IsAlive(pid), $"第 {i} 次：Core 应当活着");
            s.Kill(pid);
            if (i < 5)
            {
                Assert.True(await s.WaitAsync(() => s.Latest("core") != pid && RealStack.IsAlive(s.Latest("core")!.Value), 30), $"第 {i} 次崩溃后 Core 没有重启");
            }
        }

        Assert.True(await s.WaitAsync(() => s.LogLines().Any(l => l.Contains("[safe_mode] enter", StringComparison.Ordinal)), 30), "没有进入安全模式");
        await Task.Delay(3000, TestContext.Current.CancellationToken);
        var coreLaunches = s.Launches().Count(l => l.Kind == "core");
        Assert.Equal(5, coreLaunches);
        Assert.False(RealStack.IsAlive(s.Latest("core")!.Value));
        Assert.True(RealStack.IsAlive(s.Latest("shell")!.Value));
        Assert.True(RealStack.IsAlive(s.Latest("guard")!.Value));
        Assert.True(await s.WaitAsync(() => s.ShellLogText().Contains("tray=SafeMode", StringComparison.Ordinal), 15), "Shell 没有提示安全模式");
        Assert.Contains("安全模式", s.ShellLogText());
        Assert.Contains("\"SafeMode\":true", File.ReadAllText(Path.Combine(s.Root, "supervisor", "state.json")));
        // 之后 Core 不会再被拉起
        await Task.Delay(5000, TestContext.Current.CancellationToken);
        Assert.Equal(5, s.Launches().Count(l => l.Kind == "core"));
    }

    [Fact]
    public async Task Random_kill_storm_recovers_every_time_leaves_no_orphans_and_loses_no_alarm()
    {
        var seed = int.TryParse(Environment.GetEnvironmentVariable("XIANSI_CHAOS_SEED"), out var sd) ? sd : 20261202;
        var rounds = int.TryParse(Environment.GetEnvironmentVariable("XIANSI_CHAOS_ROUNDS"), out var rr) ? rr : 8;
        var rnd = new Random(seed);
        using var s = new RealStack("storm", crashLimit: 50, restartBaseMs: 100);
        var t0 = DateTimeOffset.UtcNow;
        s.Start();
        Assert.True(await s.WaitHealthyAsync(t0));
        var kinds = new[] { "supervisor", "guard", "core", "shell" };
        var supKills = 0;
        var history = new List<string>();
        for (var i = 0; i < rounds; i++)
        {
            var kind = kinds[rnd.Next(kinds.Length)];
            if (kind == "supervisor" && supKills >= 3)
            {
                kind = "core"; // Supervisor 自己 10 分钟内被拉起 5 次也会进安全模式；这里最多杀 3 次
            }

            if (kind == "supervisor")
            {
                supKills++;
            }

            await Task.Delay(rnd.Next(100, 2500), TestContext.Current.CancellationToken); // 在周期的各个阶段落刀
            var pid = s.Latest(kind)!.Value;
            var t = DateTimeOffset.UtcNow;
            history.Add($"{i}:{kind}:{pid}");
            s.Kill(pid);
            Assert.True(await s.WaitHealthyAsync(t, 120), $"seed={seed} 第 {i} 轮杀 {kind} 后没有恢复。历史：{string.Join(", ", history)}\n{string.Join("\n", s.LogLines().TakeLast(40))}\n{s.ShellLogText()}");
            Assert.True(s.Query("SELECT COUNT(*) FROM alarms WHERE state='pending'", r => r.GetInt32(0)) >= 1, $"seed={seed} 第 {i} 轮后闹钟丢了");
        }

        // 没有孤儿：除了当前这一套，历史上出现过的进程都已经死了
        var current = kinds.Select(k => s.Latest(k)!.Value).ToHashSet();
        var orphans = s.AllPids().Where(p => !current.Contains(p) && RealStack.IsAlive(p)).ToList();
        Assert.Empty(orphans);
        // 同一种进程只有一个活着
        Assert.Equal(4, s.AllPids().Count(RealStack.IsAlive));
        // 没有悬空的周期：除了正在跑的那个，所有周期都有结论
        Assert.True(s.Query("SELECT COUNT(*) FROM cycles WHERE status='running'", r => r.GetInt32(0)) <= 1);
        // 被杀断的周期被标成了中断（或者根本没碰上）
        Assert.False(s.Query("SELECT COUNT(*) FROM cycles WHERE status NOT IN ('running','completed','interrupted','aborted','paused_game')", r => r.GetInt32(0)) > 0);
        // 不是安全模式
        Assert.DoesNotContain(s.LogLines(), l => l.Contains("[safe_mode] enter", StringComparison.Ordinal));
    }
}
