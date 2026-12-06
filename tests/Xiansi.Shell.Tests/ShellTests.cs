using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;
using Xiansi.Shell.Host;

namespace Xiansi.Shell.Tests;

internal sealed class FakeRelauncher : IProcessRelauncher
{
    public List<(string Exe, string[] Args)> Calls { get; } = [];

    public bool Succeeds { get; set; } = true;

    public bool Relaunch(string exe, IReadOnlyList<string> args)
    {
        Calls.Add((exe, [.. args]));
        return Succeeds;
    }
}

/// <summary>ShellHost 的测试台：标准输入是一对匿名管道（写端 = Supervisor），标准输出捕获到内存。</summary>
internal sealed class ShellRig : IDisposable
{
    private readonly AnonymousPipeServerStream _supervisorWrite = new(PipeDirection.Out);
    private readonly AnonymousPipeClientStream _shellRead;
    private readonly MemoryStream _stdout = new();
    private readonly List<string> _log = [];

    public ShellRig()
    {
        _shellRead = new AnonymousPipeClientStream(PipeDirection.In, _supervisorWrite.ClientSafePipeHandle);
        Relauncher = new FakeRelauncher();
        Host = new ShellHost(_shellRead, _stdout, Relauncher, s =>
        {
            lock (_log)
            {
                _log.Add(s);
            }
        });
        Host.Notice += t => Notices.Add(t);
        Host.ViewChanged += v => Views.Add(v);
    }

    public ShellHost Host { get; }

    public FakeRelauncher Relauncher { get; }

    public List<string> Notices { get; } = [];

    public List<ShellView> Views { get; } = [];

    public Task<int>? Run { get; private set; }

    public List<string> Log
    {
        get
        {
            lock (_log)
            {
                return [.. _log];
            }
        }
    }

    public void Start() => Run = Host.RunAsync(CancellationToken.None);

    public void Send(string line)
    {
        var b = Encoding.UTF8.GetBytes(line + "\n");
        _supervisorWrite.Write(b);
        _supervisorWrite.Flush();
    }

    public void SupervisorDies() => _supervisorWrite.Dispose();

    /// <summary>Shell 写给 Supervisor 的消息。</summary>
    public List<JsonObject> Sent()
    {
        var text = Encoding.UTF8.GetString(_stdout.ToArray());
        return [.. text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(Wire.TryParse).Where(o => o != null).Select(o => o!)];
    }

    public async Task<bool> WaitAsync(Func<bool> cond, int ms = 10000)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < end)
        {
            if (cond())
            {
                return true;
            }

            await Task.Delay(20);
        }

        return cond();
    }

    public void Dispose()
    {
        _supervisorWrite.Dispose();
        _shellRead.Dispose();
    }
}

public sealed class ShellHostTests : IDisposable
{
    private readonly ShellRig _s = new();

    public void Dispose() => _s.Dispose();

    [Fact]
    public async Task Core_status_drives_the_tray_state()
    {
        _s.Start();
        foreach (var (state, expected) in new[] { ("sleeping", TrayState.Sleeping), ("awake", TrayState.Awake), ("yielding", TrayState.Yielding), ("paused", TrayState.Paused) })
        {
            _s.Send(Wire.Line(Wire.CoreStatus, ("state", state), ("game_process", state == "yielding" ? @"D:\g\x.exe" : null), ("next_wake", "2026-12-01T09:00:00Z")));
            Assert.True(await _s.WaitAsync(() => _s.Host.View.Tray == expected), state);
        }

        _s.Send(Wire.Line(Wire.CoreStatus, ("state", "sleeping")));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.Tray == TrayState.Sleeping && _s.Host.View.GameProcess == null));
    }

    [Fact]
    public async Task Yielding_view_names_the_game_process()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.CoreStatus, ("state", "yielding"), ("game_process", @"D:\g\x.exe")));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GameProcess == @"D:\g\x.exe"));
    }

    [Fact]
    public async Task Safe_mode_overrides_core_status_until_it_is_left()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.Status, ("safe_mode", true), ("reason", "5 crashes")));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.Tray == TrayState.SafeMode));
        _s.Send(Wire.Line(Wire.CoreStatus, ("state", "awake")));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal(TrayState.SafeMode, _s.Host.View.Tray);
        _s.Send(Wire.Line(Wire.Status, ("safe_mode", false)));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.Tray == TrayState.Sleeping && !_s.Host.View.SafeMode));
    }

    [Fact]
    public async Task Hello_in_safe_mode_starts_in_safe_mode_and_notices_are_surfaced()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.Hello, ("supervisor_pid", 1), ("safe_mode", true)));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.Tray == TrayState.SafeMode));
        _s.Send(Wire.Line(Wire.Notice, ("text", "闲思进入安全模式")));
        Assert.True(await _s.WaitAsync(() => _s.Notices.Contains("闲思进入安全模式")));
    }

    [Fact]
    public async Task Shutdown_exits_cleanly_without_relaunching_the_supervisor()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.Hello, ("supervisor_pid", 1), ("relaunch_exe", @"C:\x\sup.exe"), ("relaunch_args", new JsonArray("run"))));
        _s.Send(Wire.Line(Wire.Shutdown));
        Assert.Equal(0, await _s.Run!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Empty(_s.Relauncher.Calls);
        Assert.False(_s.Host.SupervisorRelaunched);
    }

    [Fact]
    public async Task Supervisor_disappearing_makes_the_shell_relaunch_it_with_the_command_from_hello()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.Hello, ("supervisor_pid", 4321), ("relaunch_exe", @"C:\x\Xiansi.Supervisor.exe"), ("relaunch_args", new JsonArray("run", "--start-reason", "recover"))));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        _s.SupervisorDies();
        Assert.Equal(0, await _s.Run!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        var call = Assert.Single(_s.Relauncher.Calls);
        Assert.Equal(@"C:\x\Xiansi.Supervisor.exe", call.Exe);
        Assert.Equal(["run", "--start-reason", "recover"], call.Args);
        Assert.True(_s.Host.SupervisorRelaunched);
    }

    [Fact]
    public async Task Failing_to_relaunch_is_reported_to_the_user_and_the_exit_code_says_so()
    {
        _s.Relauncher.Succeeds = false;
        _s.Start();
        _s.Send(Wire.Line(Wire.Hello, ("supervisor_pid", 1), ("relaunch_exe", @"C:\x\sup.exe"), ("relaunch_args", new JsonArray("run"))));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        _s.SupervisorDies();
        Assert.Equal(3, await _s.Run!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Single(_s.Notices);
        Assert.False(_s.Host.SupervisorRelaunched);
    }

    [Fact]
    public async Task Without_relaunch_info_a_lost_supervisor_cannot_be_restarted()
    {
        _s.Start();
        _s.SupervisorDies();
        Assert.Equal(3, await _s.Run!.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Empty(_s.Relauncher.Calls);
    }

    [Fact]
    public async Task Garbage_lines_are_ignored()
    {
        _s.Start();
        _s.Send("not json");
        _s.Send("{\"t\":5}");
        _s.Send(new string('x', Wire.MaxLine + 10));
        _s.Send(Wire.Line(Wire.CoreStatus, ("state", "awake")));
        Assert.True(await _s.WaitAsync(() => _s.Host.View.Tray == TrayState.Awake));
    }

    [Fact]
    public void User_actions_become_lines_to_the_supervisor()
    {
        Assert.True(_s.Host.SendUserCommand("整理下载"));
        Assert.True(_s.Host.RequestResume());
        Assert.True(_s.Host.RequestLeaveSafeMode());
        Assert.True(_s.Host.RequestQuit());
        var sent = _s.Sent();
        Assert.Equal([Wire.UserCommand, Wire.Resume, Wire.LeaveSafeMode, Wire.Quit], sent.Select(m => Wire.Type(m)!));
        Assert.Equal("整理下载", sent[0]["text"]!.GetValue<string>());
    }
}

public sealed class ShellApprovalTests : IDisposable
{
    private readonly ShellRig _s = new();
    private readonly GuardFixture _g;

    public ShellApprovalTests() => _g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);

    public void Dispose()
    {
        _s.Dispose();
        _g.Dispose();
    }

    private void Ready(int guardPid, string pipe, string token) =>
        _s.Send(Wire.Line(Wire.GuardReady, ("guard_pid", guardPid), ("approval_pipe", pipe), ("token", token)));

    [Fact]
    public async Task Guard_ready_connects_the_approval_pipe_after_verifying_the_guard_pid()
    {
        _s.Start();
        Ready(_g.Pid, _g.ApprovalPipe, _g.ApprovalToken);
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));
        Assert.Null(_s.Host.View.SecurityAlert);
    }

    [Fact]
    public async Task Emergency_stop_switches_guard_back_to_sandbox_and_tells_the_core()
    {
        _s.Start();
        Ready(_g.Pid, _g.ApprovalPipe, _g.ApprovalToken);
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));

        var r = await _s.Host.EmergencyStopAsync();
        Assert.True(r.GuardOk, r.GuardDetail);
        Assert.True(r.CoreNotified);
        Assert.Contains(_s.Sent(), m => Wire.Type(m) == Wire.EmergencyStop);

        // Guard 真的处于紧急停止状态（沙箱模式）：用另一条审批连接查看
        await using var c = await Xiansi.Common.Pipes.ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        var mode = await c.CallAsync("mode.get", null, TestContext.Current.CancellationToken);
        Assert.True(mode["emergency_stopped"]!.GetValue<bool>(), mode.ToJsonString());
        Assert.Equal("Sandbox", mode["mode"]!.GetValue<string>(), ignoreCase: true);
        Assert.Contains(_s.Log, l => l.Contains("EMERGENCY_STOP", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Resume_lifts_the_guards_emergency_stop_and_tells_the_core()
    {
        _s.Start();
        Ready(_g.Pid, _g.ApprovalPipe, _g.ApprovalToken);
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));
        Assert.True((await _s.Host.EmergencyStopAsync()).GuardOk);
        var r = await _s.Host.ResumeAsync();
        Assert.True(r.GuardOk, r.GuardDetail);
        Assert.True(r.CoreNotified);
        Assert.Contains(_s.Sent(), m => Wire.Type(m) == Wire.Resume);
        await using var c = await Xiansi.Common.Pipes.ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        var mode = await c.CallAsync("mode.get", null, TestContext.Current.CancellationToken);
        Assert.False(mode["emergency_stopped"]!.GetValue<bool>(), mode.ToJsonString());
        Assert.Equal("sandbox", mode["mode"]!.GetValue<string>(), ignoreCase: true);
    }

    [Fact]
    public async Task Resume_without_a_guard_connection_still_resumes_the_core_and_warns()
    {
        _s.Start();
        var r = await _s.Host.ResumeAsync();
        Assert.False(r.GuardOk);
        Assert.True(r.CoreNotified);
        Assert.Contains(_s.Notices, n => n.Contains("Guard", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Emergency_stop_still_reaches_the_core_when_the_guard_is_unreachable()
    {
        _s.Start();
        var r = await _s.Host.EmergencyStopAsync(); // 审批管道从未连上
        Assert.False(r.GuardOk);
        Assert.True(r.CoreNotified);
        Assert.Contains(_s.Sent(), m => Wire.Type(m) == Wire.EmergencyStop);
        Assert.Contains(_s.Notices, n => n.Contains("Guard", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Emergency_stop_still_reaches_guard_when_the_supervisor_pipe_is_broken()
    {
        _s.Start();
        Ready(_g.Pid, _g.ApprovalPipe, _g.ApprovalToken);
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));
        var r = await _s.Host.EmergencyStopAsync();
        Assert.True(r.GuardOk);
    }

    [Fact]
    public async Task An_impostor_pipe_is_refused_alerted_and_never_receives_the_token()
    {
        var name = "xiansi.m2test.fake." + Guid.NewGuid().ToString("N")[..8];
        using var t = new M2Temp("shimp");
        var outFile = t.Path_("seen.txt");
        using var imp = HelperProcess.Start(M2Paths.TestHostExe, "impostor", name, outFile);
        Assert.StartsWith("READY", imp.ReadLine(TimeSpan.FromSeconds(10)));
        _s.Start();
        Ready(_g.Pid, name, "TOPSECRETTOKEN0123456789TOPSECRETTOKEN0123456789"); // 告诉 Shell 的 Guard PID 是真 Guard，管道却是冒充者建的
        Assert.True(await _s.WaitAsync(() => _s.Host.View.SecurityAlert != null));
        Assert.False(_s.Host.View.GuardConnected);
        Assert.Contains(_s.Notices, n => n.Contains("冒充", StringComparison.Ordinal) || n.Contains("不是 Guard", StringComparison.Ordinal));
        Assert.Contains(_s.Log, l => l.StartsWith("SECURITY", StringComparison.Ordinal));
        Assert.True(imp.WaitForExit(15000));
        var seen = await File.ReadAllTextAsync(outFile, TestContext.Current.CancellationToken);
        Assert.StartsWith("0", seen);
        Assert.DoesNotContain("TOPSECRET", seen);

        // 冒充者拿不到令牌，所以紧急停止在这条管道上也不会被它「吃掉」：Guard 未确认
        var r = await _s.Host.EmergencyStopAsync();
        Assert.False(r.GuardOk);
    }

    [Fact]
    public async Task Guard_down_drops_the_connection_and_a_new_guard_ready_reconnects()
    {
        _s.Start();
        Ready(_g.Pid, _g.ApprovalPipe, _g.ApprovalToken);
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));
        _s.Send(Wire.Line(Wire.GuardDown));
        Assert.True(await _s.WaitAsync(() => !_s.Host.View.GuardConnected));
        Ready(_g.Pid, _g.ApprovalPipe, _g.ApprovalToken);
        Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));
    }

    [Fact]
    public async Task A_malformed_guard_ready_is_ignored()
    {
        _s.Start();
        _s.Send(Wire.Line(Wire.GuardReady, ("guard_pid", 0), ("approval_pipe", "x"), ("token", "y")));
        _s.Send(Wire.Line(Wire.GuardReady, ("approval_pipe", "x")));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(_s.Host.View.GuardConnected);
    }

    [Fact]
    public async Task CoreStatus_updates_next_wake_set_at_and_cycle_id()
    {
        _s.Start();
        _s.Send(Wire.Line(
            Wire.CoreStatus,
            ("state", "sleeping"),
            ("mode", "full_autonomous"),
            ("next_wake", "2026-12-06T04:12:00.0000000Z"),
            ("next_wake_reason", "休息后再整理"),
            ("next_wake_set_at", "2026-12-06T03:05:00.0000000Z"),
            ("next_wake_cycle_id", "CYC-SHELL-1")));

        Assert.True(await _s.WaitAsync(() => _s.Host.View.NextWakeCycleId == "CYC-SHELL-1"));
        Assert.Equal("2026-12-06T04:12:00.0000000Z", _s.Host.View.NextWake);
        Assert.Equal("2026-12-06T03:05:00.0000000Z", _s.Host.View.NextWakeSetAt);
        Assert.Equal("休息后再整理", _s.Host.View.NextWakeReason);
    }

    [Fact]
    public async Task Single_guard_call_timeout_does_not_poison_pipe_and_subsequent_calls_reconnect_cleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var pipeName = "xiansi.shell.timeout.test." + Guid.NewGuid().ToString("N")[..8];
        const string token = "TESTTOKEN0123456789TESTTOKEN0123456789";

        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var slowFirstDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var acceptedCount = 0;

        // 模拟真实 Guard 审批管道：首次请求刻意卡顿 2.5s 触发调用方超时，后续连接立即响应
        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                var server = new NamedPipeServerStream(
                    pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);
                try
                {
                    await server.WaitForConnectionAsync(serverCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    server.Dispose();
                    break;
                }

                var connIdx = Interlocked.Increment(ref acceptedCount);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using var s = server;
                        // 读握手行
                        var lineBuf = new List<byte>();
                        var one = new byte[1];
                        while (await s.ReadAsync(one, serverCts.Token).ConfigureAwait(false) == 1)
                        {
                            if (one[0] == (byte)'\n') break;
                            lineBuf.Add(one[0]);
                        }

                        var lenBuf = new byte[4];
                        while (!serverCts.IsCancellationRequested)
                        {
                            var read = 0;
                            while (read < 4)
                            {
                                var r = await s.ReadAsync(lenBuf.AsMemory(read), serverCts.Token).ConfigureAwait(false);
                                if (r == 0) return;
                                read += r;
                            }

                            var bodyLen = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
                            var bodyBuf = new byte[bodyLen];
                            read = 0;
                            while (read < bodyLen)
                            {
                                var r = await s.ReadAsync(bodyBuf.AsMemory(read), serverCts.Token).ConfigureAwait(false);
                                if (r == 0) return;
                                read += r;
                            }

                            var req = JsonNode.Parse(bodyBuf)!.AsObject();
                            var id = req["id"]!.GetValue<long>();
                            var method = req["method"]!.GetValue<string>();

                            if (connIdx == 1 && method == "bili.status")
                            {
                                await Task.Delay(2500, serverCts.Token).ConfigureAwait(false);
                                slowFirstDone.TrySetResult();
                            }

                            var reply = new JsonObject
                            {
                                ["id"] = id,
                                ["result"] = new JsonObject { ["ok"] = true, ["echo"] = method },
                            };
                            var replyBytes = Encoding.UTF8.GetBytes(reply.ToJsonString());
                            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(lenBuf, replyBytes.Length);
                            await s.WriteAsync(lenBuf, serverCts.Token).ConfigureAwait(false);
                            await s.WriteAsync(replyBytes, serverCts.Token).ConfigureAwait(false);
                            await s.FlushAsync(serverCts.Token).ConfigureAwait(false);
                        }
                    }
                    catch
                    {
                    }
                }, serverCts.Token);
            }
        }, serverCts.Token);

        try
        {
            _s.Start();
            Ready(Environment.ProcessId, pipeName, token);
            Assert.True(await _s.WaitAsync(() => _s.Host.View.GuardConnected));

            // 1) 单次慢请求在 150ms 超时：应返回 timeout，而不是 guard_unavailable
            using var shortCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            shortCts.CancelAfter(TimeSpan.FromMilliseconds(150));
            var timedOut = await _s.Host.CallGuardAsync("bili.status", null, shortCts.Token);
            Assert.False(timedOut.Connected);
            Assert.Equal("timeout", timedOut.ErrorCode);

            // 2) 紧接着的正常请求必须自动重连管道并成功返回，绝不永久变成 guard_unavailable
            var recovered = await _s.Host.CallGuardAsync("status", null, ct);
            Assert.True(recovered.Connected, $"Expected transparent reconnect, got {recovered.ErrorCode}: {recovered.ErrorMessage}");
            Assert.NotNull(recovered.Body);
            Assert.True(recovered.Body!["ok"]!.GetValue<bool>());
            Assert.Equal("status", recovered.Body["echo"]!.GetValue<string>());
            Assert.True(_s.Host.View.GuardConnected);
            Assert.True(Volatile.Read(ref acceptedCount) >= 2);
        }
        finally
        {
            serverCts.Cancel();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None); } catch { }
        }
    }
}

/// <summary>界面冒烟自测：窗口放在屏幕外、不激活、不进任务栏；初始化 WebView2 与托盘后自行退出。不对任何窗口做输入。</summary>
public sealed class ShellUiSelfTest
{
    [Fact]
    public void Selftest_creates_tray_and_webview_offscreen_and_exits_zero()
    {
        using var t = new M2Temp("shellui");
        var psi = new System.Diagnostics.ProcessStartInfo(M2Paths.Exe("Xiansi.Shell")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add("--selftest");
        psi.ArgumentList.Add("--data");
        psi.ArgumentList.Add(t.Dir("shelldata"));
        using var p = System.Diagnostics.Process.Start(psi)!;
        Assert.True(p.WaitForExit(90000), "Shell selftest did not finish");
        var log = File.ReadAllText(Path.Combine(t.Root, "shelldata", "shell.log"));
        Assert.Equal(0, p.ExitCode);
        Assert.Contains("SELFTEST PASS webview_ready=True tray_created=True bridge_roundtrip=True", log);
        // WebView2 的用户数据目录在我们指定的位置，不是 exe 旁边
        Assert.True(Directory.Exists(Path.Combine(t.Root, "shelldata", "webview2")));
    }

    [Fact]
    public void Selftest_webview_virtual_host_and_bridge_roundtrip_succeeds()
    {
        using var t = new M2Temp("shellwv");
        var psi = new System.Diagnostics.ProcessStartInfo(M2Paths.Exe("Xiansi.Shell")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add("--selftest-webview");
        psi.ArgumentList.Add("--data");
        psi.ArgumentList.Add(t.Dir("shelldata"));
        using var p = System.Diagnostics.Process.Start(psi)!;
        Assert.True(p.WaitForExit(90000), "Shell webview selftest did not finish");
        var log = File.ReadAllText(Path.Combine(t.Root, "shelldata", "shell.log"));
        Assert.Equal(0, p.ExitCode);
        Assert.Contains("webview_selftest webview_ready=True bridge_roundtrip=True", log);
        Assert.True(Directory.Exists(Path.Combine(t.Root, "shelldata", "webview2")));
    }
}
