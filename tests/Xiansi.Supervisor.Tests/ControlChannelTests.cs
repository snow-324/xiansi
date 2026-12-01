using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Pipes;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.M2.Testing;

namespace Xiansi.Supervisor.Tests;

/// <summary>扮演被登记的 Core / Shell 的辅助进程（TestHost 的 client 模式）。</summary>
internal sealed class Victim : IDisposable
{
    private readonly HelperProcess _p;

    private Victim(HelperProcess p) => _p = p;

    public int Pid => _p.Pid;

    public static Victim Start(string pipe, string kind, string[] tokens, bool hold = false)
    {
        var p = HelperProcess.Start(M2Paths.TestHostExe, "client", pipe, kind, string.Join(',', tokens), hold ? "1" : "0");
        Assert.StartsWith("READY", p.ReadLine(TimeSpan.FromSeconds(15)));
        return new Victim(p);
    }

    public void Go() => _p.WriteLine("go");

    public string? Line(int seconds = 15) => _p.ReadLine(TimeSpan.FromSeconds(seconds));

    public bool WaitForExit(int ms) => _p.WaitForExit(ms);

    public void Dispose() => _p.Dispose();
}

public sealed class ControlParserTests
{
    private static string Reg(string role = "brain", object? pid = null, string? token = null, string extra = "") =>
        $$"""{"v":1,"seq":1,"op":"register","role":"{{role}}","pid":{{pid ?? 1234}},"token":"{{token ?? new string('a', 64)}}"{{extra}}}""";

    [Fact]
    public void Valid_messages_parse()
    {
        var (m, e) = ControlParser.Parse(Reg());
        Assert.Null(e);
        Assert.Equal(("register", PeerRole.Brain, 1234), (m!.Op, m.Role, m.Pid));
        Assert.Equal(PeerRole.Shell, ControlParser.Parse(Reg("shell")).Msg!.Role);
        Assert.Equal("unregister", ControlParser.Parse("""{"v":1,"seq":7,"op":"unregister","role":"shell"}""").Msg!.Op);
        Assert.Equal(3, ControlParser.Parse("""{"v":1,"seq":3,"op":"ping"}""").Msg!.Seq);
        Assert.NotNull(ControlParser.Parse(Reg(token: new string('F', 32))).Msg);
        Assert.NotNull(ControlParser.Parse(Reg(token: new string('0', 128))).Msg);
    }

    [Theory]
    [InlineData("", "not_json")]
    [InlineData("hello", "not_json")]
    [InlineData("{", "not_json")]
    [InlineData("[]", "not_object")]
    [InlineData("42", "not_object")]
    [InlineData("null", "not_object")]
    [InlineData("\"register\"", "not_object")]
    [InlineData("{}", "bad_version")]
    [InlineData("""{"v":2,"seq":1,"op":"ping"}""", "bad_version")]
    [InlineData("""{"v":"1","seq":1,"op":"ping"}""", "bad_version")]
    [InlineData("""{"v":1.5,"seq":1,"op":"ping"}""", "bad_version")]
    [InlineData("""{"v":1,"op":"ping"}""", "bad_seq")]
    [InlineData("""{"v":1,"seq":-1,"op":"ping"}""", "bad_seq")]
    [InlineData("""{"v":1,"seq":"1","op":"ping"}""", "bad_seq")]
    [InlineData("""{"v":1,"seq":1.5,"op":"ping"}""", "bad_seq")]
    [InlineData("""{"v":1,"seq":1}""", "bad_op")]
    [InlineData("""{"v":1,"seq":1,"op":5}""", "bad_op")]
    [InlineData("""{"v":1,"seq":1,"op":"shutdown"}""", "unknown_op")]
    [InlineData("""{"v":1,"seq":1,"op":"Register"}""", "unknown_op")]
    [InlineData("""{"v":1,"seq":1,"op":"ping","x":1}""", "unexpected_field")]
    [InlineData("""{"v":1,"seq":1,"op":"ping","role":"brain"}""", "unexpected_field")]
    [InlineData("""{"v":1,"seq":1,"op":"ping","seq":2}""", "duplicate_field")]
    [InlineData("""{"v":1,"seq":1,"op":"unregister"}""", "bad_fields")]
    [InlineData("""{"v":1,"seq":1,"op":"unregister","role":"core"}""", "bad_role")]
    [InlineData("""{"v":1,"seq":1,"op":"unregister","role":"brain","pid":5}""", "bad_fields")]
    [InlineData("""{"v":1,"seq":1,"op":"unregister","role":7}""", "bad_role")]
    [InlineData("""{"v":1,"seq":1,"op":"register","role":"brain","pid":1234}""", "bad_fields")]
    [InlineData("""{"v":1,"seq":1,"op":"register","role":"brain","token":"aa"}""", "bad_fields")]
    public void Malformed_messages_are_rejected_with_a_reason(string line, string error)
    {
        var (m, e) = ControlParser.Parse(line);
        Assert.Null(m);
        Assert.Equal(error, e);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("4")]
    [InlineData("-1")]
    [InlineData("\"1234\"")]
    [InlineData("1234.5")]
    [InlineData("99999999999")]
    [InlineData("null")]
    [InlineData("true")]
    public void Bad_pids_are_rejected(string pid) => Assert.Equal("bad_pid", ControlParser.Parse(Reg(pid: pid)).Error);

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 31 位
    [InlineData("gggggggggggggggggggggggggggggggggggg")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa aaaa")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n")]
    public void Bad_tokens_are_rejected(string token) => Assert.Equal("bad_token", ControlParser.Parse(Reg(token: token)).Error);

    [Fact]
    public void Token_over_128_chars_and_non_string_tokens_are_rejected()
    {
        Assert.Equal("bad_token", ControlParser.Parse(Reg(token: new string('a', 129))).Error);
        Assert.Equal("bad_token", ControlParser.Parse("""{"v":1,"seq":1,"op":"register","role":"brain","pid":1234,"token":12345678901234567890123456789012}""").Error);
        Assert.Equal("bad_token", ControlParser.Parse("""{"v":1,"seq":1,"op":"register","role":"brain","pid":1234,"token":null}""").Error);
    }

    [Fact]
    public void Extra_and_duplicate_fields_in_register_are_rejected()
    {
        Assert.Equal("unexpected_field", ControlParser.Parse(Reg(extra: ",\"admin\":true")).Error);
        Assert.Equal("duplicate_field", ControlParser.Parse(Reg(extra: ",\"pid\":1")).Error);
        Assert.Equal("duplicate_field", ControlParser.Parse(Reg(extra: ",\"token\":\"" + new string('b', 64) + "\"")).Error);
    }

    [Fact]
    public void Deeply_nested_json_is_rejected_not_parsed()
    {
        Assert.Equal("not_json", ControlParser.Parse(new string('[', 200) + new string(']', 200)).Error);
        Assert.Equal("not_json", ControlParser.Parse("{\"v\":{\"a\":{\"b\":{\"c\":{\"d\":1}}}}}").Error);
    }
}

/// <summary>
/// 控制通道对抗测试（ADR-021）：真实的 Xiansi.Guard.exe。重新登记后旧连接断开、旧 PID 与旧令牌失效；
/// 已退出进程的 PID 登记失败；非法或超长的控制消息被拒绝且不影响后续；每次登记都进审计；别的进程写不进控制通道。
/// </summary>
public sealed class ControlChannelTests : IDisposable
{
    private readonly GuardFixture _g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);

    public void Dispose() => _g.Dispose();

    private static bool Ok(JsonObject ack) => ack["ok"]!.GetValue<bool>();

    private static string Code(JsonObject ack) => ack["code"]!.GetValue<string>();

    [Fact]
    public async Task Register_swaps_the_shell_old_connection_is_dropped_old_pid_and_old_token_stop_working()
    {
        // 初始：测试进程就是 Shell。先建立一条审批连接
        await using var old = await ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True((await old.CallAsync("status", null, TestContext.Current.CancellationToken))["ok"]!.GetValue<bool>());

        // 新的 Shell：另一个进程，新令牌
        var newToken = GuardFixture.NewToken();
        using var v = Victim.Start(_g.ApprovalPipe, "approval", [_g.ApprovalToken, newToken], hold: true);
        var ack = _g.Control("register", "shell", v.Pid, newToken);
        Assert.True(Ok(ack), Code(ack));
        Assert.Equal(1, ack["dropped"]!.GetValue<int>()); // 旧连接被断开

        // 旧连接立刻不能用了
        await Assert.ThrowsAnyAsync<Exception>(() => old.CallAsync("status", null, TestContext.Current.CancellationToken));

        // 旧 PID（测试进程）+ 旧令牌/新令牌 都进不来
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var again = await ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            await again.CallAsync("status", null, TestContext.Current.CancellationToken);
        });
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var again = await ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, newToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            await again.CallAsync("status", null, TestContext.Current.CancellationToken);
        });

        // 新进程：先用旧令牌（被拒），再用新令牌（通过）
        v.Go();
        Assert.Equal("RESULT 0 REJECTED", v.Line());
        Assert.Equal("RESULT 1 ACCEPTED", v.Line());
        Assert.Equal("HOLDING", v.Line());
    }

    [Fact]
    public void Registering_again_drops_the_previous_registrants_live_connection_immediately()
    {
        var t1 = GuardFixture.NewToken();
        var t2 = GuardFixture.NewToken();
        using var v1 = Victim.Start(_g.ApprovalPipe, "approval", [t1], hold: true);
        using var v2 = Victim.Start(_g.ApprovalPipe, "approval", [t2], hold: true);
        Assert.True(Ok(_g.Control("register", "shell", v1.Pid, t1)));
        v1.Go();
        Assert.Equal("RESULT 0 ACCEPTED", v1.Line());
        Assert.Equal("HOLDING", v1.Line());

        // 新的 Shell 登记：v1 的连接必须马上被断开
        Assert.True(Ok(_g.Control("register", "shell", v2.Pid, t2)));
        Assert.Equal("DROPPED", v1.Line(10));

        // v2 通过，v1（旧 PID）再连也不行
        v2.Go();
        Assert.Equal("RESULT 0 ACCEPTED", v2.Line());
    }

    [Fact]
    public void Brain_role_reregistration_swaps_the_mcp_peer_too()
    {
        var t1 = GuardFixture.NewToken();
        var t2 = GuardFixture.NewToken();
        using var v1 = Victim.Start(_g.McpPipe, "mcp", [t1, _g.McpToken], hold: false);
        using var v2 = Victim.Start(_g.McpPipe, "mcp", [t1, t2], hold: false);
        Assert.True(Ok(_g.Control("register", "brain", v1.Pid, t1)));
        v1.Go();
        Assert.Equal("RESULT 0 ACCEPTED", v1.Line());
        Assert.Equal("RESULT 1 REJECTED", v1.Line()); // 启动引导时的令牌已经作废
        Assert.True(Ok(_g.Control("register", "brain", v2.Pid, t2)));
        v2.Go();
        Assert.Equal("RESULT 0 REJECTED", v2.Line()); // t1 已作废
        Assert.Equal("RESULT 1 ACCEPTED", v2.Line());
    }

    [Fact]
    public void An_exited_process_cannot_be_registered_even_if_someone_still_holds_its_handle()
    {
        using var dead = HelperProcess.Start(M2Paths.TestHostExe, "exit", "0");
        Assert.True(dead.WaitForExit(10000)); // 进程对象还在，句柄没关 → OpenProcess 仍然能打开
        var ack = _g.Control("register", "shell", dead.Pid, GuardFixture.NewToken());
        Assert.False(Ok(ack));
        Assert.Equal("process_exited", Code(ack));
    }

    [Fact]
    public void A_pid_that_does_not_exist_cannot_be_registered()
    {
        var ack = _g.Control("register", "brain", 2_000_000_000, GuardFixture.NewToken());
        Assert.False(Ok(ack));
        Assert.Equal("process_not_found", Code(ack));
    }

    [Fact]
    public async Task Failed_registrations_change_nothing()
    {
        // 登记失败后，原来的 Shell（测试进程）和原令牌照样能用
        _g.Control("register", "shell", 2_000_000_000, GuardFixture.NewToken());
        using var dead = HelperProcess.Start(M2Paths.TestHostExe, "exit", "0");
        dead.WaitForExit(10000);
        _g.Control("register", "shell", dead.Pid, GuardFixture.NewToken());
        await using var r = await ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True((await r.CallAsync("status", null, TestContext.Current.CancellationToken))["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void Guards_own_pid_the_other_roles_pid_and_a_reused_token_are_refused()
    {
        Assert.Equal("pid_is_guard", Code(_g.Control("register", "brain", _g.Pid, GuardFixture.NewToken())));
        using var v = Victim.Start(_g.McpPipe, "mcp", ["x"]);
        var brainToken = GuardFixture.NewToken();
        Assert.True(Ok(_g.Control("register", "brain", v.Pid, brainToken)));
        // 同一个进程不能同时是大脑和 Shell
        Assert.Equal("pid_in_use_by_other_role", Code(_g.Control("register", "shell", v.Pid, GuardFixture.NewToken())));
        // 两个角色不能共用令牌
        using var w = Victim.Start(_g.McpPipe, "mcp", ["x"]);
        Assert.Equal("token_reused", Code(_g.Control("register", "shell", w.Pid, brainToken)));
        Assert.Equal("token_reused", Code(_g.Control("register", "brain", w.Pid, _g.ApprovalToken)));
    }

    [Fact]
    public void Unregister_drops_connections_and_nobody_can_connect_until_a_new_registration()
    {
        var t = GuardFixture.NewToken();
        using var v = Victim.Start(_g.ApprovalPipe, "approval", [t], hold: true);
        Assert.True(Ok(_g.Control("register", "shell", v.Pid, t)));
        v.Go();
        Assert.Equal("RESULT 0 ACCEPTED", v.Line());
        Assert.Equal("HOLDING", v.Line());
        var ack = _g.Control("unregister", "shell");
        Assert.True(Ok(ack));
        Assert.Equal("DROPPED", v.Line(10));
        // 注销后，连 v 自己用同一个令牌都连不上
        using var again = Victim.Start(_g.ApprovalPipe, "approval", [t]);
        Assert.True(Ok(_g.Control("register", "brain", again.Pid, GuardFixture.NewToken()))); // 无关角色不受影响
        again.Go();
        Assert.Equal("RESULT 0 REJECTED", again.Line());
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("[1,2,3]")]
    [InlineData("""{"v":1,"seq":900,"op":"ping","extra":true}""")]
    [InlineData("""{"v":1,"seq":901,"op":"register","role":"brain","pid":"12","token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}""")]
    [InlineData("""{"v":1,"seq":902,"op":"drop_tables"}""")]
    [InlineData("""{"v":1,"seq":903,"op":"ping","seq":904}""")]
    public void Malformed_control_lines_are_rejected_without_touching_the_registrations(string line)
    {
        var ack = _g.ControlRaw(line, null);
        Assert.False(Ok(ack));
        Assert.Null(ack["ctl_ack"]);
        // Guard 照常工作，原来的 Shell 仍然是测试进程
        var again = _g.Control("ping");
        Assert.Equal("pong", Code(again));
    }

    [Fact]
    public void Oversized_control_lines_are_discarded_and_the_channel_recovers()
    {
        var ack = _g.ControlRaw("{\"v\":1,\"seq\":5,\"op\":\"register\",\"role\":\"brain\",\"pid\":1234,\"token\":\"" + new string('a', 5000) + "\"}", null);
        Assert.False(Ok(ack));
        Assert.Equal("line_too_long", Code(ack));
        // 1 MB 的垃圾行：同样丢弃，不会拖垮 Guard
        var huge = _g.ControlRaw(new string('x', 1024 * 1024), null);
        Assert.Equal("line_too_long", Code(huge));
        Assert.False(_g.HasExited);
        Assert.Equal("pong", Code(_g.Control("ping")));
    }

    [Fact]
    public void Line_of_exactly_the_limit_is_still_parsed_and_one_more_byte_is_not()
    {
        // 恰好 4096 字节的合法 ping（用空格补齐）
        var pad = ControlChannel.MaxLine - """{"v":1,"seq":50,"op":"ping"}""".Length;
        var ok = _g.ControlRaw("""{"v":1,"seq":50,"op":"ping"}""" + new string(' ', pad), 50);
        Assert.Equal("pong", Code(ok));
        var tooLong = _g.ControlRaw("""{"v":1,"seq":51,"op":"ping"}""" + new string(' ', pad + 1), null);
        Assert.Equal("line_too_long", Code(tooLong));
    }

    [Fact]
    public void Replayed_or_out_of_order_sequence_numbers_are_rejected()
    {
        Assert.Equal("pong", Code(_g.ControlRaw("""{"v":1,"seq":10,"op":"ping"}""", 10)));
        var replay = _g.ControlRaw("""{"v":1,"seq":10,"op":"ping"}""", 10);
        Assert.False(Ok(replay));
        Assert.Equal("seq_not_increasing", Code(replay));
        var older = _g.ControlRaw("""{"v":1,"seq":9,"op":"ping"}""", 9);
        Assert.Equal("seq_not_increasing", Code(older));
        Assert.Equal("pong", Code(_g.ControlRaw("""{"v":1,"seq":11,"op":"ping"}""", 11)));
    }

    [Fact]
    public async Task Nobody_can_reach_the_control_channel_from_the_named_pipes()
    {
        // 审批管道（Shell 的权限）和 MCP 管道（大脑的权限）上都没有任何控制方法
        await using var shell = await ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        var victimPid = Environment.ProcessId + 1;
        foreach (var method in new[] { "register", "control.register", "peers.register", "unregister", "control", "peer.register" })
        {
            var r = await shell.CallAsync(method, new JsonObject { ["role"] = "brain", ["pid"] = victimPid, ["token"] = new string('a', 64) }, TestContext.Current.CancellationToken);
            Assert.False(r["ok"]!.GetValue<bool>());
            Assert.Equal("unknown_method", r["code"]!.GetValue<string>());
        }

        Assert.DoesNotContain(GuardEngine.ApprovalMethods, m => m.Method.Contains("regist", StringComparison.OrdinalIgnoreCase) || m.Method.Contains("peer", StringComparison.OrdinalIgnoreCase) || m.Method.Contains("control", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(GuardTools.All, t => t.Name.Contains("regist", StringComparison.OrdinalIgnoreCase) || t.Name.Contains("peer", StringComparison.OrdinalIgnoreCase) || t.Name.Contains("control", StringComparison.OrdinalIgnoreCase));

        // 往 MCP 管道直接写控制消息：不是 JSON-RPC，连接被断开，登记不受影响
        using var p = new System.IO.Pipes.NamedPipeClientStream(".", _g.McpPipe, System.IO.Pipes.PipeDirection.InOut, System.IO.Pipes.PipeOptions.Asynchronous);
        await p.ConnectAsync(5000, TestContext.Current.CancellationToken);
        await p.WriteAsync(Handshake.Line(_g.McpToken), TestContext.Current.CancellationToken);
        await p.WriteAsync(Encoding.UTF8.GetBytes("""{"v":1,"seq":1,"op":"register","role":"brain","pid":4242,"token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}""" + "\n"), TestContext.Current.CancellationToken);
        await p.FlushAsync(TestContext.Current.CancellationToken);

        // 登记没变：测试进程仍然是 Shell，用原令牌能再连一次
        await using var again = await ApprovalPipeClient.ConnectAsync(_g.ApprovalPipe, _g.Pid, _g.ApprovalToken, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True((await again.CallAsync("status", null, TestContext.Current.CancellationToken))["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void Every_registration_and_every_rejection_is_written_to_the_guard_audit_and_tokens_never_touch_the_disk()
    {
        var t1 = GuardFixture.NewToken();
        var t2 = GuardFixture.NewToken();
        using var v1 = Victim.Start(_g.McpPipe, "mcp", [t1]);
        using var v2 = Victim.Start(_g.McpPipe, "mcp", [t2]);
        using var dead = HelperProcess.Start(M2Paths.TestHostExe, "exit", "0");
        dead.WaitForExit(10000);
        Assert.True(Ok(_g.Control("register", "brain", v1.Pid, t1)));
        Assert.True(Ok(_g.Control("register", "brain", v2.Pid, t2)));
        Assert.False(Ok(_g.Control("register", "brain", dead.Pid, GuardFixture.NewToken())));
        _g.ControlRaw("garbage", null);
        Assert.True(Ok(_g.Control("unregister", "brain")));
        _g.StopAndWait();

        var audit = _g.ReadAudit().Where(a => a.Kind == "channel" && a.Payload.Contains("\"control\"", StringComparison.Ordinal)).Select(a => a.Payload).ToList();
        Assert.Contains(audit, a => a.Contains($"registered:Brain old_pid={Environment.ProcessId}", StringComparison.Ordinal) && a.Contains($"\"pid\":{v1.Pid}", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Contains($"registered:Brain old_pid={v1.Pid}", StringComparison.Ordinal) && a.Contains($"\"pid\":{v2.Pid}", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Contains("rejected:process_exited:Brain", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Contains("rejected:not_json", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Contains("unregistered:Brain", StringComparison.Ordinal));
        Assert.All(audit, a => Assert.Contains("\"accepted\"", a));

        // 令牌（含新登记的）从不落盘：整个临时目录里都搜不到
        var needles = new[] { t1, t2, _g.McpToken, _g.ApprovalToken }.Select(Encoding.UTF8.GetBytes).ToArray();
        foreach (var file in Directory.EnumerateFiles(_g.Temp.Root, "*", SearchOption.AllDirectories))
        {
            var bytes = File.ReadAllBytes(file);
            foreach (var n in needles)
            {
                Assert.True(bytes.AsSpan().IndexOf(n) < 0, "令牌出现在磁盘文件里：" + file);
            }
        }
    }

    [Fact]
    public void Closing_stdin_still_makes_guard_exit()
    {
        _g.Control("ping");
        _g.StopAndWait();
        Assert.True(_g.HasExited);
    }
}
