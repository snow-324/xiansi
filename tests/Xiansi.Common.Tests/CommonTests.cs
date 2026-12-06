using System.IO.Pipes;
using System.Text;
using Xiansi.Common.Pipes;
using Xiansi.Common.Processes;
using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;

namespace Xiansi.Common.Tests;

public sealed class BoundedLineReaderTests
{
    private static BoundedLineReader R(string s, int max = 16) => new(new MemoryStream(Encoding.UTF8.GetBytes(s)), max);

    [Fact]
    public async Task Reads_lines_and_strips_crlf()
    {
        var r = R("abc\r\ndef\n");
        Assert.Equal("abc", (await r.ReadAsync(TestContext.Current.CancellationToken)).Text);
        Assert.Equal("def", (await r.ReadAsync(TestContext.Current.CancellationToken)).Text);
        Assert.Equal(LineKind.Eof, (await r.ReadAsync(TestContext.Current.CancellationToken)).Kind);
    }

    [Fact]
    public async Task Line_of_exactly_max_is_accepted_and_one_more_byte_is_not()
    {
        var r = R(new string('a', 16) + "\n" + new string('b', 17) + "\nok\n");
        var first = await r.ReadAsync(TestContext.Current.CancellationToken);
        Assert.Equal(LineKind.Line, first.Kind);
        Assert.Equal(16, first.Text.Length);
        var second = await r.ReadAsync(TestContext.Current.CancellationToken);
        Assert.Equal(LineKind.TooLong, second.Kind);
        Assert.Equal(17, second.DiscardedBytes);
        // 超长行之后读取器恢复正常
        Assert.Equal("ok", (await r.ReadAsync(TestContext.Current.CancellationToken)).Text);
    }

    [Fact]
    public async Task Huge_line_is_discarded_without_buffering_it_all()
    {
        var big = new string('x', 5_000_000);
        var r = new BoundedLineReader(new MemoryStream(Encoding.UTF8.GetBytes(big + "\nafter\n")), 4096);
        var res = await r.ReadAsync(TestContext.Current.CancellationToken);
        Assert.Equal(LineKind.TooLong, res.Kind);
        Assert.Equal(5_000_000, res.DiscardedBytes);
        Assert.Equal("after", (await r.ReadAsync(TestContext.Current.CancellationToken)).Text);
    }

    [Fact]
    public async Task Unterminated_tail_is_not_a_line()
    {
        var r = R("abc");
        Assert.Equal(LineKind.Eof, (await r.ReadAsync(TestContext.Current.CancellationToken)).Kind);
    }

    [Fact]
    public async Task Unterminated_oversized_tail_reports_discarded_bytes_at_eof()
    {
        var r = R(new string('z', 40));
        var res = await r.ReadAsync(TestContext.Current.CancellationToken);
        Assert.Equal(LineKind.Eof, res.Kind);
        Assert.Equal(40, res.DiscardedBytes);
    }

    [Fact]
    public async Task Chinese_text_survives_chunk_boundaries()
    {
        // 一个字符的 UTF-8 字节被读取缓冲切成两半也要正确解码
        var text = string.Concat(Enumerable.Repeat("闲思", 1500));
        var r = new BoundedLineReader(new OneByteAtATime(Encoding.UTF8.GetBytes(text + "\n")), 100_000);
        Assert.Equal(text, (await r.ReadAsync(TestContext.Current.CancellationToken)).Text);
    }

    private sealed class OneByteAtATime(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => base.ReadAsync(buffer[..Math.Min(1, buffer.Length)], cancellationToken);
    }
}

public sealed class WireTests
{
    [Fact]
    public void Line_round_trips_and_carries_types_and_values()
    {
        var s = Wire.Line(Wire.GuardReady, ("guard_pid", 12), ("token", "abc"), ("flag", true), ("none", null), ("big", 5L));
        var o = Wire.TryParse(s)!;
        Assert.Equal(Wire.GuardReady, Wire.Type(o));
        Assert.Equal(12, o["guard_pid"]!.GetValue<int>());
        Assert.Equal("abc", o["token"]!.GetValue<string>());
        Assert.True(o["flag"]!.GetValue<bool>());
        Assert.Null(o["none"]);
        Assert.Equal(5L, o["big"]!.GetValue<long>());
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[1,2]")]
    [InlineData("{\"x\":1}")]
    [InlineData("{\"t\":5}")]
    [InlineData("\"t\"")]
    public void Anything_that_is_not_a_typed_object_is_rejected(string line)
    {
        Assert.Null(Wire.TryParse(line));
    }

    [Fact]
    public void Nested_values_are_serialised()
    {
        var s = Wire.Line("x", ("arr", new[] { 1, 2 }), ("node", System.Text.Json.Nodes.JsonValue.Create("n")));
        var o = Wire.TryParse(s)!;
        Assert.Equal(2, o["arr"]!.AsArray().Count);
        Assert.Equal("n", o["node"]!.GetValue<string>());
    }
}

public sealed class ProcessTuningTests
{
    [Fact]
    public void Apply_sets_below_normal_and_ecoqos_and_reads_them_back()
    {
        using var victim = HelperProcess.Start(M2Paths.TestHostExe, "sleep");
        Assert.StartsWith("SLEEPING", victim.ReadLine(TimeSpan.FromSeconds(10)));
        using var p = System.Diagnostics.Process.GetProcessById(victim.Pid);
        var before = ProcessTuning.ReadBack(p.SafeHandle);
        Assert.False(before.BelowNormal);
        var after = ProcessTuning.Apply(p.SafeHandle);
        Assert.True(after.BelowNormal);
        Assert.True(after.EcoQos);
        Assert.Equal(System.Diagnostics.ProcessPriorityClass.BelowNormal, p.PriorityClass);
    }

    [Fact]
    public void ApplyToSelf_lowers_the_current_process_and_we_restore_it()
    {
        using var me = System.Diagnostics.Process.GetCurrentProcess();
        var old = me.PriorityClass;
        try
        {
            var st = ProcessTuning.ApplyToSelf();
            Assert.True(st.BelowNormal);
        }
        finally
        {
            me.PriorityClass = old;
        }
    }
}

public sealed class PipeServerVerifierTests
{
    private static string Name() => "xiansi.m2test." + Guid.NewGuid().ToString("N")[..10];

    [Fact]
    public async Task Correct_server_pid_is_accepted()
    {
        var name = Name();
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = server.WaitForConnectionAsync(TestContext.Current.CancellationToken);
        await using var client = await PipeServerVerifier.ConnectVerifiedAsync(name, Environment.ProcessId, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await accept;
        Assert.Equal(Environment.ProcessId, PipeServerVerifier.GetServerPid(client));
    }

    [Fact]
    public async Task Server_with_another_pid_is_refused_before_anything_is_written()
    {
        var name = Name();
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = server.WaitForConnectionAsync(TestContext.Current.CancellationToken);
        var ex = await Assert.ThrowsAsync<PipeImpostorException>(() =>
            PipeServerVerifier.ConnectVerifiedAsync(name, Environment.ProcessId + 1, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.Equal(Environment.ProcessId, ex.ActualPid);
        Assert.Equal(Environment.ProcessId + 1, ex.ExpectedPid);
        await accept;
        // 客户端已经断开，服务端读到 EOF，且没有任何字节（令牌）被写出
        var buf = new byte[16];
        Assert.Equal(0, await server.ReadAsync(buf, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Same_user_process_squatting_the_pipe_name_gets_no_bytes_from_us()
    {
        // 真正的冒充者：另一个进程建了同名管道实例。客户端期望的 Guard PID 是别人 → 拒绝，且冒充者没有收到令牌
        var name = Name();
        using var t = new M2Temp("imp");
        var outFile = t.Path_("imp.txt");
        using var imp = HelperProcess.Start(M2Paths.TestHostExe, "impostor", name, outFile);
        Assert.StartsWith("READY", imp.ReadLine(TimeSpan.FromSeconds(10)));
        var ex = await Assert.ThrowsAsync<PipeImpostorException>(() =>
            PipeServerVerifier.ConnectVerifiedAsync(name, expectedGuardPid: Environment.ProcessId, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.Equal(imp.Pid, ex.ActualPid);
        Assert.True(imp.WaitForExit(15000));
        Assert.True(File.Exists(outFile), $"exit={imp.ExitCode} stderr={imp.ReadStdErrToEnd()}");
        var lines = await File.ReadAllLinesAsync(outFile, TestContext.Current.CancellationToken);
        Assert.Equal("0", lines[0]);
    }

    [Fact]
    public async Task Approval_client_refuses_an_impostor_and_never_sends_the_token()
    {
        var name = Name();
        using var t = new M2Temp("imp2");
        var outFile = t.Path_("imp.txt");
        using var imp = HelperProcess.Start(M2Paths.TestHostExe, "impostor", name, outFile);
        Assert.StartsWith("READY", imp.ReadLine(TimeSpan.FromSeconds(10)));
        await Assert.ThrowsAsync<PipeImpostorException>(() =>
            ApprovalPipeClient.ConnectAsync(name, Environment.ProcessId, "SECRET-TOKEN-SECRET-TOKEN-0123456789", TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.True(imp.WaitForExit(15000));
        var content = await File.ReadAllTextAsync(outFile, TestContext.Current.CancellationToken);
        Assert.StartsWith("0", content);
        Assert.DoesNotContain("SECRET", content);
    }

    [Fact]
    public async Task Connect_to_a_missing_pipe_times_out_cleanly()
    {
        await Assert.ThrowsAnyAsync<Exception>(() =>
            PipeServerVerifier.ConnectVerifiedAsync(Name(), 1, TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Queued_call_timeout_does_not_desync_active_slow_call_while_inflight_timeout_marks_desynced()
    {
        var ct = TestContext.Current.CancellationToken;
        var name = Name();
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        // 服务端协程：先接连接并逐字节读握手行（NamedPipeClientStream.FlushAsync 会等待对端消费握手行），
        // 再处理第 1 个慢请求（250ms 后返回）与第 2 个在途请求（故意不回以触发在途超时）
        var firstRequestReceived = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync(ct);

            var helloBytes = new List<byte>();
            var one = new byte[1];
            while (true)
            {
                var r = await server.ReadAsync(one, ct);
                Assert.Equal(1, r);
                if (one[0] == (byte)'\n')
                {
                    break;
                }

                helloBytes.Add(one[0]);
            }

            var hello = System.Text.Encoding.UTF8.GetString([.. helloBytes]);
            Assert.Equal("XIANSI/1 TEST-TOKEN-0123456789", hello);

            // 请求 1（慢请求）
            var lenBuf = new byte[4];
            await server.ReadExactlyAsync(lenBuf, ct);
            var n = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
            var body = new byte[n];
            await server.ReadExactlyAsync(body, ct);
            var req1 = System.Text.Json.Nodes.JsonNode.Parse(body)!.AsObject();
            var id1 = req1["id"]!.GetValue<long>();
            firstRequestReceived.TrySetResult(true);

            await Task.Delay(250, ct);

            var replyBytes = System.Text.Encoding.UTF8.GetBytes(
                new System.Text.Json.Nodes.JsonObject
                {
                    ["id"] = id1,
                    ["result"] = new System.Text.Json.Nodes.JsonObject { ["ok"] = true, ["slow"] = true },
                }.ToJsonString());
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(lenBuf, replyBytes.Length);
            await server.WriteAsync(lenBuf, ct);
            await server.WriteAsync(replyBytes, ct);
            await server.FlushAsync(ct);

            // 请求 2（读完后故意不回，模拟服务端卡死触发在途超时）
            await server.ReadExactlyAsync(lenBuf, ct);
            var n2 = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
            var body2 = new byte[n2];
            await server.ReadExactlyAsync(body2, ct);
        }, ct);

        await using var client = await ApprovalPipeClient.ConnectAsync(
            name, Environment.ProcessId, "TEST-TOKEN-0123456789", TimeSpan.FromSeconds(5), ct);

        // 1) 发起慢请求（3s 充足超时），待服务端收到请求 1（确认已占锁并写出）后并发发起短超时排队请求
        var slowTask = client.CallAsync("bili.status", null, ct);
        await firstRequestReceived.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);

        using var shortQueueCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(40));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.CallAsync("status", null, shortQueueCts.Token));

        // 排队等待锁时超时绝不污染流状态，慢请求仍可正常拿到结果
        Assert.False(client.IsDesynced);
        Assert.True(client.IsConnected);

        var slowRes = await slowTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.True(slowRes["ok"]?.GetValue<bool>());
        Assert.True(slowRes["slow"]?.GetValue<bool>());

        // 2) 真正写入管道后在途超时：必须标记 IsDesynced=true & IsConnected=false
        using var inflightCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(80));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.CallAsync("status", null, inflightCts.Token));
        Assert.True(client.IsDesynced);
        Assert.False(client.IsConnected);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(3), ct);
    }
}
