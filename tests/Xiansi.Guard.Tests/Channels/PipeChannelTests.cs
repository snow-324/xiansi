using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk.V1;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Channels;

/// <summary>
/// 通道测试（ADR-004、M1 简报第 2、10 项）：只接受登记过的进程；同用户的其他进程、MXC 容器里的进程都被拒；
/// 超长或格式非法的参数被拒；工具一律显式登记；审批能力不经 MCP 暴露。
/// </summary>
public sealed class PipeChannelTests : IAsyncDisposable
{
    private readonly TempGuard g = new();
    private readonly PeerRegistry peers = new();
    private readonly string mcpName = "xiansi.test." + Guid.NewGuid().ToString("N")[..10] + ".mcp";
    private readonly string apName = "xiansi.test." + Guid.NewGuid().ToString("N")[..10] + ".approval";
    private readonly string mcpToken = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    private readonly string apToken = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    private Process? _shell;
    private GuardChannels? ch;

    private GuardChannels Start(bool shellIsMe = true, int maxLine = 3 * 1024 * 1024)
    {
        peers.Register(PeerRole.Brain, Environment.ProcessId);
        if (shellIsMe)
        {
            peers.Register(PeerRole.Shell, Environment.ProcessId);
        }
        else
        {
            _shell = StartHost(out _, "sleep");
            peers.Register(PeerRole.Shell, _shell.Id);
        }

        ch = new GuardChannels(g.Engine, peers, new GuardChannelOptions
        {
            McpPipeName = mcpName,
            ApprovalPipeName = apName,
            McpToken = Encoding.UTF8.GetBytes(mcpToken),
            ApprovalToken = Encoding.UTF8.GetBytes(apToken),
            HandshakeTimeout = TimeSpan.FromSeconds(2),
            MaxMcpLine = maxLine,
        });
        ch.Start();
        return ch;
    }

    public async ValueTask DisposeAsync()
    {
        if (ch != null)
        {
            await ch.DisposeAsync();
        }

        if (_shell is { HasExited: false })
        {
            _shell.Kill(true);
        }

        peers.Dispose();
        g.Dispose();
    }

    private static Process StartHost(out StringBuilder output, params string[] args)
    {
        var psi = new ProcessStartInfo(Chaos.KillTests.HostExe())
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardInput = true,
            CreateNoWindow = true,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        var p = Process.Start(psi)!;
        var sb = new StringBuilder();
        output = sb;
        if (args[0] == "sleep")
        {
            p.StandardOutput.ReadLine();
        }

        return p;
    }

    private static JsonObject RunHost(params string[] args)
    {
        using var p = StartHost(out _, args);
        var line = p.StandardOutput.ReadToEnd().Trim().Split('\n').Last();
        p.WaitForExit(15000);
        return JsonNode.Parse(line)!.AsObject();
    }

    private async Task<McpClient> Connect(string? token = null)
    {
        var pipe = new NamedPipeClientStream(".", mcpName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
        await pipe.WriteAsync(Handshake.Line(token ?? mcpToken), TestContext.Current.CancellationToken);
        await pipe.FlushAsync(TestContext.Current.CancellationToken);
        return await McpClient.CreateAsync(new StreamClientTransport(pipe, pipe), cancellationToken: TestContext.Current.CancellationToken);
    }

    private static string Text(CallToolResult r) => string.Concat(r.Content.OfType<TextContentBlock>().Select(c => c.Text));

    private async Task<bool> WaitEvent(Func<ChannelEvent, bool> pred)
    {
        for (var i = 0; i < 100; i++)
        {
            if (ch!.Events.Any(pred))
            {
                return true;
            }

            await Task.Delay(50);
        }

        return false;
    }

    [Fact]
    public async Task Registered_brain_sees_only_explicitly_registered_tools()
    {
        Start();
        await using var client = await Connect();
        var tools = await client.ListToolsAsync(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(GuardTools.All.Select(t => t.Name).Order(), tools.Select(t => t.Name).Order());
        Assert.DoesNotContain(tools, t => t.Name.Contains("confirm") || t.Name.Contains("approve") || t.Name.Contains("mode") || t.Name.Contains("delete_file") && t.Name != "request_delete_file");
        foreach (var t in tools)
        {
            Assert.False(t.JsonSchema.GetProperty("additionalProperties").GetBoolean());
        }

        var r = await client.CallToolAsync("list_dir", new Dictionary<string, object?> { ["path"] = g.Downloads }, cancellationToken: TestContext.Current.CancellationToken);
        Assert.NotEqual(true, r.IsError);
        Assert.Contains("\"ok\":true", Text(r));
    }

    [Fact]
    public async Task Unknown_tools_and_custom_methods_are_refused()
    {
        Start();
        await using var client = await Connect();
        foreach (var name in new[] { "confirm_delete", "cards.confirm", "mode.set", "delete_file", "empty_recycle_bin", "approve" })
        {
            try
            {
                var r = await client.CallToolAsync(name, new Dictionary<string, object?> { ["card_id"] = "C1" }, cancellationToken: TestContext.Current.CancellationToken);
                Assert.True(r.IsError);
            }
            catch (McpException)
            {
            }
        }

        foreach (var method in new[] { "approval/confirm", "cards/confirm", "admin/shutdown", "sampling/createMessage" })
        {
            await Assert.ThrowsAnyAsync<McpException>(() => client.SendRequestAsync(new JsonRpcRequest { Method = method, Params = JsonSerializer.SerializeToNode(new { id = "C1" }) }, TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task Malformed_arguments_are_refused_by_strict_schema()
    {
        Start();
        await using var client = await Connect();
        async Task<string> Code(Dictionary<string, object?> args, string tool = "stat")
        {
            var r = await client.CallToolAsync(tool, args, cancellationToken: TestContext.Current.CancellationToken);
            return JsonNode.Parse(Text(r))!["code"]?.GetValue<string>() ?? "ok";
        }

        Assert.Equal("invalid_args", await Code(new() { ["path"] = g.Downloads, ["extra"] = 1 }));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = 42 }));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = new[] { g.Downloads } }));
        Assert.Equal("invalid_args", await Code(new()));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = g.Downloads + "\\" + new string('x', 5000) }));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = g.Downloads, ["max_entries"] = 100000 }, "list_dir"));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = g.Downloads, ["max_entries"] = "10" }, "list_dir"));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = g.Downloads + "\\a.txt", ["reason"] = new string('r', 600) }, "request_delete_file"));
        Assert.Equal("invalid_args", await Code(new() { ["path"] = g.Playground + "\\a.txt", ["content"] = "x", ["mode"] = "truncate" }, "write_text"));
    }

    [Fact]
    public async Task Oversized_message_drops_the_connection()
    {
        Start(maxLine: 64 * 1024);
        await using var client = await Connect();
        await Assert.ThrowsAnyAsync<Exception>(() => client.CallToolAsync("create_new_file",
            new Dictionary<string, object?> { ["path"] = g.Playground + "\\big.txt", ["content"] = new string('x', 200_000) },
            cancellationToken: new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token).AsTask());
        Assert.False(File.Exists(Path.Combine(g.Playground, "big.txt")));
    }

    [Fact]
    public async Task Wrong_or_missing_token_is_refused()
    {
        Start();
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var c = await Connect("WRONG");
        });
        Assert.True(await WaitEvent(e => e.Reason == "bad_token"));

        // 不握手：超时后断开
        using var pipe = new NamedPipeClientStream(".", mcpName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
        var buf = new byte[16];
        var n = await pipe.ReadAsync(buf, new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
        Assert.Equal(0, n);
    }

    [Fact]
    public async Task Other_process_of_same_user_is_refused_on_both_pipes_even_with_stolen_tokens()
    {
        Start();
        var mcp = RunHost("connect-mcp", mcpName, mcpToken);
        Assert.True(mcp["connected"]!.GetValue<bool>());
        Assert.False(mcp["got_response"]!.GetValue<bool>(), mcp.ToJsonString());
        var ap = RunHost("connect-approval", apName, apToken);
        Assert.False(ap["got_response"]!.GetValue<bool>(), ap.ToJsonString());
        Assert.True(await WaitEvent(e => e.Channel == "mcp" && e.Reason == "peer_pid_mismatch"));
        Assert.True(await WaitEvent(e => e.Channel == "approval" && e.Reason == "peer_pid_mismatch"));
    }

    [Fact]
    public async Task Brain_process_cannot_use_the_approval_pipe()
    {
        Start(shellIsMe: false);
        using var pipe = new NamedPipeClientStream(".", apName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
        byte[]? frame = null;
        try
        {
            await pipe.WriteAsync(Handshake.Line(apToken), TestContext.Current.CancellationToken);
            await ApprovalFraming.WriteAsync(pipe, new JsonObject { ["id"] = 1, ["method"] = "mode.set", ["params"] = new JsonObject { ["mode"] = "full_access" } }, TestContext.Current.CancellationToken);
            frame = await ApprovalFraming.ReadAsync(pipe, 1 << 20, new CancellationTokenSource(TimeSpan.FromSeconds(5)).Token);
        }
        catch (IOException)
        {
            // 服务端在 PID 核验失败后立即断开管道，高负载下可能在客户端写入或读取完成前触发 Pipe is broken，属预期拒绝
        }

        Assert.Null(frame);
        Assert.True(await WaitEvent(e => e.Channel == "approval" && e.Reason == "peer_pid_mismatch"));
        Assert.Equal("Sandbox", g.Engine.CurrentMode().Mode.ToString());
    }

    [Fact]
    public async Task Registered_shell_can_approve_over_the_pipe()
    {
        Start();
        using var pipe = new NamedPipeClientStream(".", apName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
        await pipe.WriteAsync(Handshake.Line(apToken), TestContext.Current.CancellationToken);
        await ApprovalFraming.WriteAsync(pipe, new JsonObject { ["id"] = 7, ["method"] = "emergency.stop" }, TestContext.Current.CancellationToken);
        var frame = await ApprovalFraming.ReadAsync(pipe, 1 << 20, TestContext.Current.CancellationToken);
        var reply = JsonNode.Parse(frame!)!;
        Assert.Equal(7, reply["id"]!.GetValue<int>());
        Assert.True(reply["result"]!["emergency_stopped"]!.GetValue<bool>());
        // 格式非法的帧：断开
        await ApprovalFraming.WriteAsync(pipe, new JsonObject { ["id"] = 8, ["method"] = "status", ["evil"] = 1 }, TestContext.Current.CancellationToken);
        Assert.Null(await ApprovalFraming.ReadAsync(pipe, 1 << 20, new CancellationTokenSource(TimeSpan.FromSeconds(5)).Token));
    }

    [Fact]
    public async Task Approval_frame_length_is_bounded()
    {
        Start();
        using var pipe = new NamedPipeClientStream(".", apName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
        await pipe.WriteAsync(Handshake.Line(apToken), TestContext.Current.CancellationToken);
        await pipe.WriteAsync(BitConverter.GetBytes(int.MaxValue), TestContext.Current.CancellationToken);
        var buf = new byte[4];
        Assert.Equal(0, await pipe.ReadAsync(buf, new CancellationTokenSource(TimeSpan.FromSeconds(5)).Token));
    }

    [Fact]
    public void Pipe_name_squatting_is_detected_at_start()
    {
        using var squatter = new NamedPipeServerStream(mcpName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        Assert.ThrowsAny<Exception>(() => Start());
        ch = null;
    }

    [Fact]
    public void Pipe_acl_grants_only_current_user_and_denies_network()
    {
        var rules = PeerInspector.CreatePipeSecurity().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<System.IO.Pipes.PipeAccessRule>().ToList();
        var me = WindowsIdentity.GetCurrent().User!;
        Assert.All(rules.Where(r => r.AccessControlType == System.Security.AccessControl.AccessControlType.Allow), r => Assert.Equal(me, r.IdentityReference));
        Assert.Contains(rules, r => r.AccessControlType == System.Security.AccessControl.AccessControlType.Deny
            && r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)));
        Assert.DoesNotContain(rules, r => r.IdentityReference.Value.StartsWith("S-1-15-", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Process_inside_mxc_container_cannot_open_either_pipe()
    {
        try
        {
            if (!MxcPlatform.GetPlatformSupport().IsSupported)
            {
                Assert.Skip("本机不支持 MXC 进程容器");
            }
        }
        catch (Exception e) when (e is not Xunit.Sdk.SkipException)
        {
            Assert.Skip("MXC 不可用：" + e.Message);
        }

        Start();
        var host = Chaos.KillTests.HostExe();
        var run = Path.Combine(g.Root, "mxcrun");
        Directory.CreateDirectory(Path.Combine(run, "Temp"));
        Directory.CreateDirectory(Path.Combine(run, "LocalAppData"));
        foreach (var (mode, pipe, token) in new[] { ("connect-mcp", mcpName, mcpToken), ("connect-approval", apName, apToken) })
        {
            var req = new ContainerRequest($"\"{host}\" {mode} {pipe} {token}")
            {
                Containment = new Containment.ProcessContainer
                {
                    Ui = new ProcessContainerUiPolicy { Isolation = ProcessContainerUiIsolation.Container, DesktopSystemControl = false, SystemSettings = ProcessContainerSystemSettings.None, Ime = false },
                },
                Filesystem = new FilesystemPolicy
                {
                    ReadwritePaths = { run },
                    ReadonlyPaths = { Path.GetDirectoryName(host)!, @"D:\Xiansi\_toolchain\dotnet" },
                },
                Network = new NetworkPolicy
                {
                    Egress = new NetworkEgressPolicy { Default = NetworkAction.Deny },
                    Ingress = new NetworkIngressPolicy { Default = NetworkAction.Deny, HostLoopback = NetworkAction.Deny },
                },
                Ui = new UiPolicy { Disable = false, Clipboard = ClipboardPolicy.None, AllowInputInjection = false },
                Environment = new Dictionary<string, string>
                {
                    ["SYSTEMROOT"] = @"C:\Windows",
                    ["WINDIR"] = @"C:\Windows",
                    ["LOCALAPPDATA"] = Path.Combine(run, "LocalAppData"),
                    ["TEMP"] = Path.Combine(run, "Temp"),
                    ["TMP"] = Path.Combine(run, "Temp"),
                    ["DOTNET_ROOT"] = @"D:\Xiansi\_toolchain\dotnet",
                    ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1",
                },
                InheritDefaultEnvironment = false,
                WorkingDirectory = run,
                TimeoutMs = 30000,
            };
            var r = await MxcContainer.RunAsync(req, null, TestContext.Current.CancellationToken);
            var line = r.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault(l => l.StartsWith('{'));
            Assert.True(line != null, $"容器里的探针没有输出：exit={r.ExitCode} stdout={r.Stdout} stderr={r.Stderr}");
            var o = JsonNode.Parse(line!)!;
            Assert.False(o["connected"]!.GetValue<bool>(), $"{mode}: 容器内进程竟然打开了管道 {line}");
            Assert.Contains("UnauthorizedAccess", o["error"]!.GetValue<string>());
        }
    }
}
