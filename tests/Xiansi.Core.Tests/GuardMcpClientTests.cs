using Xiansi.Core.Mcp;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

/// <summary>Core 的 MCP 客户端：连真实的 Xiansi.Guard.exe，并核对管道服务端的 PID。</summary>
public sealed class GuardMcpClientTests
{
    [Fact]
    public async Task Connects_to_the_real_guard_after_verifying_its_pid_and_calls_guard_status()
    {
        using var g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);
        await using var client = new GuardMcpClient();
        client.Configure(g.McpPipe, g.Pid, g.McpToken);
        var r = await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken);
        Assert.True(r.Ok, r.Summary);
        Assert.Contains("\"ok\":true", r.Summary);
        Assert.Equal(0, client.ImpostorRejections);
        // 同一连接可以反复使用
        Assert.True((await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken)).Ok);
    }

    [Fact]
    public async Task Refuses_a_pipe_whose_server_is_not_the_guard_we_were_told_about()
    {
        using var g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);
        var security = new List<string>();
        await using var client = new GuardMcpClient(security.Add);
        client.Configure(g.McpPipe, g.Pid + 4, g.McpToken); // 告诉它的 Guard PID 是错的 → 对面就是「冒充者」
        var r = await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken);
        Assert.False(r.Ok);
        Assert.Equal("guard_impostor", r.Summary);
        Assert.Equal(1, client.ImpostorRejections);
        Assert.Contains(security, s => s.StartsWith("SECURITY", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_squatter_process_never_receives_the_token()
    {
        var name = "xiansi.m2test.squat." + Guid.NewGuid().ToString("N")[..8];
        using var t = new M2Temp("squat");
        var outFile = t.Path_("seen.txt");
        using var imp = HelperProcess.Start(M2Paths.TestHostExe, "impostor", name, outFile);
        Assert.StartsWith("READY", imp.ReadLine(TimeSpan.FromSeconds(10)));
        await using var client = new GuardMcpClient();
        client.Configure(name, Environment.ProcessId, "TOPSECRET0123456789TOPSECRET0123456789");
        var r = await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken);
        Assert.Equal("guard_impostor", r.Summary);
        Assert.True(imp.WaitForExit(15000));
        Assert.StartsWith("0", await File.ReadAllTextAsync(outFile, TestContext.Current.CancellationToken));
        Assert.DoesNotContain("TOPSECRET", await File.ReadAllTextAsync(outFile, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Without_a_guard_the_call_fails_softly()
    {
        await using var client = new GuardMcpClient();
        var r = await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken);
        Assert.False(r.Ok);
        Assert.Equal("guard_unavailable", r.Summary);
        Assert.False(client.IsConfigured);
    }

    [Fact]
    public async Task A_guard_that_goes_away_gives_unreachable_and_clear_forgets_it()
    {
        using var g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);
        await using var client = new GuardMcpClient();
        client.Configure(g.McpPipe, g.Pid, g.McpToken);
        Assert.True((await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken)).Ok);
        g.StopAndWait();
        var r = await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken);
        Assert.False(r.Ok);
        client.Clear();
        Assert.Equal("guard_unavailable", (await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken)).Summary);
    }

    [Fact]
    public async Task Wrong_token_is_rejected_by_the_guard()
    {
        using var g = GuardFixture.Start(Environment.ProcessId, Environment.ProcessId);
        await using var client = new GuardMcpClient();
        client.Configure(g.McpPipe, g.Pid, GuardFixture.NewToken());
        var r = await client.CallAsync("guard_status", null, TestContext.Current.CancellationToken);
        Assert.False(r.Ok);
    }
}
