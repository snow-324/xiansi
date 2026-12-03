using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Channels;

/// <summary>端到端：真实的 Xiansi.Guard.exe 进程（标准输入引导、两条管道、令牌只在内存里）。</summary>
public sealed class GuardProcessTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    private static string GuardExe()
    {
        var host = Chaos.KillTests.HostExe();
        var config = new DirectoryInfo(Path.GetDirectoryName(host)!).Parent!.Name;
        var tests = new DirectoryInfo(host).Parent!.Parent!.Parent!.Parent!.Parent!.FullName;
        return Path.Combine(Path.GetDirectoryName(tests)!, "src", "Xiansi.Guard", "bin", config, "net10.0-windows", "Xiansi.Guard.exe");
    }

    [Fact]
    public async Task Guard_exe_boots_from_stdin_serves_mcp_and_keeps_tokens_off_disk()
    {
        g.StopEngine();
        var mcp = "xiansi.e2e." + Guid.NewGuid().ToString("N")[..8];
        var ap = mcp + ".ap";
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var apToken = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var psi = new ProcessStartInfo(GuardExe())
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in new[] { "run", "--data", g.Data, "--config", g.ConfigPath, "--mcp-pipe", mcp, "--approval-pipe", ap, "--game-probe", "off", "--event-log", "off" })
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        try
        {
            var boot = JsonSerializer.Serialize(new { brain_pid = Environment.ProcessId, shell_pid = Environment.ProcessId, mcp_token = token, approval_token = apToken });
            await p.StandardInput.WriteLineAsync(boot);
            await p.StandardInput.FlushAsync(TestContext.Current.CancellationToken);
            var ready = await p.StandardOutput.ReadLineAsync(TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
            Assert.Equal("guard ready", ready);

            var pipe = new NamedPipeClientStream(".", mcp, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(5000, TestContext.Current.CancellationToken);
            await pipe.WriteAsync(Handshake.Line(token), TestContext.Current.CancellationToken);
            await using (var client = await McpClient.CreateAsync(new StreamClientTransport(pipe, pipe), cancellationToken: TestContext.Current.CancellationToken))
            {
                // 只声明工具能力：没有 prompts / resources
                Assert.NotNull(client.ServerCapabilities.Tools);
                Assert.Null(client.ServerCapabilities.Prompts);
                Assert.Null(client.ServerCapabilities.Resources);
                var tools = await client.ListToolsAsync(cancellationToken: TestContext.Current.CancellationToken);
                Assert.Equal(GuardTools.All.Count, tools.Count);
                var f = g.MakeFile(g.Downloads, "e2e.zip");
                var r = await client.CallToolAsync("request_delete_file", new Dictionary<string, object?> { ["path"] = f, ["reason"] = "端到端" }, cancellationToken: TestContext.Current.CancellationToken);
                Assert.NotEqual(true, r.IsError);
            }

            // 父进程关闭标准输入 → Guard 退出
            p.StandardInput.Close();
            Assert.True(p.WaitForExit(15000), "Guard 没有在标准输入关闭后退出");
        }
        finally
        {
            if (!p.HasExited)
            {
                p.Kill(true);
            }
        }

        // 令牌只在内存里：数据目录（含 guard.db、审计、锚点）里找不到它
        var needles = new[] { Encoding.UTF8.GetBytes(token), Encoding.UTF8.GetBytes(apToken) };
        foreach (var file in Directory.EnumerateFiles(g.Root, "*", SearchOption.AllDirectories))
        {
            var bytes = File.ReadAllBytes(file);
            foreach (var n in needles)
            {
                Assert.True(bytes.AsSpan().IndexOf(n) < 0, "令牌出现在磁盘文件里：" + file);
            }
        }

        g.Restart();
        Assert.Single(g.Cards("Pending"));
    }

    [Fact]
    public void Init_config_writes_a_valid_config()
    {
        var outPath = Path.Combine(g.Root, "init.json");
        var psi = new ProcessStartInfo(GuardExe())
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in new[] { "init-config", "--out", outPath, "--data", g.Data, "--desktop", g.Desktop, "--downloads", g.Downloads,
            "--playground", g.Playground, "--quarantine", g.Quarantine, "--forbidden", g.Forbidden, "--profile", g.Profile })
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        Assert.True(p.WaitForExit(30000));
        Assert.Equal(0, p.ExitCode);
        var (cfg, _) = GuardConfigFile.Load(outPath);
        Assert.Equal([g.Desktop, g.Downloads], cfg.Zones.Managed);
        Assert.Contains(g.Data, cfg.Zones.SelfPaths);
    }
}
