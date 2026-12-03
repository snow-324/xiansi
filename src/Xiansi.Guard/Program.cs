using System.Text.Json;
using Xiansi.Common.Protocol;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;

namespace Xiansi.Guard;

/// <summary>
/// Guard 进程入口。
/// <code>
/// Xiansi.Guard run --data &lt;dir&gt; --config &lt;guard.json&gt; [--mcp-pipe 名] [--approval-pipe 名]
///   标准输入第一行（由 Supervisor 经继承的匿名管道写入）：
///   {"brain_pid":1234,"shell_pid":5678,"mcp_token":"…","approval_token":"…"}
/// Xiansi.Guard init-config --out &lt;guard.json&gt; --data &lt;dir&gt; --desktop &lt;dir&gt; --downloads &lt;dir&gt; --playground &lt;dir&gt; …
/// </code>
/// 令牌只在内存里传递，不落盘；Guard 不监听任何 TCP 端口。
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: Xiansi.Guard run|init-config|recycle-helper ...");
            return 2;
        }

        if (args[0] == "recycle-helper")
        {
            return RecycleHelper.RunFromStdin();
        }

        var opts = ParseOptions(args.Skip(1).ToArray());
        return args[0] switch
        {
            "run" => await RunAsync(opts).ConfigureAwait(false),
            "init-config" => InitConfig(opts),
            _ => 2,
        };
    }

    private static async Task<int> RunAsync(Dictionary<string, string> o)
    {
        // 标准输入：第一行是引导行；之后每一行是 Supervisor 的控制消息（ADR-021）。整个标准输入只用这一个限长读取器。
        var stdin = new BoundedLineReader(Console.OpenStandardInput(), ControlChannel.MaxLine);
        var bootstrapLine = await stdin.ReadAsync().ConfigureAwait(false);
        if (bootstrapLine.Kind != LineKind.Line)
        {
            Console.Error.WriteLine("missing bootstrap line on stdin");
            return 3;
        }

        using var boot = JsonDocument.Parse(bootstrapLine.Text);
        var b = boot.RootElement;
        var settings = new GuardSettings
        {
            DataDir = o.GetValueOrDefault("data", @"D:\Xiansi\data\guard"),
            ConfigPath = o.GetValueOrDefault("config", @"D:\Xiansi\data\guard\config\guard.json"),
        };
        var services = new GuardServices
        {
            Fs = new Win32FileSystem(),
            RecycleBin = new ShellRecycleBin(),
            Reviewer = LlmSemanticReviewer.FromConfigDir(Path.GetDirectoryName(Path.GetFullPath(settings.ConfigPath))!),
            Game = o.GetValueOrDefault("game-probe", "on") == "off" ? new NoGameProbe() : new RealGameProbe(),
            EventLogWitness = o.GetValueOrDefault("event-log", "on") == "off"
                ? new NoOpEventLogWitness()
                : new WindowsEventLogWitness(o.GetValueOrDefault("event-log-source", WindowsEventLogWitness.ProductionSourceName)),
        };
        using var engine = GuardEngine.Start(settings, services);
        using var peers = new PeerRegistry();
        peers.Register(PeerRole.Brain, b.GetProperty("brain_pid").GetInt32());
        peers.Register(PeerRole.Shell, b.GetProperty("shell_pid").GetInt32());
        await using var channels = new GuardChannels(engine, peers, new GuardChannelOptions
        {
            McpPipeName = o.GetValueOrDefault("mcp-pipe", "xiansi.guard.mcp"),
            ApprovalPipeName = o.GetValueOrDefault("approval-pipe", "xiansi.guard.approval"),
            McpToken = System.Text.Encoding.UTF8.GetBytes(b.GetProperty("mcp_token").GetString()!),
            ApprovalToken = System.Text.Encoding.UTF8.GetBytes(b.GetProperty("approval_token").GetString()!),
        });
        channels.SeedPids(b.GetProperty("brain_pid").GetInt32(), b.GetProperty("shell_pid").GetInt32());
        channels.Start();
        Console.WriteLine("guard ready");

        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.Cancel();
        };

        // 维护：每小时一次（卡片提醒、快照清理）；标准输入关闭（父进程消失）时退出
        var control = new ControlChannel(channels, engine, Console.Out);
        var stdinClosed = Task.Run(() => control.RunAsync(stdin, stop.Token));
        while (!stop.IsCancellationRequested && !stdinClosed.IsCompleted)
        {
            await Task.WhenAny(stdinClosed, Task.Delay(TimeSpan.FromHours(1), stop.Token).ContinueWith(_ => { }, TaskScheduler.Default)).ConfigureAwait(false);
            if (!stop.IsCancellationRequested && !stdinClosed.IsCompleted)
            {
                engine.RunScheduledMaintenance();
            }
        }

        return 0;
    }

    private static int InitConfig(Dictionary<string, string> o)
    {
        var data = o["data"];
        var cfg = new GuardConfigFile
        {
            Zones = new GuardConfigFile.ZoneSection
            {
                Forbidden = Split(o.GetValueOrDefault("forbidden", "")),
                SelfPaths = [data, .. Split(o.GetValueOrDefault("self", ""))],
                Managed = [o["desktop"], o["downloads"]],
                Free = [o["playground"]],
                ReadOnly = Split(o.GetValueOrDefault("readonly", "")),
                UserProfile = o.GetValueOrDefault("profile"),
            },
            QuarantineRoots = Split(o.GetValueOrDefault("quarantine", "")),
            SnapshotRoot = Path.Combine(data, "snapshots"),
        };
        cfg.Validate();
        File.WriteAllText(o["out"], cfg.ToJson());
        Console.WriteLine("written " + o["out"]);
        return 0;
    }

    private static IReadOnlyList<string> Split(string s) => s.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static Dictionary<string, string> ParseOptions(string[] a)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i + 1 < a.Length; i += 2)
        {
            d[a[i].TrimStart('-')] = a[i + 1];
        }

        return d;
    }
}
