using System.Text;
using System.Text.Json;
using Xiansi.Common.Protocol;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard;

/// <summary>
/// Guard 进程入口（支持 <c>run</c> 普通权限开发/测试模式与 <c>service</c> Windows 服务宿主模式）：
/// <code>
/// Xiansi.Guard run --data &lt;dir&gt; --config &lt;guard.json&gt; [--mcp-pipe 名] [--approval-pipe 名] [--confirm-pipe 名]
///   标准输入第一行（由 Supervisor 经继承的匿名管道写入）：
///   {"brain_pid":1234,"shell_pid":5678,"mcp_token":"…","approval_token":"…"}
/// Xiansi.Guard service --data &lt;dir&gt; --config &lt;guard.json&gt; --user-sid &lt;SID&gt; [--service-name XiansiGuard]
/// Xiansi.Guard init-config --out &lt;guard.json&gt; --data &lt;dir&gt; --desktop &lt;dir&gt; --downloads &lt;dir&gt; --playground &lt;dir&gt; …
/// </code>
/// 令牌只在内存里传递，不落盘；Guard 不监听任何 TCP 端口。
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        GuardServiceHost.HardenDllSearchPath();
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: Xiansi.Guard run|service|init-config|recycle-helper ...");
            return 2;
        }

        if (args[0] == "recycle-helper")
        {
            return RecycleHelper.RunFromStdin();
        }

        if (args[0] == "vd-worker")
        {
            return VirtualDesktop.HiddenDesktopUiaWorker.Run(args.Skip(1).ToArray());
        }

        var opts = ParseOptions(args.Skip(1).ToArray());
        return args[0] switch
        {
            "run" => await RunConsoleAsync(opts).ConfigureAwait(false),
            "service" => RunService(opts),
            "init-config" => InitConfig(opts),
            _ => 2,
        };
    }

    private static int RunService(Dictionary<string, string> o)
    {
        var dataDir = o.GetValueOrDefault("data", @"D:\XiansiGuard");
        var serviceName = o.GetValueOrDefault("service-name", GuardServiceHost.FormalServiceName);
        return GuardServiceHost.RunAsWindowsService(serviceName, Path.Combine(dataDir, "state"), ct => RunServiceBodyAsync(o, ct));
    }

    private static async Task RunServiceBodyAsync(Dictionary<string, string> o, CancellationToken ct)
    {
        var settings = new GuardSettings
        {
            DataDir = o.GetValueOrDefault("data", @"D:\XiansiGuard"),
            ConfigPath = o.GetValueOrDefault("config", @"D:\XiansiGuard\config\guard.json"),
        };
        var userSid = o.GetValueOrDefault("user-sid") ?? PeerInspector.CurrentUserSid;
        var serviceSid = PeerInspector.CurrentUserSid;
        var elevationStore = new ElevatedConfirmationStore(userSid);
        var fs = new Win32FileSystem();
        using var psParser = new PowerShellParserHost(Path.Combine(settings.DataDir, "temp"));
        var classifier = CreateCommandClassifier(settings, fs, psParser);

        var services = new GuardServices
        {
            Fs = fs,
            RecycleBin = new ShellRecycleBin(),
            Reviewer = LlmSemanticReviewer.FromConfigDir(Path.GetDirectoryName(Path.GetFullPath(settings.ConfigPath))!),
            Game = string.Equals(o.GetValueOrDefault("game-probe", "off"), "on", StringComparison.OrdinalIgnoreCase)
                ? new RealGameProbe()
                : new NoGameProbe(),
            EventLogWitness = o.GetValueOrDefault("event-log", "on") == "off"
                ? new NoOpEventLogWitness()
                : new WindowsEventLogWitness(o.GetValueOrDefault("event-log-source", WindowsEventLogWitness.ProductionSourceName)),
            ElevatedConfirmation = new StoreBackedElevatedConfirmationVerifier(elevationStore),
            CommandClassifier = classifier,
            CommandExecutor = new LocalAgentCommandExecutor(),
            SandboxRuntime = new Sandbox.MxcSandboxRuntime(),
        };

        using var engine = GuardEngine.Start(settings, services);
        using var peers = new PeerRegistry();
        await using var channels = new GuardChannels(engine, peers, new GuardChannelOptions
        {
            McpPipeName = o.GetValueOrDefault("mcp-pipe", "xiansi.guard.mcp"),
            ApprovalPipeName = o.GetValueOrDefault("approval-pipe", "xiansi.guard.approval"),
            ConfirmPipeName = o.GetValueOrDefault("confirm-pipe", "xiansi.guard.confirm"),
            McpToken = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
            ApprovalToken = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
            ServiceSid = serviceSid,
            AllowedUserSid = userSid,
        });
        channels.Start();

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromHours(1), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (!ct.IsCancellationRequested)
            {
                engine.RunScheduledMaintenance();
            }
        }
    }

    private static async Task<int> RunConsoleAsync(Dictionary<string, string> o)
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
        var fs = new Win32FileSystem();
        using var psParser = new PowerShellParserHost(Path.Combine(settings.DataDir, "temp"));
        var classifier = CreateCommandClassifier(settings, fs, psParser);
        var services = new GuardServices
        {
            Fs = fs,
            RecycleBin = new ShellRecycleBin(),
            Reviewer = LlmSemanticReviewer.FromConfigDir(Path.GetDirectoryName(Path.GetFullPath(settings.ConfigPath))!),
            Game = string.Equals(o.GetValueOrDefault("game-probe", "off"), "on", StringComparison.OrdinalIgnoreCase)
                ? new RealGameProbe()
                : new NoGameProbe(),
            EventLogWitness = o.GetValueOrDefault("event-log", "on") == "off"
                ? new NoOpEventLogWitness()
                : new WindowsEventLogWitness(o.GetValueOrDefault("event-log-source", WindowsEventLogWitness.ProductionSourceName)),
            CommandClassifier = classifier,
            CommandExecutor = new LocalAgentCommandExecutor(),
            SandboxRuntime = new Sandbox.MxcSandboxRuntime(),
        };
        using var engine = GuardEngine.Start(settings, services);
        using var peers = new PeerRegistry();
        peers.Register(PeerRole.Brain, b.GetProperty("brain_pid").GetInt32());
        peers.Register(PeerRole.Shell, b.GetProperty("shell_pid").GetInt32());
        await using var channels = new GuardChannels(engine, peers, new GuardChannelOptions
        {
            McpPipeName = o.GetValueOrDefault("mcp-pipe", "xiansi.guard.mcp"),
            ApprovalPipeName = o.GetValueOrDefault("approval-pipe", "xiansi.guard.approval"),
            ConfirmPipeName = o.GetValueOrDefault("confirm-pipe"),
            McpToken = Encoding.UTF8.GetBytes(b.GetProperty("mcp_token").GetString()!),
            ApprovalToken = Encoding.UTF8.GetBytes(b.GetProperty("approval_token").GetString()!),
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

    internal static CommandClassifier CreateCommandClassifier(GuardSettings settings, IGuardFileSystem fs, IPowerShellSyntaxSource psParser)
    {
        var selfPaths = new List<string>
        {
            Path.GetFullPath(settings.DataDir),
            Path.GetDirectoryName(Path.GetFullPath(settings.ConfigPath))!,
            AppContext.BaseDirectory.TrimEnd('\\'),
        };
        var files = new LocalFileFactsProvider(path =>
        {
            var p = fs.Probe(path);
            return p.Status == ProbeStatus.Exists ? p.FinalPath : null;
        });
        var selfFacts = new SelfFacts(
            Paths: selfPaths,
            ProcessNames: ["Xiansi.Guard", "Xiansi.Supervisor", "Xiansi.Core", "Xiansi.Shell", "Xiansi.Agent", "Xiansi.Confirm"],
            ProcessIds: [Environment.ProcessId],
            PipePrefixes: ["xiansi"],
            ServiceNames: [GuardServiceHost.FormalServiceName],
            EventLogSources: [WindowsEventLogWitness.ProductionSourceName]);
        var env = Xiansi.Agent.AgentCommandRunner.BuildSanitizedEnvironment();
        return new CommandClassifier(psParser, files, new CommandClassifierOptions(selfFacts, env));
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
