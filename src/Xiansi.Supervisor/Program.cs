using System.Globalization;
using Xiansi.Common.Processes;
using Xiansi.Supervisor.Autostart;
using Xiansi.Supervisor.Children;

namespace Xiansi.Supervisor;

/// <summary>
/// Supervisor 入口（无界面，WinExe）。
/// <code>
/// Xiansi.Supervisor run [--data-root D] [--guard-exe P] [--core-exe P] [--shell-exe P] [--guard-config P]
///                       [--guard-mode console|service] [--guard-service-name XiansiGuard] [--service-poll-ms N]
///                       [--start-reason boot|recover|manual] [--pipe-suffix S] [--shell-headless]
///                       [--guard-arg X]… [--core-arg X]… [--shell-arg X]… [--restart-base-ms N] [--crash-limit N] [--crash-window-s N]
/// Xiansi.Supervisor stop              [--data-root D]    请求正在运行的 Supervisor 优雅退出
/// Xiansi.Supervisor install-autostart [--exe P] [--data-root D] --yes   写入 HKCU Run 项（不加 --yes 只显示将要写什么）
/// Xiansi.Supervisor uninstall-autostart --yes
/// </code>
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var hardening = ProcessHardening.ApplyStartupBaseline(ProcessHardeningProfile.BackgroundService);

        if (args.Length == 0)
        {
            var defaultArgs = new[] { "--start-reason", "manual" };
            return await RunAsync(defaultArgs, ParseOptions(defaultArgs), hardening).ConfigureAwait(false);
        }

        var opts = ParseOptions(args.Skip(1).ToArray());
        return args[0] switch
        {
            "run" => await RunAsync(args.Skip(1).ToArray(), opts, hardening).ConfigureAwait(false),
            "stop" => Stop(opts),
            "install-autostart" => Install(opts),
            "uninstall-autostart" => Uninstall(opts),
            _ => 2,
        };
    }

    internal static GuardRunMode ParseGuardMode(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return GuardRunMode.Console;
        }

        return value.Trim().ToLowerInvariant() switch
        {
            "service" => GuardRunMode.Service,
            "console" => GuardRunMode.Console,
            _ => throw new ArgumentException($"Unsupported --guard-mode value: {value}", nameof(value)),
        };
    }

    private static async Task<int> RunAsync(string[] rawArgs, Dictionary<string, List<string>> o, ProcessHardeningReport hardening)
    {
        GuardRunMode guardMode;
        try
        {
            guardMode = ParseGuardMode(One(o, "guard-mode"));
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 2;
        }

        var supervisorExe = Environment.ProcessPath!;
        var baseDir = AppContext.BaseDirectory;
        var dataRoot = One(o, "data-root") ?? @"D:\Xiansi\data";
        var guardExe = One(o, "guard-exe") ?? ResolveComponentExe(baseDir, "Guard", "Xiansi.Guard.exe");
        var coreExe = One(o, "core-exe") ?? ResolveComponentExe(baseDir, "Core", "Xiansi.Core.exe");
        var shellExe = One(o, "shell-exe") ?? ResolveComponentExe(baseDir, "Shell", "Xiansi.Shell.exe");
        var guardArgs = new List<string>(o.GetValueOrDefault("guard-arg") ?? []);
        var coreArgs = new List<string>(o.GetValueOrDefault("core-arg") ?? []);
        if (guardMode == GuardRunMode.Console && !guardArgs.Any(a => string.Equals(a, "--event-log", StringComparison.OrdinalIgnoreCase)))
        {
            guardArgs.Add("--event-log");
            guardArgs.Add("off");
        }

        if (!coreArgs.Any(a => string.Equals(a, "--playground", StringComparison.OrdinalIgnoreCase)))
        {
            var defaultPlayground = @"D:\Xiansi\playground";
            Directory.CreateDirectory(defaultPlayground);
            coreArgs.Add("--playground");
            coreArgs.Add(defaultPlayground);
        }

        var options = new SupervisorOptions
        {
            DataRoot = dataRoot,
            GuardExe = guardExe,
            CoreExe = coreExe,
            ShellExe = shellExe,
            GuardConfig = One(o, "guard-config") ?? string.Empty,
            GuardMode = guardMode,
            GuardServiceName = One(o, "guard-service-name") ?? "XiansiGuard",
            ServicePollInterval = TimeSpan.FromMilliseconds(Math.Max(200, Num(o, "service-poll-ms") ?? 5000)),
            PipeSuffix = One(o, "pipe-suffix") ?? string.Empty,
            StartReason = One(o, "start-reason") ?? "boot",
            ShellHeadless = o.ContainsKey("shell-headless"),
            GuardArgs = guardArgs,
            CoreArgs = coreArgs,
            ShellArgs = o.GetValueOrDefault("shell-arg") ?? [],
            Restart = new Restart.RestartOptions
            {
                Base = TimeSpan.FromMilliseconds(Num(o, "restart-base-ms") ?? 500),
                CrashLimit = (int)(Num(o, "crash-limit") ?? 5),
                CrashWindow = TimeSpan.FromSeconds(Num(o, "crash-window-s") ?? 600),
            },
            SelfCrashLimit = (int)(Num(o, "crash-limit") ?? 5),
            RelaunchExe = supervisorExe,
            RelaunchArgs = RelaunchArgs(rawArgs),
        };

        if (guardMode == GuardRunMode.Console && !File.Exists(options.GuardConfigPath) && File.Exists(options.GuardExe))
        {
            TryAutoInitGuardConfig(options);
        }

        var key = options.InstanceKey();
        using var mutex = new Mutex(false, @"Local\Xiansi.Supervisor." + key);
        if (!AcquireSingleInstance(mutex))
        {
            if (EventWaitHandle.TryOpenExisting(@"Local\Xiansi.Shell.ShowConsole", out var showSignal))
            {
                using (showSignal)
                {
                    showSignal.Set();
                }
            }

            return 0;
        }

        var state = new SupervisorState(options.SupervisorData);
        if (options.StartReason == "boot")
        {
            // 新的登录会话：重新尝试正常启动
            state.SafeMode = false;
            state.SafeModeReason = null;
            state.ClearStarts();
        }

        var starts = state.RecordStart(DateTimeOffset.UtcNow, options.Restart.CrashWindow);
        if (starts >= options.SelfCrashLimit)
        {
            // Supervisor 自己在窗口内被反复拉起（崩溃循环）：进入安全模式
            state.SafeMode = true;
            state.SafeModeReason = $"{starts} supervisor restarts within {options.Restart.CrashWindow.TotalMinutes:F0} minutes";
        }

        var logPath = Path.Combine(options.SupervisorData, "supervisor.log");
        var logLock = new object();
        void Log(string kind, string detail)
        {
            lock (logLock)
            {
                File.AppendAllText(logPath, $"{DateTimeOffset.Now:O} [{kind}] {detail}{Environment.NewLine}");
            }
        }

        Log("supervisor_start", $"pid={Environment.ProcessId} mode={options.GuardMode} reason={options.StartReason} starts_in_window={starts} safe={state.SafeMode} hardening={hardening.Summary}");
        using var launcher = new RealChildLauncher();
        using var orch = new Orchestrator(options, launcher, TimeProvider.System, state, Log);
        var exit = new TaskCompletionSource();
        orch.Stopped += () => exit.TrySetResult();

        using var stopEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\Xiansi.Supervisor.stop." + key);
        var waiter = ThreadPool.RegisterWaitForSingleObject(stopEvent, (_, _) => _ = orch.ShutdownAsync(), null, Timeout.Infinite, executeOnlyOnce: true);
        try
        {
            await orch.StartAsync().ConfigureAwait(false);
            await exit.Task.ConfigureAwait(false);
        }
        finally
        {
            waiter.Unregister(null);
            Log("supervisor_exit", string.Empty);
        }

        return 0;
    }

    private static bool AcquireSingleInstance(Mutex mutex)
    {
        try
        {
            // 被 Shell 重新拉起时，旧的 Supervisor 可能还在退出：最多等几秒
            return mutex.WaitOne(TimeSpan.FromSeconds(8));
        }
        catch (AbandonedMutexException)
        {
            // 上一个持有者被强杀：互斥体归我们了
            return true;
        }
    }

    /// <summary>Shell 在 Supervisor 消失后重新拉起它用的参数：沿用原参数，把 start-reason 换成 recover。</summary>
    private static string[] RelaunchArgs(string[] raw)
    {
        var list = new List<string> { "run" };
        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] == "--start-reason")
            {
                i++;
                continue;
            }

            list.Add(raw[i]);
        }

        list.AddRange(["--start-reason", "recover"]);
        return [.. list];
    }

    private static int Stop(Dictionary<string, List<string>> o)
    {
        var opts = new SupervisorOptions { DataRoot = One(o, "data-root") ?? @"D:\Xiansi\data", GuardExe = string.Empty, CoreExe = string.Empty, ShellExe = string.Empty };
        if (!EventWaitHandle.TryOpenExisting(@"Local\Xiansi.Supervisor.stop." + opts.InstanceKey(), out var ev))
        {
            return 1;
        }

        using (ev)
        {
            ev.Set();
        }

        return 0;
    }

    private static int Install(Dictionary<string, List<string>> o)
    {
        var exe = One(o, "exe") ?? Environment.ProcessPath!;
        var cmd = AutostartInstaller.BuildCommand(exe, One(o, "data-root"));
        if (!o.ContainsKey("yes"))
        {
            Console.Error.WriteLine("dry run (add --yes to write HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Xiansi):\n" + cmd);
            return 0;
        }

        var r = new AutostartInstaller(new RegistryRunKeyStore()).Install(exe, One(o, "data-root"));
        Console.Error.WriteLine(r.Message);
        return 0;
    }

    private static int Uninstall(Dictionary<string, List<string>> o)
    {
        if (!o.ContainsKey("yes"))
        {
            Console.Error.WriteLine("dry run (add --yes to remove HKCU Run\\Xiansi)");
            return 0;
        }

        Console.Error.WriteLine(new AutostartInstaller(new RegistryRunKeyStore()).Uninstall().Message);
        return 0;
    }

    private static string? One(Dictionary<string, List<string>> o, string k) => o.TryGetValue(k, out var v) && v.Count > 0 ? v[^1] : null;

    private static double? Num(Dictionary<string, List<string>> o, string k) =>
        One(o, k) is { } s && double.TryParse(s, CultureInfo.InvariantCulture, out var d) ? d : null;

    /// <summary>--key value（可重复）；没有值的开关（--yes、--shell-headless）记为空列表。</summary>
    internal static Dictionary<string, List<string>> ParseOptions(string[] a)
    {
        var d = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        for (var i = 0; i < a.Length; i++)
        {
            if (!a[i].StartsWith("--", StringComparison.Ordinal))
            {
                continue;
            }

            var key = a[i][2..];
            if (!d.TryGetValue(key, out var list))
            {
                d[key] = list = [];
            }

            // core-arg / guard-arg / shell-arg 的值本身可以以 -- 开头（原样传给子进程）；其他选项的值不能以 -- 开头
            var takesValue = i + 1 < a.Length && (IsArgPassThrough(key) || !a[i + 1].StartsWith("--", StringComparison.Ordinal)) && key is not ("yes" or "shell-headless");
            if (takesValue)
            {
                list.Add(a[++i]);
            }
        }

        return d;
    }

    private static bool IsArgPassThrough(string key) => key is "core-arg" or "guard-arg" or "shell-arg";

    private static string ResolveComponentExe(string baseDir, string siblingFolder, string exeName)
    {
        var local = Path.Combine(baseDir, exeName);
        if (File.Exists(local))
        {
            return local;
        }

        var sibling = Path.GetFullPath(Path.Combine(baseDir, "..", siblingFolder, exeName));
        return File.Exists(sibling) ? sibling : local;
    }

    private static void TryAutoInitGuardConfig(SupervisorOptions options)
    {
        try
        {
            var cfgDir = Path.GetDirectoryName(options.GuardConfigPath);
            if (!string.IsNullOrWhiteSpace(cfgDir))
            {
                Directory.CreateDirectory(cfgDir);
            }

            var quarantine = Path.Combine(options.GuardData, "quarantine");
            var playground = @"D:\Xiansi\playground";
            var forbidden = @"D:\Xiansi\forbidden";
            var profile = @"D:\Xiansi\profile";
            Directory.CreateDirectory(quarantine);
            Directory.CreateDirectory(playground);
            Directory.CreateDirectory(forbidden);
            Directory.CreateDirectory(profile);

            var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            var downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            var psi = new System.Diagnostics.ProcessStartInfo(options.GuardExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("init-config");
            psi.ArgumentList.Add("--out");
            psi.ArgumentList.Add(options.GuardConfigPath);
            psi.ArgumentList.Add("--data");
            psi.ArgumentList.Add(options.GuardData);
            psi.ArgumentList.Add("--desktop");
            psi.ArgumentList.Add(desktop);
            psi.ArgumentList.Add("--downloads");
            psi.ArgumentList.Add(downloads);
            psi.ArgumentList.Add("--playground");
            psi.ArgumentList.Add(playground);
            psi.ArgumentList.Add("--quarantine");
            psi.ArgumentList.Add(quarantine);
            psi.ArgumentList.Add("--forbidden");
            psi.ArgumentList.Add(forbidden);
            psi.ArgumentList.Add("--profile");
            psi.ArgumentList.Add(profile);

            using var proc = System.Diagnostics.Process.Start(psi);
            proc?.WaitForExit(15_000);
        }
        catch
        {
            // 自动初始化失败时交由后续 Guard 启动报错，不静默崩溃
        }
    }
}
