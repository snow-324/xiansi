using System.Security.Principal;
using System.Text;
using Windows.Win32;
using Windows.Win32.System.LibraryLoader;

namespace Spike.GuardService;

internal static class Program
{
    public static int Main(string[] args)
    {
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);

        // 锁定 DLL 搜索路径（调研 2.4 节）
        if (OperatingSystem.IsWindowsVersionAtLeast(8))
        {
            PInvoke.SetDefaultDllDirectories(
                LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        }

        if (args.Length == 0)
        {
            PrintUsage();
            return 2;
        }

        var mode = args[0].ToLowerInvariant();
        if (mode is not ("service" or "console"))
        {
            PrintUsage();
            return 2;
        }

        var isService = mode == "service";
        var serviceName = "XiansiGuardSpike";
        var dataDir = isService ? @"D:\XiansiGuardSpike" : @"D:\Xiansi\_spike\m7-0\dry";
        var resultsDir = isService ? @"D:\Xiansi\_spike\m7-0\results" : @"D:\Xiansi\_spike\m7-0\results\dry-run";
        var pipeName = isService ? "xiansi-spike" : "xiansi-spike-dry";
        string? userSid = null;
        string? proxyUrl = null;

        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--service-name" when i + 1 < args.Length:
                    serviceName = args[++i];
                    break;
                case "--data" when i + 1 < args.Length:
                    dataDir = args[++i];
                    break;
                case "--results" when i + 1 < args.Length:
                    resultsDir = args[++i];
                    break;
                case "--pipe" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--user-sid" when i + 1 < args.Length:
                    userSid = args[++i];
                    break;
                case "--proxy" when i + 1 < args.Length:
                    proxyUrl = args[++i];
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(userSid))
        {
            userSid = WindowsIdentity.GetCurrent().User?.Value
                ?? throw new InvalidOperationException("无法确定 --user-sid");
        }

        var options = new ServiceOptions(mode, serviceName, dataDir, resultsDir, pipeName, userSid, proxyUrl);

        if (isService)
        {
            return ServiceHost.RunAsWindowsService(options);
        }

        // console 模式：以普通进程运行同一套逻辑，供开发与自测使用
        using var stopEvent = new ManualResetEventSlim(false);
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stopEvent.Set();
        };

        using var core = new ServiceCore(options, () => stopEvent.Set());
        core.Start();
        Console.WriteLine($"[Spike.GuardService] console mode ready. pipe=\\\\.\\pipe\\{pipeName} data={dataDir} results={resultsDir}");
        stopEvent.Wait();
        Console.WriteLine("[Spike.GuardService] console mode stopping.");
        return 0;
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine("Usage:");
        Console.Error.WriteLine("  Spike.GuardService service [--data <dir>] [--results <dir>] [--pipe <name>] --user-sid <sid> [--proxy <url>]");
        Console.Error.WriteLine("  Spike.GuardService console [--data <dir>] [--results <dir>] [--pipe <name>] [--user-sid <sid>] [--proxy <url>]");
    }
}
