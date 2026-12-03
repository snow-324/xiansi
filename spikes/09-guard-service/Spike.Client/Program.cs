using System.Security.Principal;
using System.Text;

namespace Spike.Client;

internal static class Program
{
    public static int Main(string[] args)
    {
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);

        if (args.Length == 0)
        {
            PrintUsage();
            return 2;
        }

        var cmd = args[0].ToLowerInvariant();
        var serviceName = "XiansiGuardSpike";
        var pipeName = cmd == "dry-run" ? "xiansi-spike-dry" : "xiansi-spike";
        var dataDir = cmd == "dry-run" ? @"D:\Xiansi\_spike\m7-0\dry" : @"D:\XiansiGuardSpike";
        var fixturesDir = @"D:\Xiansi\_spike\m7-0\fixtures";
        var resultsDir = cmd == "dry-run" ? @"D:\Xiansi\_spike\m7-0\results\dry-run" : @"D:\Xiansi\_spike\m7-0\results";
        string? serviceExe = null;
        var confirmExe = @"C:\Program Files\XiansiSpike\Confirm\Spike.Confirm.exe";

        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--service-name" when i + 1 < args.Length:
                    serviceName = args[++i];
                    break;
                case "--pipe" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--data" when i + 1 < args.Length:
                    dataDir = args[++i];
                    break;
                case "--fixtures" when i + 1 < args.Length:
                    fixturesDir = args[++i];
                    break;
                case "--results" when i + 1 < args.Length:
                    resultsDir = args[++i];
                    break;
                case "--service-exe" when i + 1 < args.Length:
                    serviceExe = args[++i];
                    break;
                case "--confirm-exe" when i + 1 < args.Length:
                    confirmExe = args[++i];
                    break;
            }
        }

        var currentUserSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("无法读取当前用户 SID");
        var expectedServiceSid = PipeClient.QueryServiceSid(serviceName);

        return cmd switch
        {
            "run" => RunFullServiceChecks(serviceName, expectedServiceSid, pipeName, dataDir, fixturesDir, resultsDir, serviceExe, currentUserSid),
            "dry-run" => RunConsoleDryRun(expectedServiceSid, pipeName, fixturesDir, resultsDir, currentUserSid),
            "confirm-test" => RunConfirmTest(expectedServiceSid, pipeName, resultsDir, confirmExe, currentUserSid),
            _ => InvalidCommand(cmd),
        };
    }

    private static int RunFullServiceChecks(
        string serviceName,
        string expectedServiceSid,
        string pipeName,
        string dataDir,
        string fixturesDir,
        string resultsDir,
        string? serviceExe,
        string currentUserSid)
    {
        Console.WriteLine($"[Spike.Client] 开始正式实测（服务={serviceName}, SID={expectedServiceSid}, 管道={pipeName}）");
        var items = new List<CheckRecord>();

        items.Add(Checks.RunS1());
        items.AddRange(Checks.RunS2(resultsDir, serviceName, expectedServiceSid));
        items.AddRange(Checks.RunS3(dataDir, resultsDir));

        var (s5Items, pipeServerPid) = Checks.RunS5(pipeName, expectedServiceSid, serviceExe, currentUserSid);
        items.AddRange(Checks.RunS4(serviceName, dataDir, pipeName, pipeServerPid));
        items.AddRange(s5Items);

        items.AddRange(Checks.RunS6(pipeName, expectedServiceSid, fixturesDir, isServiceMode: true));
        items.Add(Checks.RunS7(pipeName, expectedServiceSid, fixturesDir));
        items.AddRange(Checks.RunS8(pipeName, expectedServiceSid, currentUserSid));
        items.Add(Checks.RunS10(pipeName, expectedServiceSid));

        ResultWriter.SaveAndSummarize(resultsDir, "checks.json", "正式服务实测", currentUserSid, items, mergeWithExistingSummary: true);
        PrintSummaryToConsole(items, resultsDir);
        return items.Any(i => i.Pass == false) ? 1 : 0;
    }

    private static int RunConsoleDryRun(
        string expectedServiceSid,
        string pipeName,
        string fixturesDir,
        string resultsDir,
        string currentUserSid)
    {
        Console.WriteLine($"[Spike.Client] 开始 console 模式自测（dry-run，管道={pipeName}，绝不触碰回收站与 UAC）");
        var items = new List<CheckRecord>();

        items.Add(Checks.RunS1());
        items.Add(Checks.RunS5Counterexample(expectedServiceSid, serviceExePath: null, currentUserSid, existingDryPipe: pipeName));
        items.AddRange(Checks.RunS6(pipeName, expectedOwnerSid: null, fixturesDir, isServiceMode: false));
        items.AddRange(Checks.RunS8(pipeName, expectedOwnerSid: null, currentUserSid));
        items.Add(Checks.RunS10(pipeName, expectedOwnerSid: null));

        ResultWriter.SaveAndSummarize(resultsDir, "checks.json", "console 模式自测 (dry-run)", currentUserSid, items, mergeWithExistingSummary: false);
        PrintSummaryToConsole(items, resultsDir);
        return 0;
    }

    private static int RunConfirmTest(
        string expectedServiceSid,
        string pipeName,
        string resultsDir,
        string confirmExe,
        string currentUserSid)
    {
        Console.WriteLine($"[Spike.Client] 开始 S9 提权确认实测（管道={pipeName}, 确认窗口={confirmExe}）");
        var items = Checks.RunS9ConfirmTest(pipeName, expectedServiceSid, confirmExe, currentUserSid);
        ResultWriter.SaveAndSummarize(resultsDir, "confirm-checks.json", "正式服务实测（含 S9 提权确认）", currentUserSid, items, mergeWithExistingSummary: true);
        PrintSummaryToConsole(items, resultsDir);
        return items.Any(i => i.Pass == false) ? 1 : 0;
    }

    private static void PrintSummaryToConsole(List<CheckRecord> items, string resultsDir)
    {
        Console.WriteLine();
        foreach (var item in items)
        {
            var tag = item.Pass switch
            {
                true => "PASS",
                false => "FAIL",
                null => "INFO",
            };
            Console.WriteLine($"  [{tag}] {item.Id,-6} {item.Name} => {item.Actual}");
        }

        Console.WriteLine();
        Console.WriteLine($"结果已写入：{Path.Combine(resultsDir, "summary.md")}");
    }

    private static int InvalidCommand(string cmd)
    {
        Console.Error.WriteLine($"未知子命令：{cmd}");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine("Usage:");
        Console.Error.WriteLine("  Spike.Client run [--pipe <name>] [--data <dir>] [--fixtures <dir>] [--results <dir>] [--service-exe <exe>]");
        Console.Error.WriteLine("  Spike.Client dry-run [--pipe <name>] [--data <dir>] [--fixtures <dir>] [--results <dir>]");
        Console.Error.WriteLine("  Spike.Client confirm-test [--pipe <name>] [--results <dir>] [--confirm-exe <exe>]");
    }
}
