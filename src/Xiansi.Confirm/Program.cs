using System.Text;
using Windows.Win32;
using Windows.Win32.System.LibraryLoader;
using Xiansi.Common.Pipes;

namespace Xiansi.Confirm;

internal static class Program
{
    public const string DefaultPipeName = "xiansi.guard.confirm";
    public const string DefaultServiceName = "XiansiGuard";

    public static async Task<int> Main(string[] args)
    {
        _ = Xiansi.Common.Processes.ProcessHardening.ApplyStartupBaseline(Xiansi.Common.Processes.ProcessHardeningProfile.DesktopUi);
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);
        if (OperatingSystem.IsWindowsVersionAtLeast(8))
        {
            PInvoke.SetDefaultDllDirectories(
                LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        }

        string? actionId = null;
        var pipeName = DefaultPipeName;
        var serviceName = DefaultServiceName;
        string? expectedOwnerSid = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--action" when i + 1 < args.Length:
                    actionId = args[++i];
                    break;
                case "--pipe" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--service-name" when i + 1 < args.Length:
                    serviceName = args[++i];
                    break;
                case "--expected-owner-sid" when i + 1 < args.Length:
                    expectedOwnerSid = args[++i];
                    break;
            }
        }

        // 防掉包原则（ADR-036 第 5 节）：命令行仅接收 actionId，绝不接受外部传入摘要
        if (string.IsNullOrWhiteSpace(actionId))
        {
            Console.Error.WriteLine("usage: Xiansi.Confirm --action <actionId> [--pipe <name>] [--service-name <name>]");
            return 2;
        }

        try
        {
            var ownerSid = expectedOwnerSid ?? PipeOwnerVerifier.QueryServiceSid(serviceName);
            var client = new ConfirmClient(pipeName, ownerSid);
            return await client.RunInteractiveAsync(actionId, Console.In, Console.Out, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[Xiansi.Confirm] 错误：{ex.GetType().Name}: {ex.Message}");
            return 5;
        }
    }
}
