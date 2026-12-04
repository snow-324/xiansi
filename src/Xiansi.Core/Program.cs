using Xiansi.Core.Host;

namespace Xiansi.Core;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        _ = Xiansi.Common.Processes.ProcessHardening.ApplyStartupBaseline(Xiansi.Common.Processes.ProcessHardeningProfile.BackgroundService);
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        var opts = CoreOptions.Parse(args);
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.Cancel();
        };
        using var host = new CoreHost(opts, Console.Out);
        return await host.RunAsync(Console.OpenStandardInput(), stop.Token).ConfigureAwait(false);
    }
}
