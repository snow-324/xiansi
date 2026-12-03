using System.Diagnostics;
using System.Text;
using Spike.MxcProxy.Probe;
using Spike.MxcProxy.Runner;

// 用法：
//   Spike.MxcProxy                                    运行完整 M6-0 套件（P0–P10、P12，默认上游 http://127.0.0.1:7897）
//   Spike.MxcProxy all [--upstream <url>|--no-upstream]
//   Spike.MxcProxy probe-mxc                          仅运行 P0（反射检查 Microsoft.Mxc.Sdk 1.1.0 与 Probe）
//   Spike.MxcProxy selftest [--upstream <url>|--no-upstream]  仅在宿主回环运行 Guard 代理自测（P3–P10、P12）
//   Spike.MxcProxy --probe <subcmd> [args...]         容器内探针入口（由主程序自动调用）
Console.OutputEncoding = Encoding.UTF8;

if (args.Length > 0 && args[0] == "--probe")
{
    return await ContainerProbe.RunAsync(args.Skip(1).ToArray());
}

var mode = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal) ? args[0].ToLowerInvariant() : "all";
Uri? upstreamProxy = new("http://127.0.0.1:7897");

for (int i = 0; i < args.Length; i++)
{
    if (args[i].Equals("--no-upstream", StringComparison.OrdinalIgnoreCase))
    {
        upstreamProxy = null;
    }
    else if (args[i].Equals("--upstream", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
    {
        upstreamProxy = new Uri(args[++i]);
    }
}

// ---- UAC 观察：沿用 spikes/02-mxc，整个运行期间每 200ms 检查是否出现 consent.exe ----
var uacSeen = new List<string>();
using var uacCts = new CancellationTokenSource();
var uacTask = Task.Run(async () =>
{
    while (!uacCts.IsCancellationRequested)
    {
        try
        {
            foreach (var p in Process.GetProcessesByName("consent"))
            {
                lock (uacSeen) uacSeen.Add($"{DateTime.Now:HH:mm:ss.fff} consent.exe pid={p.Id}");
            }
        }
        catch { }

        try { await Task.Delay(200, uacCts.Token); }
        catch (OperationCanceledException) { break; }
    }
});

try
{
    var suite = new VerificationSuite(
        upstreamProxy,
        selftestOnly: mode == "selftest",
        uacSeen: uacSeen);

    return mode switch
    {
        "probe-mxc" => await suite.RunAllAsync(probeMxcOnly: true),
        "selftest" => await suite.RunAllAsync(probeMxcOnly: false),
        "all" => await suite.RunAllAsync(probeMxcOnly: false),
        _ => PrintUsage(),
    };
}
finally
{
    uacCts.Cancel();
    await uacTask;
    Console.WriteLine(uacSeen.Count == 0
        ? "UAC: 运行期间未出现 consent.exe（零 UAC 提示）"
        : "UAC: 检测到 consent.exe！\n" + string.Join("\n", uacSeen));
}

static int PrintUsage()
{
    Console.WriteLine("用法：Spike.MxcProxy [all|probe-mxc|selftest] [--upstream http://127.0.0.1:7897 | --no-upstream]");
    return 2;
}
