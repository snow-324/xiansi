using System.Diagnostics;
using System.Text;
using Spike.MxcProxy.Mxc;
using Spike.MxcProxy.Probe;
using Spike.MxcProxy.Runner;

// 用法：
//   Spike.MxcProxy                                    运行完整 M6-0 套件（模式 1 默认：RuntimeConfig.NetworkProxy + Ingress.Default=Allow + HostLoopback=Allow）
//   Spike.MxcProxy all [--upstream <url>|--no-upstream] [--peer-mode [peerName]]
//   Spike.MxcProxy probe-mxc [--peer-mode [peerName]] 仅运行 P0（反射检查 Microsoft.Mxc.Sdk 1.1.0 与 Probe）
//   Spike.MxcProxy selftest [--upstream <url>|--no-upstream]  仅在宿主回环运行 Guard 代理自测（P3–P10、P12）
//   Spike.MxcProxy --probe <subcmd> [args...]         容器内探针入口（由主程序自动调用）
Console.OutputEncoding = Encoding.UTF8;

if (args.Length > 0 && args[0] == "--probe")
{
    return await ContainerProbe.RunAsync(args.Skip(1).ToArray());
}

var mode = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal) ? args[0].ToLowerInvariant() : "all";
Uri? upstreamProxy = new("http://127.0.0.1:7897");
var loopbackMode = MxcProxyLoopbackMode.HostLoopbackAllow;
string? allowedProxyPeer = null;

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
    else if (args[i].Equals("--peer-mode", StringComparison.OrdinalIgnoreCase))
    {
        loopbackMode = MxcProxyLoopbackMode.AllowedProxyPeer;
        if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
        {
            allowedProxyPeer = args[++i];
        }
    }
    else if (args[i].StartsWith("--peer-mode=", StringComparison.OrdinalIgnoreCase))
    {
        loopbackMode = MxcProxyLoopbackMode.AllowedProxyPeer;
        var val = args[i]["--peer-mode=".Length..];
        if (!string.IsNullOrWhiteSpace(val)) allowedProxyPeer = val;
    }
    else if (args[i].Equals("--peer", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
    {
        loopbackMode = MxcProxyLoopbackMode.AllowedProxyPeer;
        allowedProxyPeer = args[++i];
    }
}

Console.WriteLine(loopbackMode == MxcProxyLoopbackMode.AllowedProxyPeer
    ? $"MXC 代理回环模式：模式 2 (--peer-mode, AllowedProxyPeer={allowedProxyPeer ?? MxcProxyConfigurator.DefaultAllowedProxyPeer}, Ingress.HostLoopback=Deny)"
    : "MXC 代理回环模式：模式 1 (默认, RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Allow)");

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
        uacSeen: uacSeen,
        loopbackMode: loopbackMode,
        allowedProxyPeer: allowedProxyPeer);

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
    Console.WriteLine("用法：Spike.MxcProxy [all|probe-mxc|selftest] [--upstream http://127.0.0.1:7897 | --no-upstream] [--peer-mode [peerName]]");
    return 2;
}
