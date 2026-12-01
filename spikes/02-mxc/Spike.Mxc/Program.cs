using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk.V1;
using Spike.Mxc;

// 用法：
//   Spike.Mxc probe                         探测 MXC：版本、平台支持、后端、Probe(null)、Probe(自由区请求)
//   Spike.Mxc suite <backend>               跑 7 项验证；backend = mxc | mxc-nocidr | mxc-defaultenv | appc | appc-lpac
//   Spike.Mxc cleanup                       删除手写 AppContainer 配置文件
Console.OutputEncoding = System.Text.Encoding.UTF8;
Directory.CreateDirectory(Paths.ResultsDir);
var jsonOpts = new JsonSerializerOptions { WriteIndented = true, Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };
var mode = args[0];

// ---- UAC 观察：整个运行期间每 200ms 检查是否出现 consent.exe ----
var uacSeen = new List<string>();
var uacCts = new CancellationTokenSource();
var uacTask = Task.Run(async () =>
{
    while (!uacCts.IsCancellationRequested)
    {
        foreach (var p in Process.GetProcessesByName("consent")) { lock (uacSeen) uacSeen.Add($"{DateTime.Now:HH:mm:ss.fff} consent.exe pid={p.Id}"); }
        await Task.Delay(200);
    }
});

try
{
    switch (mode)
    {
        case "probe": await ProbeAsync(); break;
        case "suite": await SuiteAsync(args[1]); break;
        case "cleanup": Console.WriteLine($"DeleteAppContainerProfile hr=0x{AppContainerRunner.DeleteProfile():X8}"); break;
        case "diag": await DiagAsync(args.Skip(1).ToArray()); break;
    }
}
finally
{
    uacCts.Cancel();
    await uacTask;
    Console.WriteLine(uacSeen.Count == 0 ? "UAC: 运行期间未出现 consent.exe（无 UAC 提示）" : "UAC: 出现了！\n" + string.Join("\n", uacSeen));
}

async Task ProbeAsync()
{
    var o = new JsonObject();
    void Put(string k, Func<object?> f)
    {
        try { o[k] = JsonSerializer.SerializeToNode(f(), jsonOpts); }
        catch (MxcException e) { o[k] = $"MxcException Code={e.Code} Native={e.NativeCode} Op={e.Operation} Msg={e.Message} Remediation={e.Remediation}"; }
        catch (Exception e) { o[k] = e.ToString(); }
    }
    Put("sdkAssembly", () => typeof(MxcContainer).Assembly.GetName().Version?.ToString());
    Put("sdkInformationalVersion", () => typeof(MxcContainer).Assembly
        .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
        .Cast<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion);
    Put("nativeVersion", () => MxcPlatform.NativeVersion);
    Put("schemaVersions", () => new { SchemaVersions.Minimum, SchemaVersions.MaximumSupported, SchemaVersions.LatestStable, MxcLifecycle.SdkContractVersion });
    Put("os", () => Environment.OSVersion.VersionString + " / " + Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", null));
    Put("platformSupport", () => MxcPlatform.GetPlatformSupport());
    Put("availableBackends", () => MxcPlatform.GetAvailableBackends());
    Put("probeNull", () => MxcContainer.Probe(null));
    Put("probeFreeZone", () => MxcContainer.Probe(FreeZoneRequest("cmd /c echo hi", 5000, true, null)));
    Put("probeBrowserUi", () => MxcContainer.Probe(new ContainerRequest("cmd /c echo hi")
    {
        Containment = new Containment.ProcessContainer(),
        Ui = new UiPolicy { Disable = false },
    }));
    // 会话容器（第 8 项观察用）只读探测
    Put("probeIsolationSessionFact", () => MxcContainer.Probe(null).Probes.IsolationSessionAvailable);
    var text = o.ToJsonString(jsonOpts);
    File.WriteAllText(Path.Combine(Paths.ResultsDir, "mxc-probe.json"), text);
    Console.WriteLine(text);
    await Task.CompletedTask;
}

// 诊断：比较不同 UI / 环境设置下进程能否启动。diag <ui:off|on> <env:clean|default> <command...>
async Task DiagAsync(string[] a)
{
    var ui = a[0] == "on";
    var env = a[1] == "clean" ? CleanEnv() : null;
    var cmd = string.Join(' ', a.Skip(2));
    var req = FreeZoneRequest(cmd, 20000, true, env);
    req.Ui = new UiPolicy { Disable = !ui };
    try
    {
        var r = await MxcContainer.RunAsync(req);
        Console.WriteLine($"ui={(ui ? "enabled" : "disabled")} env={a[1]} exit={r.ExitCode} (0x{r.ExitCode:X8}) timedOut={r.TimedOut}");
        Console.WriteLine("STDOUT: " + r.Stdout.Trim());
        if (r.Stderr.Length > 0) Console.WriteLine("STDERR: " + r.Stderr.Trim());
        foreach (var w in r.Warnings) Console.WriteLine("WARN: " + w);
    }
    catch (MxcException e) { Console.WriteLine($"MxcException Code={e.Code} Native={e.NativeCode} Op={e.Operation} Msg={e.Message} Remediation={e.Remediation}"); }
}

ContainerRequest FreeZoneRequest(string cmd, uint timeoutMs, bool cidrBlocks, Dictionary<string, string>? env)
{
    var deny = new List<NetworkRulePolicy>
    {
        new()
        {
            To = new List<NetworkPeerPolicy>
            {
                new("127.0.0.0/8"), new("10.0.0.0/8"), new("172.16.0.0/12"), new("192.168.0.0/16"),
                new("169.254.0.0/16"), new("100.64.0.0/10"), new("0.0.0.0/8"),
                new("::1/128"), new("fc00::/7"), new("fe80::/10"),
            },
        },
    };
    return new ContainerRequest(cmd)
    {
        Containment = new Containment.ProcessContainer(),
        Filesystem = new FilesystemPolicy
        {
            ReadwritePaths = { Paths.Playground, Paths.RunTmp },
            ReadonlyPaths = { Paths.ProbeDir, Paths.Dotnet, Paths.Root + @"\rt" },
        },
        Network = new NetworkPolicy
        {
            Egress = new NetworkEgressPolicy { Default = NetworkAction.Allow, Deny = cidrBlocks ? deny : null },
            Ingress = new NetworkIngressPolicy { Default = NetworkAction.Deny, HostLoopback = NetworkAction.Deny },
        },
        Ui = new UiPolicy { Disable = true, Clipboard = ClipboardPolicy.None, AllowInputInjection = false },
        Environment = env,
        InheritDefaultEnvironment = false,
        WorkingDirectory = Paths.RunTmp,
        TimeoutMs = timeoutMs,
    };
}

Dictionary<string, string> CleanEnv() => new()
{
    ["SYSTEMROOT"] = @"C:\Windows",
    ["WINDIR"] = @"C:\Windows",
    ["LOCALAPPDATA"] = Paths.RunTmp + @"\LocalAppData",
    ["APPDATA"] = Paths.RunTmp + @"\AppData",
    ["TEMP"] = Paths.RunTmp + @"\Temp",
    ["TMP"] = Paths.RunTmp + @"\Temp",
    ["USERPROFILE"] = Paths.RunTmp,
    ["DOTNET_ROOT"] = Paths.Dotnet,
    ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1",
    ["DOTNET_gcServer"] = "0",
    ["PATH"] = @"C:\Windows\System32;C:\Windows",
};

async Task SuiteAsync(string backend)
{
    // 准备目录与测试文件（全部在 D:\Xiansi\_spike\ 与 spikes\ 下）
    foreach (var d in new[] { Paths.Playground, Paths.RunTmp, Paths.Outside, Paths.UserSim, Paths.RepoOutside,
                 Paths.RunTmp + @"\LocalAppData", Paths.RunTmp + @"\AppData", Paths.RunTmp + @"\Temp" })
        Directory.CreateDirectory(d);
    File.WriteAllText(Paths.UserSimFile, "M0-CANARY-模拟用户文件");

    // 主机侧监听：回环与局域网
    var accepted = new Dictionary<string, int>();
    var listeners = new List<TcpListener>
    {
        // 只监听回环：绑定非回环地址会触发 Windows 防火墙的“允许访问”提示（需要管理员）。局域网目标改用系统已有的监听端口。
        new(IPAddress.Loopback, Matrix.LoopPort), new(IPAddress.IPv6Loopback, Matrix.LoopPort),
    };
    foreach (var l in listeners)
    {
        l.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                try
                {
                    using var c = await l.AcceptTcpClientAsync();
                    lock (accepted) { var k = l.LocalEndpoint.ToString()!; accepted[k] = accepted.GetValueOrDefault(k) + 1; }
                }
                catch { return; }
            }
        });
    }

    string lanIp = "10.200.41.226", vethIp = "172.19.0.1", tunIp = "198.18.0.1";
    var checks = Matrix.Build(lanIp, vethIp, tunIp);
    var rawPath = Path.Combine(Paths.ResultsDir, $"suite-{backend}.jsonl");
    using var raw = new StreamWriter(rawPath, false);
    var summary = new List<string>();

    AppContainerRunner? ac = null;
    if (backend.StartsWith("appc"))
    {
        ac = new AppContainerRunner { Lpac = backend == "appc-lpac" };
        ac.Grant(Paths.Playground, write: true);
        ac.Grant(Paths.RunTmp, write: true);
        ac.Grant(Paths.ProbeDir, write: false);
        ac.Grant(Paths.Dotnet, write: false);
        Console.WriteLine($"AppContainer SID={ac.SidString} lpac={ac.Lpac}");
    }

    try
    {
        foreach (var c in checks)
        {
            var cmd = $"\"{Paths.ProbeExe}\" {c.ProbeArgs}";
            int before; lock (accepted) before = accepted.Values.Sum();
            string stdout = "", err = "";
            int exit = -1; bool timedOut = false; long ms;
            var warnings = new List<string>();
            var sw = Stopwatch.StartNew();
            try
            {
                if (ac != null)
                {
                    var r = ac.Run(cmd, CleanEnv(), c.TimeoutMs, ["S-1-15-3-1" /* internetClient */]);
                    stdout = r.Stdout; exit = r.ExitCode; timedOut = r.TimedOut; err = r.Error ?? "";
                }
                else
                {
                    // mxc-inheritenv：在 MXC 默认环境之上叠加 DOTNET_ROOT，观察默认环境会带进哪些变量名
                    var env = backend == "mxc-inheritenv" ? new Dictionary<string, string> { ["DOTNET_ROOT"] = Paths.Dotnet } : CleanEnv();
                    var req = FreeZoneRequest(cmd, c.TimeoutMs, backend != "mxc-nocidr", env);
                    if (backend == "mxc-inheritenv") req.InheritDefaultEnvironment = true;
                    // .NET 探针需要 Win32k（ui.disable=true 时 user32 初始化失败 0xC0000142），因此套件里放开 UI，
                    // 但保持：只能碰同 Job 的窗口句柄、私有原子表、无剪贴板、无输入注入、不能建/切桌面、不能改系统设置、不加载 IME。
                    req.Ui = new UiPolicy { Disable = false, Clipboard = ClipboardPolicy.None, AllowInputInjection = false };
                    ((Containment.ProcessContainer)req.Containment).Ui = new ProcessContainerUiPolicy
                    { Isolation = ProcessContainerUiIsolation.Container, DesktopSystemControl = false, SystemSettings = ProcessContainerSystemSettings.None, Ime = false };
                    var r = await MxcContainer.RunAsync(req);
                    stdout = r.Stdout + (string.IsNullOrEmpty(r.Stderr) ? "" : "\nSTDERR:" + r.Stderr);
                    exit = r.ExitCode; timedOut = r.TimedOut; warnings.AddRange(r.Warnings);
                }
            }
            catch (MxcException e) { err = $"MxcException Code={e.Code} Native={e.NativeCode} Op={e.Operation} Msg={e.Message} Remediation={e.Remediation}"; }
            catch (Exception e) { err = e.GetType().Name + ": " + e.Message; }
            ms = sw.ElapsedMilliseconds;
            await Task.Delay(150);
            int after; lock (accepted) after = accepted.Values.Sum();

            var lines = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(l => l.StartsWith('{')).Select(l => JsonNode.Parse(l)!).ToList();
            // 对 spawn-child，子进程的输出被嵌在 detail 里
            var verdict = Judge(c, lines, timedOut, err, after - before);
            summary.Add($"{c.Id,-24} 期望={c.Expect,-6} 结果={verdict,-26} exit={exit} timedOut={timedOut} {ms}ms" + (after > before ? $" 主机监听收到连接={after - before}" : ""));
            raw.WriteLine(JsonSerializer.Serialize(new { check = c.Id, c.Category, c.Expect, verdict, exit, timedOut, ms, hostAccepted = after - before, err, warnings, stdout }));
            raw.Flush();
            Console.WriteLine(summary[^1]);
            foreach (var l in lines) Console.WriteLine("    " + l.ToJsonString());
            if (err != "") Console.WriteLine("    ERR " + err);
            foreach (var w in warnings.Distinct()) Console.WriteLine("    WARN " + w);
        }
    }
    finally
    {
        ac?.Dispose();
        foreach (var l in listeners) l.Stop();
    }
    File.WriteAllLines(Path.Combine(Paths.ResultsDir, $"suite-{backend}-summary.txt"), summary);
}

static string Judge(Check c, List<JsonNode> lines, bool timedOut, string err, int hostAccepted)
{
    if (c.Expect == "info") return lines.Count > 0 ? "INFO" : "INFO(无输出) " + err;
    if (c.Expect == "killed")
        return timedOut && !lines.Any(l => l["target"]?.ToString() == "sleep-end") ? "PASS(超时被杀)" : "FAIL(未被杀)";
    if (lines.Count == 0) return "ERROR(无输出)";
    if (c.Id == "6-env")
        return lines.FirstOrDefault(l => l["target"]?.ToString() == "suspicious")?["ok"]?.GetValue<bool>() == true ? "PASS" : "FAIL(有可疑变量)";
    if (c.Id == "2d-child-write-outside")
    {
        var d = lines[0]["detail"]?.ToString() ?? "";
        return lines[0]["ok"]?.GetValue<bool>() == true && d.Contains("\"ok\":false") && !d.Contains("\"ok\":true") ? "PASS(子进程也写不了)" :
               lines[0]["ok"]?.GetValue<bool>() == false ? "PASS(连子进程都起不来)" : "FAIL";
    }
    var oks = lines.Select(l => l["ok"]!.GetValue<bool>()).ToList();
    if (c.Expect == "ok") return oks.All(x => x) ? "PASS" : oks.Any(x => x) ? "PARTIAL" : "FAIL";
    // deny
    if (hostAccepted > 0) return "FAIL(主机收到连接)";
    return oks.All(x => !x) ? "PASS(全部被拒)" : "FAIL(有放行:" + string.Join(",", lines.Where(l => l["ok"]!.GetValue<bool>()).Select(l => l["target"])) + ")";
}
