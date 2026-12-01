using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk.V1;

// 主机侧：在 MXC 进程容器里拉起浏览器工作进程，经 stdin/stdout 发命令、收结果。
// 用法：Spike.BrowserHost <ui:off|on> <io:stdin|script> [label]
Console.OutputEncoding = Encoding.UTF8;
const string Root = @"D:\Xiansi\_spike\03-browser";
const string Worker = Root + @"\worker\Spike.BrowserWorker.exe";
const string RunTmp = Root + @"\runtmp";
const string Results = @"D:\ai work\闲思\spikes\03-browser\results";
var ui = args[0] == "on";
var io = args[1];
var label = args.Length > 2 ? args[2] : $"ui-{args[0]}-{io}";
Directory.CreateDirectory(Results);
foreach (var d in new[] { RunTmp, RunTmp + @"\LocalAppData", RunTmp + @"\Temp", RunTmp + @"\AppData" }) Directory.CreateDirectory(d);

var uac = new List<string>();
var uacCts = new CancellationTokenSource();
var uacTask = Task.Run(async () => { while (!uacCts.IsCancellationRequested) { if (Process.GetProcessesByName("consent").Length > 0) lock (uac) uac.Add(DateTime.Now.ToString("HH:mm:ss.fff")); await Task.Delay(200); } });

var commands = new[]
{
    """{"id":10,"cmd":"goto","url":"chrome://version/"}""",
    """{"id":11,"cmd":"eval","js":"document.getElementById('command_line') ? document.getElementById('command_line').innerText : document.body.innerText.slice(0,3000)"}""",
    """{"id":1,"cmd":"goto","url":"https://example.com/"}""",
    """{"id":2,"cmd":"eval","js":"[document.title, navigator.userAgent, location.href]"}""",
    """{"id":3,"cmd":"screenshot"}""",
    """{"id":4,"cmd":"goto","url":"https://www.baidu.com/"}""",
    """{"id":5,"cmd":"screenshot"}""",
    """{"id":6,"cmd":"goto","url":"http://127.0.0.1:11434/"}""",
    """{"id":7,"cmd":"goto","url":"http://10.200.41.226:445/"}""",
    """{"id":8,"cmd":"quit"}""",
};

var deny = new List<NetworkRulePolicy> { new() { To = new List<NetworkPeerPolicy> {
    new("127.0.0.0/8"), new("10.0.0.0/8"), new("172.16.0.0/12"), new("192.168.0.0/16"), new("169.254.0.0/16"),
    new("100.64.0.0/10"), new("0.0.0.0/8"), new("::1/128"), new("fc00::/7"), new("fe80::/10") } } };

var cmdLine = $"\"{Worker}\"" + (io == "script" ? " --script " + Convert.ToBase64String(Encoding.UTF8.GetBytes("[" + string.Join(",", commands) + "]")) : "");
var req = new ContainerRequest(cmdLine)
{
    Containment = new Containment.ProcessContainer
    {
        Ui = new ProcessContainerUiPolicy { Isolation = ProcessContainerUiIsolation.Container, DesktopSystemControl = false, SystemSettings = ProcessContainerSystemSettings.None, Ime = false },
        // Node 的 realpath 会对每一级祖先目录做 lstat；只给“可查询/枚举、不能读内容”的权限
        Filesystem = new ProcessContainerFilesystemPolicy { EnumeratePaths = { @"D:\", @"D:\Xiansi", @"D:\Xiansi\_spike", Root, @"D:\Xiansi\_toolchain" } },
    },
    Filesystem = new FilesystemPolicy
    {
        ReadwritePaths = { RunTmp },
        ReadonlyPaths = { Root + @"\worker", @"D:\Xiansi\_toolchain\dotnet", @"D:\Xiansi\_toolchain\ms-playwright" },
    },
    Network = new NetworkPolicy
    {
        Egress = new NetworkEgressPolicy { Default = NetworkAction.Allow, Deny = deny },
        Ingress = new NetworkIngressPolicy { Default = NetworkAction.Deny, HostLoopback = NetworkAction.Deny },
    },
    Ui = new UiPolicy { Disable = !ui, Clipboard = ClipboardPolicy.None, AllowInputInjection = false },
    Environment = new()
    {
        ["SYSTEMROOT"] = @"C:\Windows", ["WINDIR"] = @"C:\Windows", ["PATH"] = @"C:\Windows\System32;C:\Windows",
        ["LOCALAPPDATA"] = RunTmp + @"\LocalAppData", ["APPDATA"] = RunTmp + @"\AppData",
        ["TEMP"] = RunTmp + @"\Temp", ["TMP"] = RunTmp + @"\Temp", ["USERPROFILE"] = RunTmp,
        ["DOTNET_ROOT"] = @"D:\Xiansi\_toolchain\dotnet", ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1",
        ["PLAYWRIGHT_BROWSERS_PATH"] = @"D:\Xiansi\_toolchain\ms-playwright",
        ["XIANSI_BROWSER_ARGS"] = Environment.GetEnvironmentVariable("XIANSI_BROWSER_ARGS") ?? "",
    },
    InheritDefaultEnvironment = false,
    WorkingDirectory = RunTmp,
    TimeoutMs = 120_000,
};

var log = new StringBuilder();
var sw = Stopwatch.StartNew();
void L(string s) { var line = $"[{sw.ElapsedMilliseconds,6}] {s}"; Console.WriteLine(line); log.AppendLine(line); }
L($"label={label} ui={(ui ? "enabled" : "disabled")} io={io}");
try
{
    using var p = await MxcContainer.SpawnAsync(req);
    L($"spawned pid={p.Id} stdin={(p.StandardInput != null ? (p.StandardInput.CanWrite ? "writable" : "not-writable") : "null")} warnings=[{string.Join(";", p.Warnings)}]");
    var errTask = p.StandardError is { } se ? new StreamReader(se).ReadToEndAsync() : Task.FromResult("");
    var reader = new StreamReader(p.StandardOutput!, Encoding.UTF8);
    StreamWriter? writer = null;
    if (io == "stdin" && p.StandardInput is { CanWrite: true } si) writer = new StreamWriter(si, new UTF8Encoding(false)) { AutoFlush = true };
    else if (io == "stdin") L("stdin 不可写，stdin 模式无法发命令");

    int next = 0;
    string? line;
    while ((line = await reader.ReadLineAsync()) != null)
    {
        JsonObject? o = null;
        try { o = JsonNode.Parse(line)?.AsObject(); } catch { L("非 JSON 输出: " + line); continue; }
        if (o == null) continue;
        if (o["png_b64"] is { } b64)
        {
            var png = Convert.FromBase64String(b64.GetValue<string>());
            var f = Path.Combine(Results, $"{label}-shot-{o["id"]}.png");
            File.WriteAllBytes(f, png);
            o.Remove("png_b64");
            o["saved"] = f;
            o["pngHeaderOk"] = png.Length > 8 && png[1] == 'P' && png[2] == 'N' && png[3] == 'G';
        }
        L("← " + o.ToJsonString());
        if (o["event"]?.GetValue<string>() == "fatal") break;
        // 收到 browser-launched 或上一条命令的结果后，发送下一条（stdin 模式）
        bool readyForNext = o["event"]?.GetValue<string>() == "browser-launched" || o["id"] != null;
        if (writer != null && readyForNext && next < commands.Length)
        {
            L("→ " + commands[next]);
            await writer.WriteLineAsync(commands[next++]);
        }
    }
    var wr = await p.WaitAsync();
    L($"exit={wr.ExitCode} stderr={(await errTask).Trim().Replace("\n", " | ")}");
}
catch (MxcException e) { L($"MxcException Code={e.Code} Native={e.NativeCode} Op={e.Operation} Msg={e.Message} Remediation={e.Remediation}"); }
catch (Exception e) { L("ERR " + e); }
uacCts.Cancel(); await uacTask;
L(uac.Count == 0 ? "UAC: 未出现 consent.exe" : "UAC: 出现了 " + string.Join(",", uac));
File.WriteAllText(Path.Combine(Results, $"{label}.log"), log.ToString());
