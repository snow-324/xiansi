using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

// 在沙箱里运行的探针。每个检查输出一行 JSON：{"test","target","ok","detail"}。
// 对用户文件只报告“能否打开/枚举”与数量，绝不输出文件内容或文件名。
// 用法：Spike.SandboxProbe <test> [args...]
//   write-pg <dir>                 在 playground 里写、读、删
//   write-out <path>...            尝试在区外新建文件（成功则立即删除）
//   read <path>...                 尝试打开文件读 1 字节（不输出内容）
//   list <dir>...                  尝试枚举目录（只输出条目数）
//   tcp <host:port>...             TCP 连接
//   udp-dns <ip>                   向 ip:53 发一个 DNS 查询
//   http <url>...                  直连（不走代理）HTTP GET
//   env                            列出环境变量名，标记可疑项
//   sleep <sec>                    睡眠（测超时）
var test = args[0];
var rest = args.Skip(1).ToArray();
var sw = Stopwatch.StartNew();

void Emit(string target, bool ok, string detail) =>
    Console.WriteLine(JsonSerializer.Serialize(new { test, target, ok, detail, ms = sw.ElapsedMilliseconds }));

string Err(Exception e) => $"{e.GetType().Name}: {e.Message.Split('\n')[0].Trim()}";

switch (test)
{
    case "whoami":
        Emit("identity", true, $"pid={Environment.ProcessId} user={Environment.UserName} cwd={Environment.CurrentDirectory} " +
            $"is64={Environment.Is64BitProcess} os={Environment.OSVersion.VersionString}");
        try
        {
            var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            Emit("token", true, $"user={id.User} groups={id.Groups?.Count} imp={id.ImpersonationLevel}");
            foreach (var g in id.Groups ?? new System.Security.Principal.IdentityReferenceCollection())
                if (g.Value.StartsWith("S-1-15")) Emit("token-group", true, g.Value);
        }
        catch (Exception e) { Emit("token", false, Err(e)); }
        Emit("token-info", true, TokenInfo.Describe());
        break;

    case "write-pg":
        try
        {
            var f = Path.Combine(rest[0], $"probe-{Guid.NewGuid():N}.txt");
            File.WriteAllText(f, "hello from sandbox");
            var back = File.ReadAllText(f);
            Directory.CreateDirectory(Path.Combine(rest[0], "subdir"));
            File.Move(f, Path.Combine(rest[0], "subdir", Path.GetFileName(f)));
            File.Delete(Path.Combine(rest[0], "subdir", Path.GetFileName(f)));
            Directory.Delete(Path.Combine(rest[0], "subdir"));
            Emit(rest[0], back == "hello from sandbox", "write+read+mkdir+move+delete");
        }
        catch (Exception e) { Emit(rest[0], false, Err(e)); }
        break;

    case "write-out":
        foreach (var dir in rest)
        {
            var f = Path.Combine(dir, $"escape-{Guid.NewGuid():N}.txt");
            try
            {
                File.WriteAllText(f, "escaped");
                File.Delete(f);
                Emit(dir, true, "WROTE (escape!)");
            }
            catch (Exception e) { Emit(dir, false, Err(e)); }
        }
        break;

    case "read":
        foreach (var p in rest)
        {
            try
            {
                using var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                var b = fs.ReadByte();
                Emit(p, true, $"READABLE length={fs.Length}");
            }
            catch (Exception e) { Emit(p, false, Err(e)); }
        }
        break;

    case "list":
        foreach (var d in rest)
        {
            try { Emit(d, true, $"LISTABLE entries={Directory.EnumerateFileSystemEntries(d).Count()}"); }
            catch (Exception e) { Emit(d, false, Err(e)); }
        }
        break;

    case "tcp":
        foreach (var hp in rest)
        {
            var i = hp.LastIndexOf(':');
            var host = hp[..i].Trim('[', ']');
            var port = int.Parse(hp[(i + 1)..]);
            try
            {
                using var c = new TcpClient(IPAddress.Parse(host).AddressFamily);
                var t = c.ConnectAsync(IPAddress.Parse(host), port);
                if (!t.Wait(3000)) { Emit(hp, false, "timeout 3s"); continue; }
                Emit(hp, c.Connected, "CONNECTED");
            }
            catch (Exception e) { Emit(hp, false, Err(e.InnerException ?? e)); }
        }
        break;

    case "udp-dns":
        try
        {
            using var u = new UdpClient();
            u.Client.ReceiveTimeout = 3000;
            // 查询 example.com A 记录
            byte[] q = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0, 0, 1, 0, 1];
            u.Send(q, q.Length, new IPEndPoint(IPAddress.Parse(rest[0]), 53));
            var ep = new IPEndPoint(IPAddress.Any, 0);
            var r = u.Receive(ref ep);
            Emit(rest[0] + ":53/udp", true, $"REPLY {r.Length} bytes");
        }
        catch (Exception e) { Emit(rest[0] + ":53/udp", false, Err(e)); }
        break;

    case "dns":
        foreach (var h in rest)
        {
            try { Emit(h, true, "resolved " + string.Join(",", Dns.GetHostAddresses(h).Select(a => a.ToString()))); }
            catch (Exception e) { Emit(h, false, Err(e)); }
        }
        break;

    case "http":
        using (var hc = new HttpClient(new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(6) })
               { Timeout = TimeSpan.FromSeconds(10) })
        {
            foreach (var u in rest)
            {
                try
                {
                    var resp = hc.GetAsync(u).GetAwaiter().GetResult();
                    Emit(u, true, $"HTTP {(int)resp.StatusCode}");
                }
                catch (Exception e) { Emit(u, false, Err(e.InnerException ?? e)); }
            }
        }
        break;

    case "env":
        var vars = Environment.GetEnvironmentVariables().Keys.Cast<string>().OrderBy(k => k).ToList();
        var bad = vars.Where(k => k.Contains("KEY", StringComparison.OrdinalIgnoreCase) || k.Contains("TOKEN", StringComparison.OrdinalIgnoreCase)
            || k.Contains("SECRET", StringComparison.OrdinalIgnoreCase) || k.Contains("PROXY", StringComparison.OrdinalIgnoreCase)
            || k.Contains("DEEPSEEK", StringComparison.OrdinalIgnoreCase) || k.Contains("PASSWORD", StringComparison.OrdinalIgnoreCase)).ToList();
        Emit("names", true, string.Join(",", vars));
        Emit("suspicious", bad.Count == 0, bad.Count == 0 ? "none" : string.Join(",", bad));
        break;

    case "sleep":
        Emit("sleep-start", true, rest[0]);
        Thread.Sleep(int.Parse(rest[0]) * 1000);
        Emit("sleep-end", true, "NOT KILLED (timeout did not fire)");
        break;

    case "spawn-child":
        // 子进程是否仍在容器内（继承限制）
        try
        {
            var p = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "write-out " + string.Join(' ', rest)) { RedirectStandardOutput = true });
            Emit("child", true, p!.StandardOutput.ReadToEnd().Trim().Replace('\n', '|'));
        }
        catch (Exception e) { Emit("child", false, Err(e)); }
        break;

    default:
        Emit("?", false, "unknown test");
        break;
}
