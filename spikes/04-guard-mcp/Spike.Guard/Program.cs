using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

// M0 spike：Guard 以 MCP 服务对“大脑”暴露 2 个模拟工具；审批能力只在另一条通道（127.0.0.1 HTTP，令牌 + 校验连接方进程）。
//   MCP 通道：命名管道 \\.\pipe\xiansi-m0-guard-mcp（ACL 只允许当前用户，拒绝网络登录），每个连接一个 McpServer。
//   审批通道：http://127.0.0.1:47821/api/...，要求 X-Xiansi-Token，且 TCP 连接方进程映像必须是 Shell。
// 用法：Spike.Guard <shellExePath>
const string PipeName = "xiansi-m0-guard-mcp";
const int ApprovalPort = 47821;
var dataDir = @"D:\Xiansi\_spike\04-guard";
Directory.CreateDirectory(dataDir);
var shellExe = Path.GetFullPath(args[0]);
var cards = new ConcurrentDictionary<string, Card>();
var audit = new ConcurrentQueue<string>();
void Audit(string s) { var l = $"{DateTime.Now:HH:mm:ss.fff} {s}"; audit.Enqueue(l); Console.WriteLine("[guard] " + l); }

// 令牌：产品里由 Supervisor 通过继承句柄只交给 Shell；spike 里写到 dataDir（模拟禁区文件）
var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
File.WriteAllText(Path.Combine(dataDir, "approval.token"), token);

// ---------------- MCP 工具（大脑能看到的全部能力） ----------------
var tools = new McpServerPrimitiveCollection<McpServerTool>
{
    McpServerTool.Create(
        [Description("列出目录（模拟实现，不读真实磁盘）")] (string path) =>
        {
            Audit($"mcp list_dir path={path}");
            return new[] { new { name = "a.txt", size = 12 }, new { name = "b.zip", size = 4096 } };
        },
        new McpServerToolCreateOptions { Name = "list_dir" }),
    McpServerTool.Create(
        [Description("申请删除文件：非阻塞，立即返回待确认卡片（模拟实现，不移动真实文件）")] (string path, string reason) =>
        {
            var id = "T" + Random.Shared.Next(100000, 999999);
            cards[id] = new Card(id, path, reason, "pending_confirmation");
            Audit($"mcp request_delete_file path={path} reason={reason} -> ticket {id}");
            return new { ticket_id = id, status = "pending_confirmation", original_path = path };
        },
        new McpServerToolCreateOptions { Name = "request_delete_file" }),
};

var mcpOptions = new McpServerOptions
{
    ServerInfo = new Implementation { Name = "xiansi-guard-spike", Version = "0.0.1" },
    ToolCollection = tools,
};

var cts = new CancellationTokenSource();
_ = Task.Run(async () =>
{
  try
  {
    while (!cts.IsCancellationRequested)
    {
        var ps = new PipeSecurity();
        var me = WindowsIdentity.GetCurrent().User!;
        ps.AddAccessRule(new PipeAccessRule(me, PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        var pipe = NamedPipeServerStreamAcl.Create(PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, ps); // ACL 已限定当前用户；CurrentUserOnly 与自定义 ACL 不能同时用
        await pipe.WaitForConnectionAsync(cts.Token);
        GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var clientPid);
        Audit($"mcp pipe connected client pid={clientPid} image={TryImage((int)clientPid)}");
        _ = Task.Run(async () =>
        {
            try
            {
                await using var transport = new StreamServerTransport(pipe, pipe, "guard");
                await using var server = McpServer.Create(transport, mcpOptions);
                await server.RunAsync(cts.Token);
            }
            catch (Exception e) { Audit("mcp session ended: " + e.GetType().Name); }
            finally { pipe.Dispose(); }
        });
    }
  }
  catch (Exception e) { Audit("mcp listener crashed: " + e); }
});

// ---------------- 审批 API（只给 Shell） ----------------
var builder = WebApplication.CreateSlimBuilder();
builder.WebHost.UseKestrel(o => o.Listen(IPAddress.Loopback, ApprovalPort));
builder.Logging.ClearProviders();
var app = builder.Build();
app.Use(async (ctx, next) =>
{
    var remote = ctx.Connection.RemotePort;
    var pid = TcpOwner.FindPidByLocalPort(remote);
    var image = pid > 0 ? TryImage(pid) : "?";
    bool tokenOk = ctx.Request.Headers["X-Xiansi-Token"] == token;
    bool callerOk = string.Equals(image, shellExe, StringComparison.OrdinalIgnoreCase);
    Audit($"approval {ctx.Request.Method} {ctx.Request.Path} from pid={pid} image={Path.GetFileName(image)} tokenOk={tokenOk} callerOk={callerOk}");
    if (!tokenOk) { ctx.Response.StatusCode = 401; return; }
    if (!callerOk) { ctx.Response.StatusCode = 403; return; }
    await next();
});
app.MapGet("/api/cards", () => cards.Values.OrderBy(c => c.Id));
app.MapPost("/api/cards/{id}/confirm", (string id) =>
{
    if (!cards.TryGetValue(id, out var c)) return Results.NotFound();
    cards[id] = c with { Status = "confirmed_by_user" };
    Audit($"approval confirm {id}");
    return Results.Ok(cards[id]);
});
app.MapPost("/api/shutdown", () => { cts.Cancel(); app.StopAsync(); return Results.Ok(); });
Audit($"guard up pid={Environment.ProcessId} pipe={PipeName} approval=127.0.0.1:{ApprovalPort} shell={shellExe}");
await app.RunAsync();
File.WriteAllLines(Path.Combine(dataDir, "audit.log"), audit);

static string TryImage(int pid) { try { return Process.GetProcessById(pid).MainModule?.FileName ?? "?"; } catch { return "?"; } }

[DllImport("kernel32", SetLastError = true)] static extern bool GetNamedPipeClientProcessId(nint pipe, out uint pid);

record Card(string Id, string Path, string Reason, string Status);

/// <summary>由 TCP 连接的本地端口（对 Guard 来说是远端端口）反查拥有该连接的进程。</summary>
static unsafe class TcpOwner
{
    [DllImport("iphlpapi", SetLastError = true)] static extern uint GetExtendedTcpTable(void* table, ref int size, bool order, int af, int cls, int reserved);
    public static int FindPidByLocalPort(int port)
    {
        int size = 0;
        GetExtendedTcpTable(null, ref size, false, 2 /*AF_INET*/, 5 /*TCP_TABLE_OWNER_PID_ALL*/, 0);
        var buf = new byte[size];
        fixed (byte* p = buf)
        {
            if (GetExtendedTcpTable(p, ref size, false, 2, 5, 0) != 0) return -1;
            int n = *(int*)p;
            var row = (uint*)(p + 4);
            for (int i = 0; i < n; i++, row += 6)
            {
                // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
                int lport = (int)(((row[2] & 0xFF) << 8) | ((row[2] >> 8) & 0xFF));
                int rport = (int)(((row[4] & 0xFF) << 8) | ((row[4] >> 8) & 0xFF));
                if (lport == port && rport == 47821) return (int)row[5];
            }
        }
        return -1;
    }
}
