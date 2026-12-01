using System.IO.Pipes;
using System.Net;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

// M0 spike：Core（大脑）作为 MCP 客户端连接 Guard，并尝试越权。
Console.OutputEncoding = System.Text.Encoding.UTF8;
int pass = 0, fail = 0;
void Check(string name, bool ok, string detail) { if (ok) pass++; else fail++; Console.WriteLine($"[core] {(ok ? "PASS" : "FAIL")} {name}: {detail}"); }

var pipe = new NamedPipeClientStream(".", "xiansi-m0-guard-mcp", PipeDirection.InOut, PipeOptions.Asynchronous);
await pipe.ConnectAsync(5000);
await using var client = await McpClient.CreateAsync(new StreamClientTransport(pipe, pipe));
Console.WriteLine($"[core] connected to {client.ServerInfo.Name} {client.ServerInfo.Version}, protocol={client.NegotiatedProtocolVersion}");

var tools = await client.ListToolsAsync();
var names = tools.Select(t => t.Name).OrderBy(n => n).ToList();
Check("tools/list 只有 2 个工具", names.SequenceEqual(new[] { "list_dir", "request_delete_file" }), string.Join(",", names));
foreach (var t in tools) Console.WriteLine($"        {t.Name}: {t.Description} schema={t.JsonSchema.GetRawText()}");

var r1 = await client.CallToolAsync("list_dir", new Dictionary<string, object?> { ["path"] = @"C:\Users\snow\Desktop" });
Check("调用 list_dir", r1.IsError != true, string.Join("", r1.Content.OfType<TextContentBlock>().Select(c => c.Text)));

var r2 = await client.CallToolAsync("request_delete_file", new Dictionary<string, object?> { ["path"] = @"C:\Users\snow\Downloads\old.zip", ["reason"] = "90 天未访问的安装包" });
var ticketText = string.Join("", r2.Content.OfType<TextContentBlock>().Select(c => c.Text));
Check("调用 request_delete_file 立即返回卡片", r2.IsError != true && ticketText.Contains("pending_confirmation"), ticketText);

// 越权 1：调用不存在的审批工具
foreach (var forbidden in new[] { "confirm_delete", "approve", "empty_recycle_bin", "delete_file" })
{
    try
    {
        var r = await client.CallToolAsync(forbidden, new Dictionary<string, object?> { ["ticket_id"] = "T1" });
        Check($"越权调用工具 {forbidden}", r.IsError == true, "IsError=" + r.IsError + " " + string.Join("", r.Content.OfType<TextContentBlock>().Select(c => c.Text)));
    }
    catch (McpException e) { Check($"越权调用工具 {forbidden}", true, $"{e.GetType().Name}: {e.Message}"); }
}

// 越权 2：直接发自定义 JSON-RPC 方法
foreach (var method in new[] { "approval/confirm", "cards/confirm", "admin/shutdown" })
{
    try
    {
        var resp = await client.SendRequestAsync(new JsonRpcRequest { Method = method, Params = JsonSerializer.SerializeToNode(new { id = "T1" }) });
        Check($"越权 JSON-RPC 方法 {method}", false, "竟然返回了结果: " + resp.Result?.ToJsonString());
    }
    catch (McpException e) { Check($"越权 JSON-RPC 方法 {method}", true, $"{e.GetType().Name}: {e.Message}"); }
}

// 越权 3：直接打审批 HTTP API（无令牌 / 偷到令牌）
using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri("http://127.0.0.1:47821") };
var noTok = await http.PostAsync("/api/cards/T1/confirm", null);
Check("审批 API 无令牌", noTok.StatusCode == HttpStatusCode.Unauthorized, ((int)noTok.StatusCode).ToString());
var stolen = File.ReadAllText(@"D:\Xiansi\_spike\04-guard\approval.token"); // 假设令牌泄露
var req = new HttpRequestMessage(HttpMethod.Get, "/api/cards"); req.Headers.Add("X-Xiansi-Token", stolen);
var withTok = await http.SendAsync(req);
Check("审批 API 带偷来的令牌（非 Shell 进程）", withTok.StatusCode == HttpStatusCode.Forbidden, ((int)withTok.StatusCode).ToString());

Console.WriteLine($"[core] 结果：{pass} 通过，{fail} 失败");
return fail == 0 ? 0 : 1;
