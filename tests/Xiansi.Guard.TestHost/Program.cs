using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Testing;

// 测试辅助进程。
//   connect-mcp <pipe> <token>        扮演「同用户的其他进程」或「MXC 容器里的进程」连接 MCP 管道
//   connect-approval <pipe> <token>   同上，连接审批管道
//   chaos <data> <config> <bin> <fault> <scenario> [args...]
//                                     扮演会在故障点被强杀的 Guard
// 输出一行 JSON 结果。不读写任何真实个人目录。
Console.OutputEncoding = Encoding.UTF8;
try
{
    return args[0] switch
    {
        "connect-mcp" => await ConnectMcp(args[1], args[2]),
        "connect-approval" => await ConnectApproval(args[1], args[2]),
        "chaos" => Chaos(args),
        "sleep" => Sleep(),
        _ => 2,
    };
}
catch (Exception e)
{
    Console.WriteLine(JsonSerializer.Serialize(new { stage = "exception", error = e.GetType().Name + ": " + e.Message }));
    return 1;
}

static async Task<int> ConnectMcp(string pipeName, string token)
{
    var r = new JsonObject { ["channel"] = "mcp" };
    using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
    try
    {
        await pipe.ConnectAsync(3000);
        r["connected"] = true;
    }
    catch (Exception e)
    {
        r["connected"] = false;
        r["error"] = e.GetType().Name + ": " + e.Message;
        Console.WriteLine(r.ToJsonString());
        return 0;
    }

    try
    {
        await pipe.WriteAsync(Handshake.Line(token));
        var init = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"intruder","version":"0"}}}""" + "\n";
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(init));
        await pipe.FlushAsync();
        using var cts = new CancellationTokenSource(3000);
        var buf = new byte[65536];
        var n = await pipe.ReadAsync(buf, cts.Token);
        r["response_bytes"] = n;
        r["got_response"] = n > 0;
    }
    catch (Exception e)
    {
        r["got_response"] = false;
        r["error"] = e.GetType().Name + ": " + e.Message;
    }

    Console.WriteLine(r.ToJsonString());
    return 0;
}

static async Task<int> ConnectApproval(string pipeName, string token)
{
    var r = new JsonObject { ["channel"] = "approval" };
    using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
    try
    {
        await pipe.ConnectAsync(3000);
        r["connected"] = true;
    }
    catch (Exception e)
    {
        r["connected"] = false;
        r["error"] = e.GetType().Name + ": " + e.Message;
        Console.WriteLine(r.ToJsonString());
        return 0;
    }

    try
    {
        await pipe.WriteAsync(Handshake.Line(token));
        using var cts = new CancellationTokenSource(3000);
        await ApprovalFraming.WriteAsync(pipe, new JsonObject { ["id"] = 1, ["method"] = "emergency.resume" }, cts.Token);
        var frame = await ApprovalFraming.ReadAsync(pipe, 1 << 20, cts.Token);
        r["got_response"] = frame != null;
    }
    catch (Exception e)
    {
        r["got_response"] = false;
        r["error"] = e.GetType().Name + ": " + e.Message;
    }

    Console.WriteLine(r.ToJsonString());
    return 0;
}

static int Sleep()
{
    // 扮演一个登记过的 Shell 进程：等标准输入关闭后退出
    Console.WriteLine("SLEEPING " + Environment.ProcessId);
    Console.Out.Flush();
    while (Console.ReadLine() != null)
    {
    }

    return 0;
}

static int Chaos(string[] a)
{
    var (data, config, bin, fault, scenario) = (a[1], a[2], a[3], a[4], a[5]);
    var faults = new HangAtFault(fault, () =>
    {
        Console.WriteLine("READY " + fault);
        Console.Out.Flush();
    });
    using var engine = GuardEngine.Start(
        new GuardSettings { DataDir = data, ConfigPath = config },
        new GuardServices { Fs = new Win32FileSystem(), RecycleBin = new DirectoryRecycleBin(bin), Faults = faults });
    var ctx = new CallerContext("test", "chaos", Environment.ProcessId);
    ToolOutcome o = scenario switch
    {
        "request-delete" => engine.CallTool("request_delete_file", Args(("path", a[6]), ("reason", "chaos")), ctx),
        "confirm" => engine.Approve("cards.confirm", Args(("card_id", a[6]))),
        "confirm-permanent" => engine.Approve("cards.confirm_permanent", Args(("card_id", a[6]), ("nonce", a[7]))),
        "reject" => engine.Approve("cards.reject", Args(("card_id", a[6]))),
        "free-delete" => engine.CallTool("request_delete_file", Args(("path", a[6]), ("reason", "chaos")), ctx),
        "move" => engine.CallTool("move", Args(("source", a[6]), ("destination", a[7])), ctx),
        "create" => engine.CallTool("create_new_file", Args(("path", a[6]), ("content", "chaos")), ctx),
        "write" => engine.CallTool("write_text", Args(("path", a[6]), ("content", "after"), ("mode", "overwrite")), ctx),
        _ => ToolOutcome.Denied("unknown_scenario"),
    };
    Console.WriteLine("DONE " + o.Body.ToJsonString());
    return 0;
}

static Dictionary<string, JsonElement> Args(params (string K, string V)[] kv) =>
    kv.ToDictionary(x => x.K, x => JsonSerializer.SerializeToElement(x.V));
