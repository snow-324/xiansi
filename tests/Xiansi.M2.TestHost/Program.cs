using System.IO.Pipes;
using System.Text;

// M2 测试辅助进程。不读写任何真实个人目录。
//   sleep                     打印 "SLEEPING <pid>"，等标准输入关闭后退出（扮演被登记 / 被强杀的受害进程）
//   exit <code>               立刻以指定退出码退出
//   impostor <pipe> <outfile> 扮演同用户的冒充者：建一个同名管道实例，等一个客户端连上，记录它写来的字节数（令牌有没有泄露）到 outfile
//   client <pipe> <mcp|approval> <token,token,…> <hold:0|1>
//                             扮演被 Supervisor 登记过的 Core / Shell：先打印 READY，等标准输入收到一行 go，
//                             然后依次用每个令牌连接并探测，打印 RESULT <序号> ACCEPTED|REJECTED；
//                             hold=1 且最后一个被接受时打印 HOLDING，并等到连接被 Guard 断开后打印 DROPPED
Console.OutputEncoding = Encoding.UTF8;
switch (args.Length > 0 ? args[0] : string.Empty)
{
    case "sleep":
        Console.WriteLine("SLEEPING " + Environment.ProcessId);
        Console.Out.Flush();
        while (Console.ReadLine() != null)
        {
        }

        return 0;
    case "exit":
        return int.Parse(args[1]);
    case "impostor":
        return await Impostor(args[1], args[2]);
    case "client":
        return await Client(args[1], args[2], args[3].Split(','), args[4] == "1");
    default:
        return 2;
}

static async Task<int> Impostor(string pipeName, string outFile)
{
    await using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
    Console.WriteLine("READY " + Environment.ProcessId);
    Console.Out.Flush();
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
    try
    {
        await server.WaitForConnectionAsync(cts.Token);
    }
    catch (IOException)
    {
        // 客户端连上后立刻断开了：照样往下记录（收到 0 字节）
    }

    var total = 0;
    var buf = new byte[4096];
    var data = new MemoryStream();
    using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
    try
    {
        while (true)
        {
            var n = await server.ReadAsync(buf, readCts.Token);
            if (n == 0)
            {
                break;
            }

            total += n;
            data.Write(buf, 0, n);
        }
    }
    catch (Exception ex) when (ex is OperationCanceledException or IOException or InvalidOperationException)
    {
        // 2 秒内没有更多数据，或者客户端已经断开
    }

    await File.WriteAllTextAsync(outFile, total + "\n" + Encoding.UTF8.GetString(data.ToArray()));
    return 0;
}


static async Task<int> Client(string pipeName, string kind, string[] tokens, bool hold)
{
    Console.WriteLine("READY " + Environment.ProcessId);
    Console.Out.Flush();
    Console.ReadLine(); // go
    for (var i = 0; i < tokens.Length; i++)
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync(5000);
            var ok = await Probe(pipe, kind, tokens[i]);
            Console.WriteLine($"RESULT {i} {(ok ? "ACCEPTED" : "REJECTED")}");
            Console.Out.Flush();
            if (ok && hold && i == tokens.Length - 1)
            {
                Console.WriteLine("HOLDING");
                Console.Out.Flush();
                var buf = new byte[4096];
                try
                {
                    while (await pipe.ReadAsync(buf) > 0)
                    {
                    }
                }
                catch (IOException)
                {
                    // 被断开
                }

                Console.WriteLine("DROPPED");
                Console.Out.Flush();
            }
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            Console.WriteLine($"RESULT {i} REJECTED");
        }
        finally
        {
            await pipe.DisposeAsync();
        }
    }

    return 0;
}


static async Task<bool> Probe(NamedPipeClientStream pipe, string kind, string token)
{
    try
    {
        await pipe.WriteAsync(Encoding.UTF8.GetBytes("XIANSI/1 " + token + "\n"));
        if (kind == "mcp")
        {
            const string init = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}""";
            await pipe.WriteAsync(Encoding.UTF8.GetBytes(init + "\n"));
        }
        else
        {
            var body = Encoding.UTF8.GetBytes("""{"id":1,"method":"status","params":{}}""");
            await pipe.WriteAsync(BitConverter.GetBytes(body.Length));
            await pipe.WriteAsync(body);
        }

        await pipe.FlushAsync();
        using var cts = new CancellationTokenSource(3000);
        var buf = new byte[4096];
        var n = await pipe.ReadAsync(buf, cts.Token);
        return n > 0;
    }
    catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
    {
        return false;
    }
}
