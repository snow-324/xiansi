using System.Buffers.Binary;
using System.Text;
using System.Text.Json.Nodes;
using Windows.Win32;
using Windows.Win32.System.LibraryLoader;
using Xiansi.Common.Pipes;

namespace Xiansi.Agent;

/// <summary>
/// 用户会话执行器进程（Session 1，M7-3）：
/// 仅在通过 <see cref="PipeOwnerVerifier"/> 核验管道 Owner SID 后接收来自 Guard 的已放行命令执行与回收站指令。
/// </summary>
internal static class Program
{
    public const string DefaultPipeName = "xiansi.guard.agent";
    public const string DefaultServiceName = "XiansiGuard";
    private const int MaxFrame = 2 * 1024 * 1024;

    public static async Task<int> Main(string[] args)
    {
        _ = Xiansi.Common.Processes.ProcessHardening.ApplyStartupBaseline(Xiansi.Common.Processes.ProcessHardeningProfile.BackgroundService);
        Console.OutputEncoding = new UTF8Encoding(false);
        if (OperatingSystem.IsWindowsVersionAtLeast(8))
        {
            PInvoke.SetDefaultDllDirectories(
                LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        }

        var pipeName = DefaultPipeName;
        var serviceName = DefaultServiceName;
        string? expectedOwnerSid = null;
        int? expectedServerPid = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--pipe" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--service-name" when i + 1 < args.Length:
                    serviceName = args[++i];
                    break;
                case "--expected-owner-sid" when i + 1 < args.Length:
                    expectedOwnerSid = args[++i];
                    break;
                case "--expected-server-pid" when i + 1 < args.Length && int.TryParse(args[i + 1], out var pid):
                    expectedServerPid = pid;
                    i++;
                    break;
            }
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        try
        {
            var ownerSid = expectedOwnerSid ?? PipeOwnerVerifier.QueryServiceSid(serviceName);
            await RunPipeClientLoopAsync(pipeName, ownerSid, expectedServerPid, cts.Token).ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[Xiansi.Agent] {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }

    internal static async Task RunPipeClientLoopAsync(string pipeName, string? expectedOwnerSid, int? expectedServerPid, CancellationToken ct)
    {
        var runner = new AgentCommandRunner();
        await using var pipe = await PipeOwnerVerifier.ConnectVerifiedStreamAsync(
            pipeName,
            expectedOwnerSid,
            expectedServerPid,
            TimeSpan.FromSeconds(10),
            ct).ConfigureAwait(false);

        while (!ct.IsCancellationRequested)
        {
            var frame = await ReadFrameAsync(pipe, ct).ConfigureAwait(false);
            if (frame == null)
            {
                return;
            }

            var req = JsonNode.Parse(frame) as JsonObject;
            var id = req?["id"]?.GetValue<long>() ?? 0;
            var op = req?["op"]?.GetValue<string>() ?? "";
            var payload = req?["params"] as JsonObject;
            JsonObject result;

            switch (op)
            {
                case "ping":
                    result = new JsonObject { ["ok"] = true, ["pid"] = Environment.ProcessId };
                    break;

                case "exec":
                {
                    var shellRaw = payload?["shell"]?.GetValue<string>() ?? "powershell";
                    var shell = shellRaw.ToLowerInvariant() switch
                    {
                        "cmd" => AgentShellKind.Cmd,
                        "bash" => AgentShellKind.Bash,
                        _ => AgentShellKind.PowerShell,
                    };
                    var cmd = payload?["command"]?.GetValue<string>() ?? "";
                    var workDir = payload?["working_dir"]?.GetValue<string>() ?? "";
                    var timeoutSec = payload?["timeout_seconds"]?.GetValue<int>() ?? 60;
                    var execRes = await runner.RunAsync(new AgentCommandRequest(shell, cmd, workDir, timeoutSec), ct).ConfigureAwait(false);
                    result = new JsonObject
                    {
                        ["ok"] = execRes.Ok,
                        ["exit_code"] = execRes.ExitCode,
                        ["stdout"] = execRes.Stdout,
                        ["stderr"] = execRes.Stderr,
                        ["timed_out"] = execRes.TimedOut,
                        ["cancelled"] = execRes.Cancelled,
                        ["popup_killed"] = execRes.PopupKilled,
                        ["output_truncated"] = execRes.OutputTruncated,
                        ["error"] = execRes.Error,
                    };
                    break;
                }

                case "recycle":
                {
                    var path = payload?["path"]?.GetValue<string>() ?? "";
                    var rec = AgentRecycleService.RecyclePath(path);
                    result = new JsonObject
                    {
                        ["ok"] = rec.Ok,
                        ["bin_item_path"] = rec.BinItemPath,
                        ["info_file_path"] = rec.InfoFilePath,
                        ["hresult"] = rec.HResult,
                        ["error"] = rec.Error,
                    };
                    break;
                }

                default:
                    result = new JsonObject { ["ok"] = false, ["error"] = "unknown_op" };
                    break;
            }

            await WriteFrameAsync(pipe, new JsonObject { ["id"] = id, ["result"] = result }, ct).ConfigureAwait(false);
        }
    }

    private static async Task<byte[]?> ReadFrameAsync(Stream s, CancellationToken ct)
    {
        var len = new byte[4];
        if (!await ReadExactlyAsync(s, len, ct).ConfigureAwait(false))
        {
            return null;
        }

        var n = BinaryPrimitives.ReadInt32LittleEndian(len);
        if (n <= 0 || n > MaxFrame)
        {
            throw new IOException("bad agent frame length");
        }

        var buf = new byte[n];
        return await ReadExactlyAsync(s, buf, ct).ConfigureAwait(false) ? buf : null;
    }

    private static async Task WriteFrameAsync(Stream s, JsonNode node, CancellationToken ct)
    {
        var body = Encoding.UTF8.GetBytes(node.ToJsonString());
        var len = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len, body.Length);
        await s.WriteAsync(len, ct).ConfigureAwait(false);
        await s.WriteAsync(body, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<bool> ReadExactlyAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        var read = 0;
        while (read < buf.Length)
        {
            var r = await s.ReadAsync(buf.AsMemory(read), ct).ConfigureAwait(false);
            if (r == 0)
            {
                return false;
            }

            read += r;
        }

        return true;
    }
}
