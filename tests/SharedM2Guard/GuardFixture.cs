using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Xiansi.M2.Testing;

/// <summary>
/// 真实的 Xiansi.Guard.exe 进程（临时目录、临时管道名）：标准输入引导（ADR-010）+ 控制通道（ADR-021）。
/// 分区配置指向临时目录，绝不指向真实的桌面和下载目录。游戏探针默认关闭，避免本机的游戏状态影响测试。
/// </summary>
public sealed class GuardFixture : IDisposable
{
    private readonly ConcurrentQueue<string> _out = new();
    private readonly Process _p;
    private long _seq;

    private GuardFixture(M2Temp temp, Process p, string mcpPipe, string approvalPipe, string mcpToken, string approvalToken)
    {
        Temp = temp;
        _p = p;
        McpPipe = mcpPipe;
        ApprovalPipe = approvalPipe;
        McpToken = mcpToken;
        ApprovalToken = approvalToken;
        p.OutputDataReceived += (_, e) =>
        {
            if (e.Data != null)
            {
                _out.Enqueue(e.Data);
            }
        };
        p.BeginOutputReadLine();
    }

    public M2Temp Temp { get; }

    public string McpPipe { get; }

    public string ApprovalPipe { get; }

    public string McpToken { get; }

    public string ApprovalToken { get; }

    public int Pid => _p.Id;

    public string DataDir => Path.Combine(Temp.Root, "guarddata");

    public IReadOnlyCollection<string> Output => _out.ToArray();

    public static string NewToken() => Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    public static GuardFixture Start(int brainPid, int shellPid, string gamePlayProbe = "off")
    {
        var t = new M2Temp("guard");
        var exe = M2Paths.Exe("Xiansi.Guard");
        var data = t.Dir("guarddata");
        var cfg = Path.Combine(t.Dir("guardcfg"), "guard.json");
        var desktop = t.Dir("Desktop");
        var downloads = t.Dir("Downloads");
        var playground = t.Dir("playground");
        var forbidden = t.Dir("forbidden");
        var profile = t.Dir("profile");
        var quarantine = Path.Combine(data, "quarantine");
        Run(exe, "init-config", "--out", cfg, "--data", data, "--desktop", desktop, "--downloads", downloads, "--playground", playground, "--quarantine", quarantine, "--forbidden", forbidden, "--profile", profile);

        var suffix = Guid.NewGuid().ToString("N")[..8];
        var mcp = "xiansi.m2test.mcp." + suffix;
        var ap = "xiansi.m2test.ap." + suffix;
        var mcpToken = NewToken();
        var apToken = NewToken();
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
        };
        foreach (var a in new[] { "run", "--data", data, "--config", cfg, "--mcp-pipe", mcp, "--approval-pipe", ap, "--game-probe", gamePlayProbe, "--event-log", "off" })
        {
            psi.ArgumentList.Add(a);
        }

        var p = Process.Start(psi)!;
        var g = new GuardFixture(t, p, mcp, ap, mcpToken, apToken);
        p.StandardInput.WriteLine(new JsonObject { ["brain_pid"] = brainPid, ["shell_pid"] = shellPid, ["mcp_token"] = mcpToken, ["approval_token"] = apToken }.ToJsonString());
        p.StandardInput.Flush();
        if (!g.WaitForLine(l => l == "guard ready", TimeSpan.FromSeconds(30)))
        {
            g.Dispose();
            throw new InvalidOperationException("guard did not become ready");
        }

        if (shellPid == Environment.ProcessId)
        {
            g.AcceptBaseline();
        }

        return g;
    }

    /// <summary>TOFU 作废后首次启动须经审批管道确认配置基线以解除 baseline_unconfirmed 锁定。</summary>
    private void AcceptBaseline()
    {
        using var pipe = new NamedPipeClientStream(".", ApprovalPipe, PipeDirection.InOut, PipeOptions.Asynchronous);
        pipe.Connect(5000);
        var hs = Encoding.UTF8.GetBytes("XIANSI/1 " + ApprovalToken + "\n");
        pipe.Write(hs, 0, hs.Length);
        var reqBytes = Encoding.UTF8.GetBytes("{\"id\":1,\"method\":\"integrity.accept\"}");
        var lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lenBuf, reqBytes.Length);
        pipe.Write(lenBuf, 0, 4);
        pipe.Write(reqBytes, 0, reqBytes.Length);
        pipe.Flush();

        ReadExact(pipe, lenBuf);
        var replyLen = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
        var replyBuf = new byte[replyLen];
        ReadExact(pipe, replyBuf);
        var reply = JsonNode.Parse(replyBuf)!.AsObject();
        if (reply["result"]?["ok"]?.GetValue<bool>() != true)
        {
            Dispose();
            throw new InvalidOperationException("integrity.accept failed: " + reply.ToJsonString());
        }
    }

    private static void ReadExact(Stream s, byte[] buf)
    {
        var off = 0;
        while (off < buf.Length)
        {
            var n = s.Read(buf, off, buf.Length - off);
            if (n <= 0)
            {
                throw new EndOfStreamException("approval pipe closed during integrity.accept");
            }

            off += n;
        }
    }

    public bool WaitForLine(Func<string, bool> pred, TimeSpan timeout)
    {
        var end = DateTime.UtcNow + timeout;
        var seen = 0;
        while (DateTime.UtcNow < end)
        {
            var all = _out.ToArray();
            for (; seen < all.Length; seen++)
            {
                if (pred(all[seen]))
                {
                    return true;
                }
            }

            Thread.Sleep(20);
        }

        return false;
    }

    /// <summary>发一行原样文本到 Guard 的标准输入（对抗测试用）。</summary>
    public void SendRaw(string line)
    {
        _p.StandardInput.WriteLine(line);
        _p.StandardInput.Flush();
    }

    /// <summary>发一条合法的控制消息，等对应的确认行。</summary>
    public JsonObject Control(string op, string? role = null, int? pid = null, string? token = null)
    {
        var seq = Interlocked.Increment(ref _seq);
        var o = new JsonObject { ["v"] = 1, ["seq"] = seq, ["op"] = op };
        if (role != null)
        {
            o["role"] = role;
        }

        if (pid != null)
        {
            o["pid"] = pid;
        }

        if (token != null)
        {
            o["token"] = token;
        }

        return ControlRaw(o.ToJsonString(), seq);
    }

    /// <summary>发任意一行，等 ctl_ack（seq 为 null 表示等一条不带序号的拒绝确认）。</summary>
    public JsonObject ControlRaw(string line, long? seq)
    {
        bool Match(JsonObject a) => seq != null ? a["ctl_ack"]?.GetValue<long>() == seq : a["ctl_ack"] == null;
        var before = Acks().Count(Match);
        SendRaw(line);
        JsonObject? ack = null;
        var ok = WaitForLine(_ =>
        {
            var matching = Acks().Where(Match).ToList();
            ack = matching.Count > before ? matching[^1] : null;
            return ack != null;
        }, TimeSpan.FromSeconds(10));
        Assert.True(ok, "no ctl_ack for: " + (line.Length > 100 ? line[..100] + "..." : line));
        return ack!;
    }

    private List<JsonObject> Acks() =>
        [.. _out.ToArray().Where(l => l.StartsWith('{') && l.Contains("ctl_ack", StringComparison.Ordinal)).Select(l => JsonNode.Parse(l)!.AsObject())];

    public void StopAndWait()
    {
        try
        {
            _p.StandardInput.Close();
        }
        catch (IOException)
        {
            // 已经关闭
        }

        if (!_p.WaitForExit(20000))
        {
            _p.Kill(entireProcessTree: true);
        }
    }

    public bool HasExited => _p.HasExited;

    /// <summary>Guard 退出后读取审计（kind、payload）。</summary>
    public List<(string Kind, string Payload)> ReadAudit()
    {
        Assert.True(_p.HasExited, "stop Guard before reading its audit");
        using var c = new SqliteConnection($"Data Source={Path.Combine(DataDir, "guard.db")};Mode=ReadOnly;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT kind,payload FROM audit ORDER BY seq";
        using var r = cmd.ExecuteReader();
        var list = new List<(string, string)>();
        while (r.Read())
        {
            list.Add((r.GetString(0), r.GetString(1)));
        }

        return list;
    }

    public static string Run(string exe, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit(30000);
        Assert.Equal(0, p.ExitCode);
        return o;
    }

    public void Dispose()
    {
        try
        {
            if (!_p.HasExited)
            {
                _p.Kill(entireProcessTree: true);
                _p.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException)
        {
            // 已经退出
        }

        _p.Dispose();
        Temp.Dispose();
    }
}
