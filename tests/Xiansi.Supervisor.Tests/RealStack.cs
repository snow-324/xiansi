using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Xiansi.M2.Testing;

namespace Xiansi.Supervisor.Tests;

public sealed record LaunchRecord(string Kind, int Pid, DateTimeOffset At);

/// <summary>
/// 真实的整套进程：Xiansi.Supervisor.exe 拉起真实的 Guard、Core 和（无界面的）Shell。
/// 一切都在 D:\Xiansi\_spike\m2-chaos-*\ 下：Guard 的分区配置、core.db、WebView2 目录、管道名（带随机后缀）。
/// 游戏探针关闭（本机的游戏状态不影响测试）；闹钟用测试短闹钟开关加快节奏（最短 2 秒，周期定 3 秒的闹钟）。
/// </summary>
public sealed class RealStack : IDisposable
{
    private static readonly Regex LaunchRx = new(@"^(?<t>\S+) \[launch\] (?<k>guard|core|shell) pid=(?<p>\d+)", RegexOptions.Compiled);
    private static readonly Regex SupRx = new(@"^(?<t>\S+) \[supervisor_start\] pid=(?<p>\d+)(?: mode=\w+)? reason=(?<r>\w+)", RegexOptions.Compiled);

    private readonly M2Temp _t;
    private readonly string[] _args;

    public RealStack(string prefix = "chaos", int crashLimit = 5, int restartBaseMs = 100, string[]? extraCoreArgs = null, string[]? extraSupervisorArgs = null)
    {
        _t = new M2Temp(prefix);
        Root = _t.Root;
        var guardExe = M2Paths.Exe("Xiansi.Guard");
        var data = Path.Combine(Root, "guard");
        GuardConfig = Path.Combine(_t.Dir("guardcfg"), "guard.json");
        GuardFixture.Run(guardExe, "init-config", "--out", GuardConfig, "--data", data, "--desktop", _t.Dir("Desktop"), "--downloads", _t.Dir("Downloads"),
            "--playground", _t.Dir("playground"), "--quarantine", Path.Combine(data, "quarantine"), "--forbidden", _t.Dir("forbidden"), "--profile", _t.Dir("profile"));
        PipeSuffix = Guid.NewGuid().ToString("N")[..8];
        var a = new List<string>
        {
            "run", "--data-root", Root, "--guard-exe", guardExe, "--core-exe", M2Paths.Exe("Xiansi.Core"), "--shell-exe", M2Paths.Exe("Xiansi.Shell"),
            "--guard-config", GuardConfig, "--pipe-suffix", PipeSuffix, "--start-reason", "boot", "--shell-headless",
            "--guard-arg", "--game-probe", "--guard-arg", "off",
            "--guard-arg", "--event-log", "--guard-arg", "off",
            "--core-arg", "--game-probe", "--core-arg", "off",
            "--core-arg", "--test-short-alarm", "--core-arg", "2",
            "--core-arg", "--stub-alarm-minutes", "--core-arg", "0.05",
            "--restart-base-ms", restartBaseMs.ToString(), "--crash-limit", crashLimit.ToString(),
        };
        foreach (var c in extraCoreArgs ?? [])
        {
            a.Add("--core-arg");
            a.Add(c);
        }

        a.AddRange(extraSupervisorArgs ?? []);
        _args = [.. a];
    }

    public string Root { get; }

    public string GuardConfig { get; }

    public string PipeSuffix { get; }

    public string SupervisorLog => Path.Combine(Root, "supervisor", "supervisor.log");

    public string ShellLog => Path.Combine(Root, "shell", "shell.log");

    public string CoreDb => Path.Combine(Root, "core", "core.db");

    public string GuardDb => Path.Combine(Root, "guard", "guard.db");

    public void Start()
    {
        var psi = new ProcessStartInfo(M2Paths.Exe("Xiansi.Supervisor")) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in _args)
        {
            psi.ArgumentList.Add(a);
        }

        Process.Start(psi)!.Dispose();
    }

    public List<string> LogLines()
    {
        try
        {
            using var fs = new FileStream(SupervisorLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new StreamReader(fs);
            return [.. r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r'))];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    public List<LaunchRecord> Launches() => [.. LogLines().Select(l => LaunchRx.Match(l)).Where(m => m.Success).Select(m => new LaunchRecord(m.Groups["k"].Value, int.Parse(m.Groups["p"].Value), DateTimeOffset.Parse(m.Groups["t"].Value)))];

    public List<LaunchRecord> SupervisorStarts() => [.. LogLines().Select(l => SupRx.Match(l)).Where(m => m.Success).Select(m => new LaunchRecord("supervisor", int.Parse(m.Groups["p"].Value), DateTimeOffset.Parse(m.Groups["t"].Value)))];

    public int? Latest(string kind) => kind == "supervisor" ? SupervisorStarts().LastOrDefault()?.Pid : Launches().LastOrDefault(l => l.Kind == kind)?.Pid;

    public IEnumerable<int> AllPids() => Launches().Select(l => l.Pid).Concat(SupervisorStarts().Select(s => s.Pid)).Distinct();

    public static bool IsAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited && p.ProcessName.StartsWith("Xiansi", StringComparison.OrdinalIgnoreCase);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    public int AlivePidCount() => AllPids().Count(IsAlive);

    public bool EveryKindAlive() => new[] { "supervisor", "guard", "core", "shell" }.All(k => Latest(k) is { } p && IsAlive(p));

    public void Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill();
            p.WaitForExit(5000);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            // 已经退出
        }
    }

    /// <summary>core.db 里 <paramref name="since"/> 之后完成、并且 guard_status 调用成功的周期数。</summary>
    public int CyclesWithGoodToolCallSince(DateTimeOffset since)
    {
        if (!File.Exists(CoreDb))
        {
            return 0;
        }

        try
        {
            using var c = new SqliteConnection($"Data Source={CoreDb};Mode=ReadOnly;Pooling=False");
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT COUNT(DISTINCT cycle_id) FROM cycle_log WHERE step='TOOL' AND detail LIKE '%ok=True%' AND at > $s";
            cmd.Parameters.AddWithValue("$s", since.UtcDateTime.ToString("O"));
            return Convert.ToInt32(cmd.ExecuteScalar());
        }
        catch (SqliteException)
        {
            return 0;
        }
    }

    public T Query<T>(string sql, Func<SqliteDataReader, T> map)
    {
        using var c = new SqliteConnection($"Data Source={CoreDb};Mode=ReadOnly;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        using var r = cmd.ExecuteReader();
        r.Read();
        return map(r);
    }

    public List<T> QueryAll<T>(string sql, Func<SqliteDataReader, T> map)
    {
        using var c = new SqliteConnection($"Data Source={CoreDb};Mode=ReadOnly;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        using var r = cmd.ExecuteReader();
        var l = new List<T>();
        while (r.Read())
        {
            l.Add(map(r));
        }

        return l;
    }

    public string ShellLogText()
    {
        try
        {
            using var fs = new FileStream(ShellLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new StreamReader(fs);
            return r.ReadToEnd();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    public async Task<bool> WaitAsync(Func<bool> cond, int seconds = 60)
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < end)
        {
            if (cond())
            {
                return true;
            }

            await Task.Delay(100);
        }

        return cond();
    }

    /// <summary>四个进程都活着、Shell 已连上审批管道、并且在 <paramref name="since"/> 之后 Core 经 Guard 的 MCP 管道完成了一次 guard_status。</summary>
    public bool Healthy(DateTimeOffset since)
    {
        if (!EveryKindAlive())
        {
            return false;
        }

        var shell = Latest("shell")!.Value;
        return ShellLogText().Contains($"[{shell}] approval_connected", StringComparison.Ordinal) && CyclesWithGoodToolCallSince(since) > 0;
    }

    public int PendingAlarmCount()
    {
        if (!File.Exists(CoreDb))
        {
            return 0;
        }

        try
        {
            return Query("SELECT COUNT(*) FROM alarms WHERE state='pending'", r => r.GetInt32(0));
        }
        catch (SqliteException)
        {
            return 0;
        }
    }

    public Task<bool> WaitPendingAlarmAsync(int seconds = 15) => WaitAsync(() => PendingAlarmCount() >= 1, seconds);

    public Task<bool> WaitHealthyAsync(DateTimeOffset since, int seconds = 90) => WaitAsync(() => Healthy(since), seconds);

    public void Stop()
    {
        var psi = new ProcessStartInfo(M2Paths.Exe("Xiansi.Supervisor")) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("stop");
        psi.ArgumentList.Add("--data-root");
        psi.ArgumentList.Add(Root);
        using var p = Process.Start(psi)!;
        p.WaitForExit(10000);
        var end = DateTime.UtcNow.AddSeconds(15);
        while (DateTime.UtcNow < end && AlivePidCount() > 0)
        {
            Thread.Sleep(100);
        }
    }

    public void Dispose()
    {
        try
        {
            Stop();
        }
        finally
        {
            foreach (var pid in AllPids().Where(IsAlive))
            {
                Kill(pid);
            }

            _t.Dispose();
        }
    }
}
