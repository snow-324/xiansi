using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Xiansi.Common.Games;

// M2 验收工具。
//   Xiansi.Acceptance longrun  --out <D:\Xiansi\_spike\m2-…\dir> [--hours 72] [--sample-s 60] [--real-alarms]
//   Xiansi.Acceptance gametest --out <D:\Xiansi\_spike\m2-…\dir> [--minutes 180]
// 两个命令都会用真实的 Supervisor 拉起真实的 Guard / Core / Shell（Shell 无界面模式，不显示窗口、不碰桌面和键鼠），
// 全部数据在 --out 目录里（必须在 D:\Xiansi\_spike\m2-*\ 下）。不读取任何 Key。
// 停止：Ctrl+C，或者在 --out 目录里创建名为 STOP 的文件。结束时写 report.md。
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: Xiansi.Acceptance longrun|gametest --out <dir> ...");
            return 2;
        }

        var o = Options.Parse(args.Skip(1).ToArray());
        if (o.Out == null || !o.Out.StartsWith(@"D:\Xiansi\_spike\m2-", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine(@"--out 必须在 D:\Xiansi\_spike\m2-*\ 下（测试只用临时目录）");
            return 2;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        return args[0] switch
        {
            "longrun" => await new LongRun(o).RunAsync(cts.Token),
            "gametest" => await new GameTest(o).RunAsync(cts.Token),
            _ => 2,
        };
    }
}

internal sealed record Options(string? Out, double Hours, double Minutes, int SampleSeconds, bool RealAlarms)
{
    public static Options Parse(string[] a)
    {
        string? Get(string k) => Array.IndexOf(a, "--" + k) is var i and >= 0 && i + 1 < a.Length ? a[i + 1] : null;
        double D(string k, double d) => double.TryParse(Get(k), CultureInfo.InvariantCulture, out var v) ? v : d;
        return new Options(Get("out") is { } p ? Path.GetFullPath(p) : null, D("hours", 72), D("minutes", 180), (int)D("sample-s", 60), a.Contains("--real-alarms"));
    }
}

/// <summary>真实的整套进程（同 tests 里的 RealStack，但不依赖 xunit）。</summary>
internal sealed class Stack : IDisposable
{
    private static readonly Regex LaunchRx = new(@"\[launch\] (?<k>guard|core|shell) pid=(?<p>\d+)", RegexOptions.Compiled);
    private static readonly Regex SupRx = new(@"\[supervisor_start\] pid=(?<p>\d+)", RegexOptions.Compiled);

    public Stack(string root, bool gameProbeOn, bool realAlarms)
    {
        Root = root;
        Directory.CreateDirectory(root);
        var cfg = Environment.GetEnvironmentVariable("XIANSI_ACCEPT_BIN") is { } b ? b : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, @"..\..\..\..\.."));
        Bin = cfg;
        var config = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd('\\')).Parent!.Name;
        string Exe(string proj) => Path.Combine(cfg, "src", proj, "bin", config, "net10.0-windows", proj + ".exe");
        var guardData = Path.Combine(root, "guard");
        var guardCfg = Path.Combine(root, "guardcfg", "guard.json");
        Directory.CreateDirectory(Path.GetDirectoryName(guardCfg)!);
        foreach (var d in new[] { "Desktop", "Downloads", "playground", "forbidden", "profile" })
        {
            Directory.CreateDirectory(Path.Combine(root, d));
        }

        RunOnce(Exe("Xiansi.Guard"), "init-config", "--out", guardCfg, "--data", guardData, "--desktop", Path.Combine(root, "Desktop"), "--downloads", Path.Combine(root, "Downloads"),
            "--playground", Path.Combine(root, "playground"), "--quarantine", Path.Combine(guardData, "quarantine"), "--forbidden", Path.Combine(root, "forbidden"), "--profile", Path.Combine(root, "profile"));
        SupervisorExe = Exe("Xiansi.Supervisor");
        var a = new List<string>
        {
            "run", "--data-root", root, "--guard-exe", Exe("Xiansi.Guard"), "--core-exe", Exe("Xiansi.Core"), "--shell-exe", Exe("Xiansi.Shell"),
            "--guard-config", guardCfg, "--pipe-suffix", "accept", "--start-reason", "boot", "--shell-headless",
        };
        if (!gameProbeOn)
        {
            a.AddRange(["--guard-arg", "--game-probe", "--guard-arg", "off", "--core-arg", "--game-probe", "--core-arg", "off"]);
        }

        if (!realAlarms)
        {
            // 加快节奏：闹钟最短 30 秒，每个周期定 1 分钟后的下一个闹钟（正式运行是 10 分钟起、替身定 60 分钟）
            a.AddRange(["--core-arg", "--test-short-alarm", "--core-arg", "30", "--core-arg", "--stub-alarm-minutes", "--core-arg", "1"]);
        }

        Args = [.. a];
    }

    public string Root { get; }

    public string Bin { get; }

    public string SupervisorExe { get; }

    public string[] Args { get; }

    public string CoreDb => Path.Combine(Root, "core", "core.db");

    public string LogPath => Path.Combine(Root, "supervisor", "supervisor.log");

    public void Start()
    {
        var psi = new ProcessStartInfo(SupervisorExe) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var x in Args)
        {
            psi.ArgumentList.Add(x);
        }

        Process.Start(psi)!.Dispose();
    }

    public List<string> Log()
    {
        try
        {
            using var fs = new FileStream(LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new StreamReader(fs);
            return [.. r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries)];
        }
        catch (IOException)
        {
            return [];
        }
    }

    public int? Latest(string kind)
    {
        var log = Log();
        if (kind == "supervisor")
        {
            return log.Select(l => SupRx.Match(l)).Where(m => m.Success).Select(m => (int?)int.Parse(m.Groups["p"].Value)).LastOrDefault();
        }

        return log.Select(l => LaunchRx.Match(l)).Where(m => m.Success && m.Groups["k"].Value == kind).Select(m => (int?)int.Parse(m.Groups["p"].Value)).LastOrDefault();
    }

    public int Launches() => Log().Count(l => LaunchRx.IsMatch(l));

    public static bool Alive(int? pid)
    {
        if (pid == null)
        {
            return false;
        }

        try
        {
            using var p = Process.GetProcessById(pid.Value);
            return !p.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    public List<T> Db<T>(string sql, Func<SqliteDataReader, T> map)
    {
        var l = new List<T>();
        if (!File.Exists(CoreDb))
        {
            return l;
        }

        try
        {
            using var c = new SqliteConnection($"Data Source={CoreDb};Mode=ReadOnly;Pooling=False");
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql;
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                l.Add(map(r));
            }
        }
        catch (SqliteException)
        {
            // 正在写入：下次再读
        }

        return l;
    }

    public void Stop()
    {
        var psi = new ProcessStartInfo(SupervisorExe) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("stop");
        psi.ArgumentList.Add("--data-root");
        psi.ArgumentList.Add(Root);
        using var p = Process.Start(psi);
        p?.WaitForExit(10000);
        var end = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < end && new[] { "supervisor", "guard", "core", "shell" }.Any(k => Alive(Latest(k))))
        {
            Thread.Sleep(200);
        }
    }

    private static void RunOnce(string exe, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var x in args)
        {
            psi.ArgumentList.Add(x);
        }

        using var p = Process.Start(psi)!;
        p.StandardOutput.ReadToEnd();
        p.WaitForExit(30000);
        if (p.ExitCode != 0)
        {
            throw new InvalidOperationException($"{exe} {args[0]} failed: {p.ExitCode}");
        }
    }

    public void Dispose() => Stop();
}

internal sealed record Sample(DateTimeOffset At, string Kind, int Pid, bool Alive, double WorkingSetMb, double PrivateMb, int Handles, int Threads);

/// <summary>72 小时长跑：记录进程存活、内存、句柄数、唤醒次数和异常。</summary>
internal sealed class LongRun(Options o)
{
    public async Task<int> RunAsync(CancellationToken ct)
    {
        var out_ = o.Out!;
        Directory.CreateDirectory(out_);
        var stack = new Stack(Path.Combine(out_, "stack"), gameProbeOn: true, o.RealAlarms);
        var csv = Path.Combine(out_, "samples.csv");
        var events = Path.Combine(out_, "events.log");
        var stopFile = Path.Combine(out_, "STOP");
        File.Delete(stopFile);
        File.WriteAllText(csv, "time,kind,pid,alive,working_set_mb,private_mb,handles,threads\n");
        void Event(string s)
        {
            var line = $"{DateTimeOffset.Now:O} {s}";
            Console.WriteLine(line);
            File.AppendAllText(events, line + "\n");
        }

        var samples = new List<Sample>();
        var start = DateTimeOffset.Now;
        var end = start + TimeSpan.FromHours(o.Hours);
        Event($"longrun start: hours={o.Hours} sample={o.SampleSeconds}s real_alarms={o.RealAlarms} out={out_}");
        stack.Start();
        var initialLaunches = -1;
        var anomalies = new List<string>();
        var knownPids = new Dictionary<string, int?>();
        try
        {
            while (DateTimeOffset.Now < end && !ct.IsCancellationRequested && !File.Exists(stopFile))
            {
                await Task.Delay(TimeSpan.FromSeconds(o.SampleSeconds), ct).ContinueWith(_ => { });
                foreach (var kind in new[] { "supervisor", "guard", "core", "shell" })
                {
                    var pid = stack.Latest(kind);
                    var s = Measure(kind, pid);
                    samples.Add(s);
                    File.AppendAllText(csv, $"{s.At:O},{s.Kind},{s.Pid},{s.Alive},{s.WorkingSetMb:F1},{s.PrivateMb:F1},{s.Handles},{s.Threads}\n");
                    if (!s.Alive)
                    {
                        var m = $"{kind} (pid {pid}) 不在运行";
                        anomalies.Add(m);
                        Event("ANOMALY " + m);
                    }

                    if (knownPids.TryGetValue(kind, out var old) && old != pid)
                    {
                        var m = $"{kind} 的 PID 变了：{old} → {pid}（被重启过）";
                        anomalies.Add(m);
                        Event("ANOMALY " + m);
                    }

                    knownPids[kind] = pid;
                }

                if (initialLaunches < 0 && knownPids.Values.All(p => p != null))
                {
                    initialLaunches = stack.Launches();
                }

                var cycles = stack.Db("SELECT source, status, COUNT(*) FROM cycles GROUP BY source, status", r => $"{r.GetString(0)}/{r.GetString(1)}={r.GetInt32(2)}");
                Event($"cycles: {string.Join(" ", cycles)}; launches={stack.Launches()}; supervisor.log lines={stack.Log().Count}");
            }
        }
        finally
        {
            Event("stopping");
            stack.Stop();
        }

        return WriteReport(out_, stack, samples, anomalies, start, DateTimeOffset.Now, initialLaunches);
    }

    private static Sample Measure(string kind, int? pid)
    {
        if (pid != null)
        {
            try
            {
                using var p = Process.GetProcessById(pid.Value);
                if (!p.HasExited)
                {
                    p.Refresh();
                    return new Sample(DateTimeOffset.Now, kind, pid.Value, true, p.WorkingSet64 / 1048576.0, p.PrivateMemorySize64 / 1048576.0, p.HandleCount, p.Threads.Count);
                }
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                // 已退出
            }
        }

        return new Sample(DateTimeOffset.Now, kind, pid ?? 0, false, 0, 0, 0, 0);
    }

    private static int WriteReport(string dir, Stack stack, List<Sample> samples, List<string> anomalies, DateTimeOffset start, DateTimeOffset end, int initialLaunches)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# M2 长跑报告").AppendLine();
        sb.AppendLine($"- 开始：{start:O}\n- 结束：{end:O}\n- 时长：{(end - start).TotalHours:F2} 小时");
        var restarts = initialLaunches < 0 ? 0 : stack.Launches() - initialLaunches;
        var cycles = stack.Db("SELECT source, status, COUNT(*) FROM cycles GROUP BY source, status ORDER BY source, status", r => (r.GetString(0), r.GetString(1), r.GetInt32(2)));
        sb.AppendLine($"- 子进程重启次数（长跑期间）：{restarts}\n- 异常记录数：{anomalies.Count}");
        sb.AppendLine().AppendLine("## 唤醒与周期").AppendLine().AppendLine("| 来源 | 状态 | 次数 |").AppendLine("|---|---|---|");
        foreach (var (s, st, n) in cycles)
        {
            sb.AppendLine($"| {s} | {st} | {n} |");
        }

        var warnings = new List<string>();
        sb.AppendLine().AppendLine("## 内存与句柄（前 10% 样本中位数 → 后 10% 样本中位数）").AppendLine().AppendLine("| 进程 | 工作集 MB | 私有内存 MB | 句柄 | 线程 | 最大工作集 MB |").AppendLine("|---|---|---|---|---|---|");
        foreach (var kind in new[] { "supervisor", "guard", "core", "shell" })
        {
            var k = samples.Where(x => x.Kind == kind && x.Alive).ToList();
            if (k.Count < 10)
            {
                sb.AppendLine($"| {kind} | 样本不足（{k.Count}） | | | | |");
                continue;
            }

            var n = Math.Max(1, k.Count / 10);
            double Med(IEnumerable<Sample> x, Func<Sample, double> f) => x.Select(f).OrderBy(v => v).ElementAt(x.Count() / 2);
            var first = k.Take(n).ToList();
            var last = k.TakeLast(n).ToList();
            string Cell(Func<Sample, double> f) => $"{Med(first, f):F1} → {Med(last, f):F1}";
            sb.AppendLine($"| {kind} | {Cell(x => x.WorkingSetMb)} | {Cell(x => x.PrivateMb)} | {Cell(x => x.Handles)} | {Cell(x => x.Threads)} | {k.Max(x => x.WorkingSetMb):F1} |");
            if (Med(last, x => x.PrivateMb) > Med(first, x => x.PrivateMb) * 1.5 + 20)
            {
                warnings.Add($"{kind} 私有内存增长超过 50% + 20 MB");
            }

            if (Med(last, x => x.Handles) > Med(first, x => x.Handles) * 1.5 + 50)
            {
                warnings.Add($"{kind} 句柄数增长超过 50% + 50");
            }
        }

        sb.AppendLine().AppendLine("## 异常").AppendLine();
        foreach (var a in anomalies.Distinct())
        {
            sb.AppendLine("- " + a);
        }

        var errors = stack.Log().Where(l => l.Contains("[error]") || l.Contains("[safe_mode]") || l.Contains("[exited]")).ToList();
        sb.AppendLine().AppendLine("## Supervisor 日志中的错误 / 退出 / 安全模式").AppendLine();
        foreach (var e in errors.Take(200))
        {
            sb.AppendLine("- " + e.TrimEnd());
        }

        var pass = restarts == 0 && anomalies.Count == 0 && errors.Count == 0 && warnings.Count == 0 && (end - start).TotalHours >= 0.99 * 72;
        sb.AppendLine().AppendLine("## 结论").AppendLine();
        sb.AppendLine(pass ? "**通过**：72 小时无重启、无异常、内存与句柄没有明显增长。" : "**未通过或未跑满 72 小时**（见上面的异常、警告与时长）。");
        foreach (var w in warnings)
        {
            sb.AppendLine($"- 警告：{w}");
        }

        File.WriteAllText(Path.Combine(dir, "report.md"), sb.ToString());
        Console.WriteLine(sb.ToString());
        return pass ? 0 : 1;
    }
}

/// <summary>
/// 游戏实测：你开一次真实的游戏（全屏或无边框都行，建议 10 分钟以上），本工具每 2 秒用共享库里的同一套判定记录一次结果，
/// 同时让真实的 Core 以 1 分钟一次的闹钟运行。结束后核对「游戏期间有没有自主唤醒」。
/// 不做任何输入、不置顶、不激活任何窗口。
/// </summary>
internal sealed class GameTest(Options o)
{
    private sealed record Interval(DateTimeOffset Start, DateTimeOffset End, string? Process, string Signal);

    public async Task<int> RunAsync(CancellationToken ct)
    {
        var dir = o.Out!;
        Directory.CreateDirectory(dir);
        var stopFile = Path.Combine(dir, "STOP");
        File.Delete(stopFile);
        var detector = new GameDetector(new Win32GameSignals(), new GameDetectorOptions { GameDirs = GameLibraryDiscovery.Discover() });
        Console.WriteLine($"游戏清单索引：{detector.IndexedExeCount} 个 exe。现在可以开游戏了；结束请 Ctrl+C，或在 {dir} 创建 STOP 文件。");
        using var stack = new Stack(Path.Combine(dir, "stack"), gameProbeOn: true, realAlarms: false);
        stack.Start();
        var csv = Path.Combine(dir, "verdicts.csv");
        File.WriteAllText(csv, "time,gaming,signal,process\n");
        var intervals = new List<Interval>();
        DateTimeOffset? gStart = null;
        GameVerdict? gv = null;
        var end = DateTimeOffset.Now.AddMinutes(o.Minutes);
        var t0 = DateTimeOffset.Now;
        while (DateTimeOffset.Now < end && !ct.IsCancellationRequested && !File.Exists(stopFile))
        {
            var v = detector.Detect();
            File.AppendAllText(csv, $"{DateTimeOffset.Now:O},{v.IsGaming},{v.Signal},{v.Process?.Replace(',', ';')}\n");
            if (v.IsGaming && gStart == null)
            {
                gStart = DateTimeOffset.Now;
                gv = v;
                Console.WriteLine($"{DateTimeOffset.Now:T} 判定：在打游戏 → {v}");
            }
            else if (!v.IsGaming && gStart != null)
            {
                intervals.Add(new Interval(gStart.Value, DateTimeOffset.Now, gv!.Process, gv.Signal.ToString()));
                Console.WriteLine($"{DateTimeOffset.Now:T} 判定：游戏结束");
                gStart = null;
            }

            await Task.Delay(2000, ct).ContinueWith(_ => { });
        }

        if (gStart != null)
        {
            intervals.Add(new Interval(gStart.Value, DateTimeOffset.Now, gv!.Process, gv.Signal.ToString()));
        }

        stack.Stop();
        return Report(dir, stack, intervals, t0);
    }

    private static int Report(string dir, Stack stack, List<Interval> intervals, DateTimeOffset t0)
    {
        var cycles = stack.Db("SELECT cycle_id, source, light_only, status, started_at FROM cycles ORDER BY started_at",
            r => (Id: r.GetString(0), Source: r.GetString(1), Light: r.GetInt32(2) != 0, Status: r.GetString(3), Started: DateTimeOffset.Parse(r.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
        var wake = stack.Db("SELECT outcome, COUNT(*) FROM wake_log GROUP BY outcome", r => (r.GetString(0), r.GetInt32(1)));
        var yields = stack.Db("SELECT COUNT(*) FROM cycle_log WHERE step='YIELD'", r => r.GetInt32(0)).FirstOrDefault();
        var violations = new List<string>();
        foreach (var iv in intervals)
        {
            foreach (var c in cycles.Where(c => c.Source != "UserCommand" && c.Started >= iv.Start.AddSeconds(5) && c.Started <= iv.End))
            {
                violations.Add($"游戏期间（{iv.Start:T}–{iv.End:T}，{iv.Process}）开始了自主周期 {c.Id}（{c.Source}，{c.Started.ToLocalTime():T}）");
            }
        }

        var sb = new StringBuilder();
        sb.AppendLine("# M2 游戏实测报告").AppendLine();
        sb.AppendLine($"- 开始：{t0:O}\n- 记录的游戏区间：{intervals.Count} 个\n");
        foreach (var iv in intervals)
        {
            sb.AppendLine($"  - {iv.Start:T} – {iv.End:T}（{(iv.End - iv.Start).TotalMinutes:F1} 分钟）· 信号 {iv.Signal} · 命中进程：`{iv.Process}`");
        }

        sb.AppendLine().AppendLine("## Core 的唤醒记录（wake_log）").AppendLine();
        foreach (var (k, n) in wake)
        {
            sb.AppendLine($"- {k}: {n}");
        }

        sb.AppendLine($"\n- 周期因游戏而存档停下（YIELD）：{yields} 次\n- 周期总数：{cycles.Count}（自主 {cycles.Count(c => c.Source != "UserCommand")}）");
        sb.AppendLine().AppendLine("## 结论").AppendLine();
        int code;
        if (intervals.Count == 0)
        {
            sb.AppendLine("**无法判定**：整个过程中没有检测到游戏。请确认游戏处于全屏、无边框全屏或在游戏清单里，然后重跑。");
            code = 3;
        }
        else if (violations.Count == 0)
        {
            sb.AppendLine("**通过**：游戏期间零自主唤醒。");
            code = 0;
        }
        else
        {
            sb.AppendLine("**未通过**：");
            foreach (var v in violations)
            {
                sb.AppendLine("- " + v);
            }

            code = 1;
        }

        File.WriteAllText(Path.Combine(dir, "report.md"), sb.ToString());
        Console.WriteLine(sb.ToString());
        return code;
    }
}
