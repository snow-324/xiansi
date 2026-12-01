using System.Diagnostics;
using System.Runtime.InteropServices;

// M0 spike：Supervisor 拉起并监护两个子进程；子进程退出后按退避间隔重启。
// 用 Job Object (KILL_ON_JOB_CLOSE) 保证 Supervisor 自己死掉时子进程一起结束，避免孤儿。
// 退避在 spike 里缩短为 0.5s→1s→2s…（产品为 5s→10s→…→5min）。
// 用法：Spike.Supervisor <childExe> <runSeconds>
var childExe = args[0];
var runSeconds = int.Parse(args[1]);
var job = Job.Create();
void Log(string s) => Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] {s}");
var slots = new[] { new Slot("Guard"), new Slot("Core") };
var cts = new CancellationTokenSource(TimeSpan.FromSeconds(runSeconds));
Directory.CreateDirectory(@"D:\Xiansi\_spike\01-shell");

foreach (var s in slots) Start(s);
try { await Task.Delay(Timeout.Infinite, cts.Token); } catch (OperationCanceledException) { }
Log("supervisor stopping");
foreach (var s in slots) { try { s.Proc?.Kill(); } catch { } }
foreach (var s in slots)
    Log($"{s.Name}: restarts={s.Restarts} detect->restart latencies(ms)=[{string.Join(",", s.Latencies)}]");

void Start(Slot s)
{
    var psi = new ProcessStartInfo(childExe, s.Name)
    { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
    var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
    p.Exited += async (_, _) =>
    {
        if (cts.IsCancellationRequested) return;
        var t0 = Stopwatch.StartNew();
        s.Crashes.Add(DateTime.Now);
        var recent = s.Crashes.Count(c => c > DateTime.Now.AddMinutes(-10));
        var delay = TimeSpan.FromMilliseconds(Math.Min(500 * Math.Pow(2, recent - 1), 8000));
        Log($"{s.Name} pid={p.Id} exited code={p.ExitCode}; crashes in 10min={recent}; restart in {delay.TotalMilliseconds} ms" +
            (recent >= 5 ? "  (产品里此时进入安全模式)" : ""));
        await Task.Delay(delay);
        s.Restarts++;
        Start(s);
        s.Latencies.Add(t0.ElapsedMilliseconds);
    };
    p.Start();
    Job.Assign(job, p.Handle);
    s.Proc = p;
    p.OutputDataReceived += (_, e) => { if (e.Data?.Contains("started") == true) Log($"{s.Name}: {e.Data}"); };
    p.BeginOutputReadLine();
    File.WriteAllText($@"D:\Xiansi\_spike\01-shell\{s.Name}.pid", p.Id.ToString());
}

class Slot(string name)
{
    public string Name = name;
    public Process? Proc;
    public int Restarts;
    public List<DateTime> Crashes = new();
    public List<long> Latencies = new();
}

static unsafe class Job
{
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern nint CreateJobObjectW(nint a, string? n);
    [DllImport("kernel32", SetLastError = true)] static extern bool SetInformationJobObject(nint h, int c, void* i, int l);
    [DllImport("kernel32", SetLastError = true)] static extern bool AssignProcessToJobObject(nint j, nint p);
    [StructLayout(LayoutKind.Sequential)] struct BASIC { public long a, b; public uint LimitFlags; public nuint c, d; public uint e; public nuint f; public uint g, h; }
    [StructLayout(LayoutKind.Sequential)] struct IO { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)] struct EXT { public BASIC Basic; public IO Io; public nuint p, j, pp, jp; }

    public static nint Create()
    {
        var h = CreateJobObjectW(0, null);
        var info = new EXT();
        info.Basic.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (!SetInformationJobObject(h, 9, &info, sizeof(EXT)))
            throw new Exception("SetInformationJobObject " + Marshal.GetLastWin32Error());
        return h;
    }

    public static void Assign(nint job, nint proc)
    {
        if (!AssignProcessToJobObject(job, proc)) throw new Exception("Assign " + Marshal.GetLastWin32Error());
    }
}
