using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;
using Xiansi.Supervisor;
using Xiansi.Supervisor.Children;
using Xiansi.Supervisor.Restart;

namespace Xiansi.Supervisor.Tests;

public sealed class FakeChild : IChild
{
    private static int _nextPid = 41000;

    public FakeChild(string name, ChildSpec spec)
    {
        Name = name;
        Spec = spec;
        Pid = Interlocked.Increment(ref _nextPid);
    }

    public ChildSpec Spec { get; }

    public List<string> Written { get; } = [];

    public Action<FakeChild, string>? OnWrite { get; set; }

    public string Name { get; }

    public int Pid { get; }

    public bool HasExited { get; private set; }

    public bool Killed { get; private set; }

    public event Action<IChild, int?>? Exited;

    public event Action<IChild, string>? OutputLine;

    public void WriteLine(string line)
    {
        lock (Written)
        {
            Written.Add(line);
        }

        OnWrite?.Invoke(this, line);
    }

    public void Kill()
    {
        Killed = true;
        Crash(-1);
    }

    public void Begin()
    {
    }

    public void Emit(string line) => OutputLine?.Invoke(this, line);

    public void Crash(int code = 1)
    {
        if (HasExited)
        {
            return;
        }

        HasExited = true;
        Exited?.Invoke(this, code);
    }

    public List<JsonObject> Messages() => [.. Written.Select(Wire.TryParse).Where(o => o != null).Select(o => o!)];

    public JsonObject? Last(string type) => Messages().LastOrDefault(m => Wire.Type(m) == type);

    public IEnumerable<JsonObject> All(string type) => Messages().Where(m => Wire.Type(m) == type);
}

/// <summary>假的启动器：Guard 会对引导行回「guard ready」，对控制行回确认。</summary>
public sealed class FakeLauncher : IChildLauncher
{
    private readonly object _lock = new();

    public List<FakeChild> Started { get; } = [];

    public bool GuardBecomesReady { get; set; } = true;

    public bool RegisterOk { get; set; } = true;

    /// <summary>Guard 对控制消息的响应记录（role, pid, token）。</summary>
    public List<(string Op, string Role, int Pid, string Token)> ControlLog { get; } = [];

    public IChild Start(ChildSpec spec)
    {
        var c = new FakeChild(spec.Name, spec);
        if (spec.Name == "guard")
        {
            var first = true;
            c.OnWrite = (self, line) =>
            {
                if (first)
                {
                    first = false;
                    if (GuardBecomesReady)
                    {
                        Task.Run(() => self.Emit("guard ready"));
                    }

                    return;
                }

                var o = JsonNode.Parse(line)!.AsObject();
                var op = o["op"]!.GetValue<string>();
                lock (ControlLog)
                {
                    ControlLog.Add((op, o["role"]?.GetValue<string>() ?? "", o["pid"]?.GetValue<int>() ?? 0, o["token"]?.GetValue<string>() ?? ""));
                }

                var seq = o["seq"]!.GetValue<long>();
                var ok = op != "register" || RegisterOk;
                Task.Run(() => self.Emit(new JsonObject { ["ctl_ack"] = seq, ["ok"] = ok, ["code"] = ok ? "registered" : "process_exited", ["dropped"] = 0 }.ToJsonString()));
            };
        }

        lock (_lock)
        {
            Started.Add(c);
        }

        return c;
    }

    public FakeChild Latest(string name)
    {
        lock (_lock)
        {
            return Started.Last(c => c.Name == name);
        }
    }

    public int Count(string name)
    {
        lock (_lock)
        {
            return Started.Count(c => c.Name == name);
        }
    }

    public List<string> StartOrder()
    {
        lock (_lock)
        {
            return [.. Started.Select(c => c.Name)];
        }
    }
}

public sealed class OrchRig : IDisposable
{
    public M2Temp Temp = new("sup");
    public ManualTimeProvider Clock = new();
    public FakeLauncher Launcher = new();
    public SupervisorState State;
    public List<string> Log = [];
    public Orchestrator Orch;
    public SupervisorOptions Options;

    public OrchRig(RestartOptions? restart = null, bool safeAtStart = false)
    {
        State = new SupervisorState(Temp.Dir("supervisor"));
        if (safeAtStart)
        {
            State.SafeMode = true;
        }

        Options = new SupervisorOptions
        {
            DataRoot = Temp.Root,
            GuardExe = "guard.exe",
            CoreExe = "core.exe",
            ShellExe = "shell.exe",
            PipeSuffix = "t",
            RelaunchExe = @"C:\x\Xiansi.Supervisor.exe",
            RelaunchArgs = ["run", "--start-reason", "recover"],
            Restart = restart ?? new RestartOptions(),
        };
        Orch = new Orchestrator(Options, Launcher, Clock, State, (k, d) =>
        {
            lock (Log)
            {
                Log.Add(k + ": " + d);
            }
        });
    }

    public async Task StartAsync()
    {
        await Orch.StartAsync();
        await Orch.DrainAsync();
    }

    public async Task AdvanceAsync(TimeSpan by)
    {
        Clock.Advance(by);
        await Orch.DrainAsync();
    }

    public FakeChild Guard => Launcher.Latest("guard");

    public FakeChild Core => Launcher.Latest("core");

    public FakeChild Shell => Launcher.Latest("shell");

    public void Dispose()
    {
        Orch.Dispose();
        Temp.Dispose();
    }
}
