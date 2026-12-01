using System.Diagnostics;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.JobObjects;
using Xiansi.Common.Processes;

namespace Xiansi.Supervisor.Children;

/// <summary>要拉起的子进程。</summary>
public sealed record ChildSpec(string Name, string Exe, IReadOnlyList<string> Args, bool InJob, bool Tune, string? WorkingDir = null);

/// <summary>一个被 Supervisor 监护的子进程（真实进程或测试替身）。</summary>
public interface IChild
{
    string Name { get; }

    int Pid { get; }

    bool HasExited { get; }

    /// <summary>进程退出（含强杀）。参数是退出码（未知为 null）。</summary>
    event Action<IChild, int?> Exited;

    /// <summary>子进程在标准输出上写出一行。</summary>
    event Action<IChild, string> OutputLine;

    /// <summary>写一行到子进程的标准输入（继承的匿名管道，只有 Supervisor 持有写端）。</summary>
    void WriteLine(string line);

    void Kill();

    /// <summary>订阅好事件之后调用：开始投递标准输出，并补发「已经退出」的事件（避免订阅前就退出的进程被漏掉）。</summary>
    void Begin();
}

public interface IChildLauncher
{
    IChild Start(ChildSpec spec);
}

/// <summary>
/// Job 策略（ADR-001 推荐方案、ADR-020）：Guard 和 Core 放进同一个 Job，设 KILL_ON_JOB_CLOSE——Supervisor 无论怎么消失，
/// 它们都会随之结束，不会成为孤儿。Shell 不在 Job 里：它监视 Supervisor，Supervisor 消失时由它重新拉起。
/// </summary>
public sealed unsafe class JobObject : IDisposable
{
    private readonly SafeFileHandle _job;

    public JobObject()
    {
        _job = PInvoke.CreateJobObject(null, (string?)null);
        if (_job.IsInvalid)
        {
            throw new InvalidOperationException("CreateJobObject failed");
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!PInvoke.SetInformationJobObject(new HANDLE(_job.DangerousGetHandle()), JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation, &info, (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
        {
            throw new InvalidOperationException("SetInformationJobObject failed");
        }
    }

    public void Assign(SafeProcessHandle process)
    {
        if (!PInvoke.AssignProcessToJobObject(_job, process))
        {
            throw new InvalidOperationException("AssignProcessToJobObject failed: " + System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
        }
    }

    public void Dispose() => _job.Dispose();
}

/// <summary>
/// 真实的进程启动：重定向标准输入输出（UTF-8，无 BOM）、无窗口、按需放进 Job、对 Core 设 BELOW_NORMAL + EcoQoS。
/// 令牌只经标准输入这条继承的匿名管道传递，不放进命令行、不落盘。
/// </summary>
public sealed class RealChildLauncher : IChildLauncher, IDisposable
{
    private readonly JobObject _job = new();

    public IChild Start(ChildSpec spec)
    {
        var psi = new ProcessStartInfo(spec.Exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = spec.WorkingDir ?? Path.GetDirectoryName(spec.Exe) ?? string.Empty,
        };
        foreach (var a in spec.Args)
        {
            psi.ArgumentList.Add(a);
        }

        var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var child = new RealChild(spec.Name, p);
        p.Start();
        child.SetPid();
        if (spec.InJob)
        {
            _job.Assign(p.SafeHandle);
        }

        if (spec.Tune)
        {
            ProcessTuning.Apply(p.SafeHandle);
        }

        return child;
    }

    public void Dispose() => _job.Dispose();
}

internal sealed class RealChild : IChild
{
    private readonly Process _p;
    private readonly object _writeLock = new();
    private int _exitedRaised;

    public RealChild(string name, Process p)
    {
        Name = name;
        _p = p;
    }

    public string Name { get; }

    public int Pid { get; private set; }

    public bool HasExited => _p.HasExited;

    public event Action<IChild, int?>? Exited;

    public event Action<IChild, string>? OutputLine;

    public void SetPid() => Pid = _p.Id;

    public void Begin()
    {
        _p.OutputDataReceived += (_, e) =>
        {
            if (e.Data != null)
            {
                OutputLine?.Invoke(this, e.Data);
            }
        };
        _p.ErrorDataReceived += (_, e) =>
        {
            if (e.Data != null)
            {
                OutputLine?.Invoke(this, "!stderr " + e.Data);
            }
        };
        _p.Exited += (_, _) => RaiseExited();
        _p.BeginOutputReadLine();
        _p.BeginErrorReadLine();
        if (_p.HasExited)
        {
            RaiseExited();
        }
    }

    private void RaiseExited()
    {
        if (Interlocked.Exchange(ref _exitedRaised, 1) == 0)
        {
            int? code = null;
            try
            {
                _p.WaitForExit();
                code = _p.ExitCode;
            }
            catch (InvalidOperationException)
            {
                // 进程对象已不可用
            }

            Exited?.Invoke(this, code);
        }
    }

    public void WriteLine(string line)
    {
        lock (_writeLock)
        {
            try
            {
                _p.StandardInput.WriteLine(line);
                _p.StandardInput.Flush();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
            {
                // 子进程已经退出：写入失败即可，由 Exited 事件处理善后
            }
        }
    }

    public void Kill()
    {
        try
        {
            _p.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // 已经退出
        }
    }
}
