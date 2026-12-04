using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.JobObjects;

namespace Xiansi.Guard.Browser;

/// <summary>
/// Windows Job Object 进程树托管器（JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE）：
/// 托管无头 Chromium 主进程及其全部子进程（renderer / utility / gpu），
/// 关闭句柄即可秒级强杀整棵进程树，零僵尸进程残留。
/// 复用 NativeMethods.txt 已登记的 CreateJobObject / SetInformationJobObject / AssignProcessToJobObject。
/// </summary>
public sealed unsafe class JobObjectProcessHost : IDisposable
{
    private readonly SafeHandleZeroOrMinusOneIsInvalid? _job;
    private int _disposed;

    private JobObjectProcessHost(SafeHandleZeroOrMinusOneIsInvalid? job)
    {
        _job = job;
    }

    public bool HasJob => _job is { IsInvalid: false, IsClosed: false };

    public static JobObjectProcessHost CreateKillOnClose()
    {
        var job = PInvoke.CreateJobObject(null, (string?)null);
        if (job.IsInvalid)
        {
            job.Dispose();
            return new JobObjectProcessHost(null);
        }

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = default;
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!PInvoke.SetInformationJobObject(
                new HANDLE((void*)job.DangerousGetHandle()),
                JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation,
                &info,
                (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
        {
            job.Dispose();
            return new JobObjectProcessHost(null);
        }

        return new JobObjectProcessHost(job);
    }

    public bool TryAssign(Process process)
    {
        if (!HasJob || _job == null)
        {
            return false;
        }

        try
        {
            return PInvoke.AssignProcessToJobObject(_job, process.SafeHandle);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>关闭 Job Object 句柄，触发 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 强杀整棵进程树。</summary>
    public void KillTree() => Dispose();

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _job?.Dispose();
        }
        catch
        {
        }
    }
}
