using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.JobObjects;
using Windows.Win32.UI.WindowsAndMessaging;

namespace Xiansi.Agent;

/// <summary>
/// 进程树 Job Object 封装：
/// - 绑定 <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c>；
/// - 支持在超时、游戏让路、急停或窗口看门狗触发时调用 <c>TerminateJobObject</c> 彻底终止整棵进程树；
/// - 支持通过 <c>QueryInformationJobObject(JobObjectBasicProcessIdList)</c> 枚举当前作业内全部 PID，供防弹窗看门狗核查。
/// </summary>
public sealed unsafe class ProcessTreeJob : IDisposable
{
    private readonly SafeFileHandle _handle;
    private int _disposed;

    public ProcessTreeJob()
    {
        var h = PInvoke.CreateJobObject(null, new PCWSTR(null));
        if (h.IsNull)
        {
            throw new IOException($"CreateJobObject failed: win32={Marshal.GetLastPInvokeError()}");
        }

        _handle = new SafeFileHandle((nint)h.Value, ownsHandle: true);
        try
        {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = default;
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!PInvoke.SetInformationJobObject(
                h,
                JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation,
                &info,
                (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
            {
                throw new IOException($"SetInformationJobObject failed: win32={Marshal.GetLastPInvokeError()}");
            }
        }
        catch
        {
            _handle.Dispose();
            throw;
        }
    }

    public bool TryAssignProcess(nint processHandle)
    {
        if (Volatile.Read(ref _disposed) != 0 || processHandle == 0)
        {
            return false;
        }

        var hJob = new HANDLE((void*)_handle.DangerousGetHandle());
        var hProc = new HANDLE((void*)processHandle);
        var ok = PInvoke.AssignProcessToJobObject(hJob, hProc);
        GC.KeepAlive(_handle);
        return ok;
    }

    public void KillTree(uint exitCode = 1)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            var hJob = new HANDLE((void*)_handle.DangerousGetHandle());
            PInvoke.TerminateJobObject(hJob, exitCode);
            GC.KeepAlive(_handle);
        }
        catch
        {
        }
    }

    /// <summary>查询作业内当前所有存活子进程 PID。</summary>
    public HashSet<uint> GetProcessIds()
    {
        var result = new HashSet<uint>();
        if (Volatile.Read(ref _disposed) != 0)
        {
            return result;
        }

        var buf = new byte[4096];
        fixed (byte* p = buf)
        {
            var hJob = new HANDLE((void*)_handle.DangerousGetHandle());
            if (PInvoke.QueryInformationJobObject(
                hJob,
                JOBOBJECTINFOCLASS.JobObjectBasicProcessIdList,
                p,
                (uint)buf.Length,
                null))
            {
                var list = (JOBOBJECT_BASIC_PROCESS_ID_LIST*)p;
                var count = (int)Math.Min(list->NumberOfProcessIdsInList, 256u);
                var pids = &list->ProcessIdList.e0;
                for (var i = 0; i < count; i++)
                {
                    var pid = (uint)pids[i];
                    if (pid != 0)
                    {
                        result.Add(pid);
                    }
                }
            }

            GC.KeepAlive(_handle);
        }

        return result;
    }

    /// <summary>
    /// 防主桌面弹窗看门狗（总方案第 5.5 节）：
    /// 只读枚举顶层可见窗口并检查其所属 PID 是否在当前作业内（绝不调用任何输入注入、抢前台、切桌面或全局钩子 API）。
    /// </summary>
    public bool HasVisibleWindowOnDesktop()
    {
        var pids = GetProcessIds();
        if (pids.Count == 0)
        {
            return false;
        }

        var found = false;
        var state = new WindowScanState(pids, () => found = true);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            PInvoke.EnumWindows(&EnumWindowCallback, new LPARAM((nint)gcHandle));
        }
        finally
        {
            gcHandle.Free();
        }

        return found;
    }

    private sealed class WindowScanState(HashSet<uint> pids, Action onFound)
    {
        public HashSet<uint> Pids { get; } = pids;

        public Action OnFound { get; } = onFound;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static BOOL EnumWindowCallback(HWND hwnd, LPARAM lParam)
    {
        if (!PInvoke.IsWindowVisible(hwnd))
        {
            return true;
        }

        uint pid = 0;
        PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0)
        {
            return true;
        }

        var handle = GCHandle.FromIntPtr(lParam.Value);
        if (handle.Target is WindowScanState state && state.Pids.Contains(pid))
        {
            state.OnFound();
            return false;
        }

        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            try
            {
                var hJob = new HANDLE((void*)_handle.DangerousGetHandle());
                PInvoke.TerminateJobObject(hJob, 1);
            }
            catch
            {
            }

            _handle.Dispose();
        }
    }
}
