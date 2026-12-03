using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.System.Services;

#pragma warning disable CA1416 // 服务控制管理器 API 仅用于 Windows 11

namespace Xiansi.Supervisor.Services;

/// <summary>Windows 服务状态快照枚举（只读查询，免管理员）。</summary>
public enum GuardServiceState
{
    Unknown,
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    AccessDenied,
}

/// <summary>Guard Windows 服务的单次只读状态查询结果。</summary>
public sealed record GuardServiceSnapshot(
    GuardServiceState State,
    int? ProcessId,
    int Win32Error = 0,
    string? Detail = null)
{
    public bool IsRunning => State == GuardServiceState.Running;

    public string StateCode => State switch
    {
        GuardServiceState.Running => "running",
        GuardServiceState.Stopped => "stopped",
        GuardServiceState.StartPending => "start_pending",
        GuardServiceState.StopPending => "stop_pending",
        GuardServiceState.ContinuePending => "continue_pending",
        GuardServiceState.PausePending => "pause_pending",
        GuardServiceState.Paused => "paused",
        GuardServiceState.NotInstalled => "not_installed",
        GuardServiceState.AccessDenied => "access_denied",
        _ => "unknown",
    };
}

/// <summary>Guard Windows 服务只读状态探针接口（测试可注入替身，生产用纯 CsWin32 实现）。</summary>
public interface IGuardServiceProbe
{
    GuardServiceSnapshot Query(string serviceName);
}

/// <summary>
/// 纯 CsWin32 只读服务状态探针（ADR-036 S4：普通用户对 XiansiGuard 服务拥有 QUERY_STATUS 权限，全程零 UAC，绝不尝试启停服务）。
/// </summary>
public sealed unsafe class WindowsGuardServiceProbe : IGuardServiceProbe
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ErrorAccessDenied = 5;
    private const int ErrorServiceDoesNotExist = 1060;

    public static WindowsGuardServiceProbe Instance { get; } = new();

    public GuardServiceSnapshot Query(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return new GuardServiceSnapshot(GuardServiceState.Unknown, null, 0, "service name is empty");
        }

        if (!OperatingSystem.IsWindows())
        {
            return new GuardServiceSnapshot(GuardServiceState.Unknown, null, 0, "non_windows_platform");
        }

        var scm = PInvoke.OpenSCManager((string?)null, (string?)null, ScManagerConnect);
        if (scm.IsInvalid)
        {
            var err = Marshal.GetLastPInvokeError();
            return new GuardServiceSnapshot(
                err == ErrorAccessDenied ? GuardServiceState.AccessDenied : GuardServiceState.Unknown,
                null,
                err,
                $"OpenSCManager failed (win32={err})");
        }

        using (scm)
        {
            var svc = PInvoke.OpenService(scm, serviceName, ServiceQueryStatus);
            if (svc.IsInvalid)
            {
                var err = Marshal.GetLastPInvokeError();
                var state = err switch
                {
                    ErrorServiceDoesNotExist => GuardServiceState.NotInstalled,
                    ErrorAccessDenied => GuardServiceState.AccessDenied,
                    _ => GuardServiceState.Unknown,
                };
                return new GuardServiceSnapshot(state, null, err, $"OpenService failed (win32={err})");
            }

            using (svc)
            {
                var status = new SERVICE_STATUS_PROCESS();
                var span = new Span<byte>(&status, sizeof(SERVICE_STATUS_PROCESS));
                if (!PInvoke.QueryServiceStatusEx(
                    svc,
                    SC_STATUS_TYPE.SC_STATUS_PROCESS_INFO,
                    span,
                    out _))
                {
                    var err = Marshal.GetLastPInvokeError();
                    return new GuardServiceSnapshot(GuardServiceState.Unknown, null, err, $"QueryServiceStatusEx failed (win32={err})");
                }

                var mapped = status.dwCurrentState switch
                {
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_STOPPED => GuardServiceState.Stopped,
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_START_PENDING => GuardServiceState.StartPending,
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_STOP_PENDING => GuardServiceState.StopPending,
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_RUNNING => GuardServiceState.Running,
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_CONTINUE_PENDING => GuardServiceState.ContinuePending,
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_PAUSE_PENDING => GuardServiceState.PausePending,
                    SERVICE_STATUS_CURRENT_STATE.SERVICE_PAUSED => GuardServiceState.Paused,
                    _ => GuardServiceState.Unknown,
                };

                var pid = status.dwProcessId > 0 ? (int)status.dwProcessId : (int?)null;
                return new GuardServiceSnapshot(mapped, pid, 0, null);
            }
        }
    }
}
