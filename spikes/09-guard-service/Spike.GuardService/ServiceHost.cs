using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Services;

namespace Spike.GuardService;

internal static unsafe class ServiceHost
{
    private static ServiceOptions? s_options;
    private static SERVICE_STATUS_HANDLE s_statusHandle;
    private static SERVICE_STATUS s_status;
    private static readonly ManualResetEventSlim s_stopEvent = new(false);

    public static int RunAsWindowsService(ServiceOptions options)
    {
        s_options = options;

        fixed (char* pServiceName = options.ServiceName)
        {
            var table = stackalloc SERVICE_TABLE_ENTRYW[2];
            table[0].lpServiceName = new PWSTR(pServiceName);
            table[0].lpServiceProc = &ServiceMain;
            table[1].lpServiceName = default;
            table[1].lpServiceProc = null;

            if (!PInvoke.StartServiceCtrlDispatcher(table))
            {
                var err = Marshal.GetLastPInvokeError();
                LogError(options, $"StartServiceCtrlDispatcherW failed: win32={err}");
                return err;
            }
        }

        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void ServiceMain(uint dwNumServicesArgs, PWSTR* lpServiceArgVectors)
    {
        var options = s_options!;
        s_status = new SERVICE_STATUS
        {
            dwServiceType = ENUM_SERVICE_TYPE.SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_START_PENDING,
            dwControlsAccepted = 0,
            dwWin32ExitCode = 0,
            dwServiceSpecificExitCode = 0,
            dwCheckPoint = 1,
            dwWaitHint = 10000,
        };

        fixed (char* pName = options.ServiceName)
        {
            s_statusHandle = PInvoke.RegisterServiceCtrlHandlerEx(new PCWSTR(pName), &ControlHandlerEx, null);
        }

        if (s_statusHandle.IsNull)
        {
            LogError(options, $"RegisterServiceCtrlHandlerExW failed: win32={Marshal.GetLastPInvokeError()}");
            return;
        }

        fixed (SERVICE_STATUS* pStatus = &s_status)
        {
            PInvoke.SetServiceStatus(s_statusHandle, pStatus);
        }

        ServiceCore? core = null;
        try
        {
            core = new ServiceCore(options);
            core.Start();

            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_RUNNING;
            s_status.dwControlsAccepted = PInvoke.SERVICE_ACCEPT_STOP | PInvoke.SERVICE_ACCEPT_SHUTDOWN;
            s_status.dwCheckPoint = 0;
            s_status.dwWaitHint = 0;
            fixed (SERVICE_STATUS* pStatus = &s_status)
            {
                PInvoke.SetServiceStatus(s_statusHandle, pStatus);
            }

            s_stopEvent.Wait();

            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOP_PENDING;
            s_status.dwControlsAccepted = 0;
            s_status.dwCheckPoint = 1;
            s_status.dwWaitHint = 5000;
            fixed (SERVICE_STATUS* pStatus = &s_status)
            {
                PInvoke.SetServiceStatus(s_statusHandle, pStatus);
            }

            core.Dispose();
            core = null;

            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOPPED;
            s_status.dwWin32ExitCode = 0;
            s_status.dwCheckPoint = 0;
            s_status.dwWaitHint = 0;
            fixed (SERVICE_STATUS* pStatus = &s_status)
            {
                PInvoke.SetServiceStatus(s_statusHandle, pStatus);
            }
        }
        catch (Exception ex)
        {
            LogError(options, $"ServiceMain unhandled exception: {ex}");
            try
            {
                core?.Dispose();
            }
            catch
            {
            }

            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOPPED;
            s_status.dwControlsAccepted = 0;
            s_status.dwWin32ExitCode = (uint)WIN32_ERROR.ERROR_SERVICE_SPECIFIC_ERROR;
            s_status.dwServiceSpecificExitCode = 1;
            s_status.dwCheckPoint = 0;
            s_status.dwWaitHint = 0;
            fixed (SERVICE_STATUS* pStatus = &s_status)
            {
                PInvoke.SetServiceStatus(s_statusHandle, pStatus);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint ControlHandlerEx(uint dwControl, uint dwEventType, void* lpEventData, void* lpContext)
    {
        switch (dwControl)
        {
            case PInvoke.SERVICE_CONTROL_STOP:
            case PInvoke.SERVICE_CONTROL_SHUTDOWN:
                s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOP_PENDING;
                s_status.dwControlsAccepted = 0;
                s_status.dwCheckPoint = 1;
                s_status.dwWaitHint = 5000;
                fixed (SERVICE_STATUS* pStatus = &s_status)
                {
                    PInvoke.SetServiceStatus(s_statusHandle, pStatus);
                }

                s_stopEvent.Set();
                return (uint)WIN32_ERROR.NO_ERROR;

            case PInvoke.SERVICE_CONTROL_INTERROGATE:
                fixed (SERVICE_STATUS* pStatus = &s_status)
                {
                    PInvoke.SetServiceStatus(s_statusHandle, pStatus);
                }

                return (uint)WIN32_ERROR.NO_ERROR;

            default:
                return (uint)WIN32_ERROR.ERROR_CALL_NOT_IMPLEMENTED;
        }
    }

    private static void LogError(ServiceOptions options, string text)
    {
        var line = $"[{DateTimeOffset.UtcNow:O}] {text}{Environment.NewLine}";
        foreach (var dir in new[] { options.ResultsDir, Path.Combine(options.DataDir, "state") })
        {
            try
            {
                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "service-startup-error.log"), line, new UTF8Encoding(false));
            }
            catch
            {
            }
        }
    }
}
