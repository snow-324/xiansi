using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.LibraryLoader;
using Windows.Win32.System.Services;

namespace Xiansi.Guard.Platform;

/// <summary>
/// Guard 正式 Windows 服务宿主（ADR-036 第 1 节）：
/// 纯 CsWin32 实现 SCM 控制分发（<c>StartServiceCtrlDispatcherW</c>、<c>RegisterServiceCtrlHandlerExW</c>、<c>SetServiceStatus</c>），
/// 正式服务名为 <c>XiansiGuard</c>，零新增 NuGet 依赖；开发与测试期保留 <c>console</c> 模式（全程免管理员、零 UAC）。
/// </summary>
public static unsafe class GuardServiceHost
{
    public const string FormalServiceName = "XiansiGuard";

    private static Func<CancellationToken, Task>? s_runner;
    private static string s_serviceName = FormalServiceName;
    private static string? s_errorLogDir;
    private static SERVICE_STATUS_HANDLE s_statusHandle;
    private static SERVICE_STATUS s_status;
    private static CancellationTokenSource? s_stopCts;

    /// <summary>锁死 DLL 搜索路径为 System32 与应用程序目录（ADR-036 第 1 节）。</summary>
    public static void HardenDllSearchPath()
    {
        if (OperatingSystem.IsWindowsVersionAtLeast(8))
        {
            PInvoke.SetDefaultDllDirectories(
                LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        }
    }

    public static int RunAsWindowsService(string serviceName, string errorLogDir, Func<CancellationToken, Task> runner)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        ArgumentNullException.ThrowIfNull(runner);

        HardenDllSearchPath();
        s_serviceName = serviceName;
        s_errorLogDir = errorLogDir;
        s_runner = runner;
        s_stopCts = new CancellationTokenSource();

        fixed (char* pName = serviceName)
        {
            var table = stackalloc SERVICE_TABLE_ENTRYW[2];
            table[0].lpServiceName = new PWSTR(pName);
            table[0].lpServiceProc = &ServiceMain;
            table[1].lpServiceName = default;
            table[1].lpServiceProc = null;

            if (!PInvoke.StartServiceCtrlDispatcher(table))
            {
                var err = Marshal.GetLastPInvokeError();
                LogError($"StartServiceCtrlDispatcherW failed: win32={err}");
                return err;
            }
        }

        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void ServiceMain(uint dwNumServicesArgs, PWSTR* lpServiceArgVectors)
    {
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

        fixed (char* pName = s_serviceName)
        {
            s_statusHandle = PInvoke.RegisterServiceCtrlHandlerEx(new PCWSTR(pName), &ControlHandlerEx, null);
        }

        if (s_statusHandle.IsNull)
        {
            LogError($"RegisterServiceCtrlHandlerExW failed: win32={Marshal.GetLastPInvokeError()}");
            return;
        }

        PublishStatus();

        try
        {
            var cts = s_stopCts ?? new CancellationTokenSource();
            var task = s_runner!(cts.Token);

            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_RUNNING;
            s_status.dwControlsAccepted = PInvoke.SERVICE_ACCEPT_STOP | PInvoke.SERVICE_ACCEPT_SHUTDOWN;
            s_status.dwCheckPoint = 0;
            s_status.dwWaitHint = 0;
            PublishStatus();

            task.GetAwaiter().GetResult();

            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOPPED;
            s_status.dwControlsAccepted = 0;
            s_status.dwWin32ExitCode = 0;
            s_status.dwCheckPoint = 0;
            s_status.dwWaitHint = 0;
            PublishStatus();
        }
        catch (Exception ex)
        {
            LogError($"ServiceMain unhandled exception: {ex.GetType().Name}: {ex.Message}");
            s_status.dwCurrentState = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOPPED;
            s_status.dwControlsAccepted = 0;
            s_status.dwWin32ExitCode = (uint)WIN32_ERROR.ERROR_SERVICE_SPECIFIC_ERROR;
            s_status.dwServiceSpecificExitCode = 1;
            s_status.dwCheckPoint = 0;
            s_status.dwWaitHint = 0;
            PublishStatus();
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
                PublishStatus();
                try
                {
                    s_stopCts?.Cancel();
                }
                catch
                {
                }

                return (uint)WIN32_ERROR.NO_ERROR;

            case PInvoke.SERVICE_CONTROL_INTERROGATE:
                PublishStatus();
                return (uint)WIN32_ERROR.NO_ERROR;

            default:
                return (uint)WIN32_ERROR.ERROR_CALL_NOT_IMPLEMENTED;
        }
    }

    private static void PublishStatus()
    {
        fixed (SERVICE_STATUS* p = &s_status)
        {
            PInvoke.SetServiceStatus(s_statusHandle, p);
        }
    }

    private static void LogError(string message)
    {
        if (string.IsNullOrWhiteSpace(s_errorLogDir))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(s_errorLogDir);
            var line = $"[{DateTimeOffset.UtcNow:O}] {message}{Environment.NewLine}";
            File.AppendAllText(Path.Combine(s_errorLogDir, "service-host.log"), line, new UTF8Encoding(false));
        }
        catch
        {
        }
    }
}
