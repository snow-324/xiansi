using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Security.Authorization;
using Windows.Win32.Storage.FileSystem;

namespace Xiansi.Common.Pipes;

/// <summary>管道服务端属主 SID 与预期 Guard 服务 SID 不符：在发送任何业务帧前立即断开。</summary>
public sealed class PipeOwnerMismatchException : UnauthorizedAccessException
{
    public PipeOwnerMismatchException(string expectedOwnerSid, string actualOwnerSid, string pipeName)
        : base($"pipe '{pipeName}' owner SID is '{actualOwnerSid}', expected '{expectedOwnerSid}'")
    {
        ExpectedOwnerSid = expectedOwnerSid;
        ActualOwnerSid = actualOwnerSid;
        PipeName = pipeName;
    }

    public string ExpectedOwnerSid { get; }

    public string ActualOwnerSid { get; }

    public string PipeName { get; }
}

/// <summary>
/// 客户端管道属主 SID 双向核验（ADR-036 第 3 节、S5 实证）：
/// 连接 Guard 管道时使用精确访问掩码 <see cref="PipeClientDesiredAccess"/>（不含 FILE_CREATE_PIPE_INSTANCE 与 WRITE_DAC）
/// 与 <c>SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION</c>，并在发送任何字节前调用 <c>GetSecurityInfo(OWNER)</c>
/// 精确核对管道 Owner SID。
/// </summary>
public static class PipeOwnerVerifier
{
    /// <summary>
    /// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE。
    /// 显式剥离 FILE_CREATE_PIPE_INSTANCE (0x0004) 与 WRITE_DAC (0x00040000)。
    /// </summary>
    public const uint PipeClientDesiredAccess = 0x00120183u;

    private const uint SECURITY_SQOS_PRESENT = 0x00100000u;
    private const uint SECURITY_IMPERSONATION = 0x00020000u;
    private const int ERROR_PIPE_BUSY = 231;

    /// <summary>通过 <c>sc.exe showsid</c> 查询指定 Windows 服务的确定性虚拟账户 SID（如 <c>S-1-5-80-...</c>）。</summary>
    public static bool TryQueryServiceSid(string serviceName, out string? sid)
    {
        sid = null;
        if (string.IsNullOrWhiteSpace(serviceName) || serviceName.IndexOfAny([' ', '"', '&', '|', ';', '\r', '\n']) >= 0)
        {
            return false;
        }

        try
        {
            var psi = new ProcessStartInfo("sc.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("showsid");
            psi.ArgumentList.Add(serviceName);
            using var proc = Process.Start(psi);
            if (proc == null)
            {
                return false;
            }

            var stdout = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(5000))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                return false;
            }

            var m = Regex.Match(stdout, @"S-1-5-80-[0-9-]+");
            if (!m.Success)
            {
                return false;
            }

            sid = m.Value;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string QueryServiceSid(string serviceName) =>
        TryQueryServiceSid(serviceName, out var sid) && sid != null
            ? sid
            : throw new InvalidOperationException($"sc.exe showsid '{serviceName}' did not return a service SID");

    public static unsafe string GetPipeOwnerSid(SafeHandle pipeHandle)
    {
        ArgumentNullException.ThrowIfNull(pipeHandle);
        var addedRef = false;
        try
        {
            pipeHandle.DangerousAddRef(ref addedRef);
            var h = new HANDLE((void*)pipeHandle.DangerousGetHandle());
            return GetPipeOwnerSidCore(h);
        }
        finally
        {
            if (addedRef)
            {
                pipeHandle.DangerousRelease();
            }
        }
    }

    public static void VerifyOwner(SafeHandle pipeHandle, string expectedOwnerSid, string pipeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedOwnerSid);
        var actual = GetPipeOwnerSid(pipeHandle);
        if (!string.Equals(actual, expectedOwnerSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new PipeOwnerMismatchException(expectedOwnerSid, actual, pipeName);
        }
    }

    /// <summary>
    /// 使用受限访问掩码连接命名管道，并在返回句柄（发送任何业务字节）之前完成 Owner SID（与可选服务端 PID）校验。
    /// 校验失败时立即关闭句柄并抛异常。
    /// </summary>
    public static async Task<SafePipeHandle> ConnectVerifiedHandleAsync(
        string pipeName,
        string? expectedOwnerSid,
        int? expectedServerPid,
        TimeSpan timeout,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        var pipePath = pipeName.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
            ? pipeName
            : $@"\\.\pipe\{pipeName}";
        var deadline = DateTimeOffset.UtcNow + timeout;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var safeHandle = TryOpenPipeHandle(pipePath, out var lastErr);
            if (safeHandle != null)
            {
                try
                {
                    if (!string.IsNullOrWhiteSpace(expectedOwnerSid))
                    {
                        VerifyOwner(safeHandle, expectedOwnerSid, pipeName);
                    }

                    if (expectedServerPid is { } pid)
                    {
                        if (!PInvoke.GetNamedPipeServerProcessId(safeHandle, out var actualPid))
                        {
                            throw new IOException("GetNamedPipeServerProcessId failed: " + Marshal.GetLastPInvokeError());
                        }

                        if ((int)actualPid != pid)
                        {
                            throw new PipeImpostorException(pid, (int)actualPid, pipeName);
                        }
                    }

                    return safeHandle;
                }
                catch
                {
                    safeHandle.Dispose();
                    throw;
                }
            }

            if ((lastErr == ERROR_PIPE_BUSY || lastErr == 2 /* ERROR_FILE_NOT_FOUND */) && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(30, ct).ConfigureAwait(false);
                continue;
            }

            throw new IOException($"CreateFileW({pipePath}) failed: win32={lastErr}");
        }
    }

    /// <summary>连接命名管道并返回已通过 Owner SID 校验的 <see cref="NamedPipeClientStream"/>。</summary>
    public static async Task<NamedPipeClientStream> ConnectVerifiedStreamAsync(
        string pipeName,
        string? expectedOwnerSid,
        int? expectedServerPid,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var handle = await ConnectVerifiedHandleAsync(pipeName, expectedOwnerSid, expectedServerPid, timeout, ct).ConfigureAwait(false);
        try
        {
            return new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, handle);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static unsafe SafePipeHandle? TryOpenPipeHandle(string pipePath, out int win32Error)
    {
        HANDLE h;
        fixed (char* p = pipePath)
        {
            h = PInvoke.CreateFile(
                new PCWSTR(p),
                PipeClientDesiredAccess,
                FILE_SHARE_MODE.FILE_SHARE_NONE,
                null,
                FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                (FILE_FLAGS_AND_ATTRIBUTES)(SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION) | FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OVERLAPPED,
                HANDLE.Null);
        }

        if (!h.IsNull && h.Value != (void*)(-1))
        {
            win32Error = 0;
            return new SafePipeHandle((nint)h.Value, ownsHandle: true);
        }

        win32Error = Marshal.GetLastPInvokeError();
        return null;
    }

    private static unsafe string GetPipeOwnerSidCore(HANDLE hPipe)
    {
        PSID ownerSid = default;
        PSECURITY_DESCRIPTOR pSd = default;
        var err = PInvoke.GetSecurityInfo(
            hPipe,
            SE_OBJECT_TYPE.SE_KERNEL_OBJECT,
            OBJECT_SECURITY_INFORMATION.OWNER_SECURITY_INFORMATION,
            &ownerSid,
            null,
            null,
            null,
            &pSd);
        if (err != WIN32_ERROR.ERROR_SUCCESS)
        {
            throw new IOException($"GetSecurityInfo(OWNER) failed: win32={(uint)err}");
        }

        try
        {
            PWSTR strSid = default;
            if (!PInvoke.ConvertSidToStringSid(ownerSid, &strSid) || strSid.Value == null)
            {
                throw new IOException($"ConvertSidToStringSid failed: win32={Marshal.GetLastPInvokeError()}");
            }

            try
            {
                return strSid.ToString();
            }
            finally
            {
                PInvoke.LocalFree(new HLOCAL(strSid.Value));
            }
        }
        finally
        {
            if (pSd.Value != null)
            {
                PInvoke.LocalFree(new HLOCAL(pSd.Value));
            }
        }
    }
}
