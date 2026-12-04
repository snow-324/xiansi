using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;

namespace Xiansi.Common.Pipes;

/// <summary>管道对面不是预期的 Guard 进程：同用户的其他进程抢建了同名管道实例冒充 Guard。</summary>
public sealed class PipeImpostorException : IOException
{
    public PipeImpostorException(int expectedPid, int actualPid, string pipeName)
        : base($"pipe '{pipeName}' is served by pid {actualPid}, expected Guard pid {expectedPid}")
    {
        ExpectedPid = expectedPid;
        ActualPid = actualPid;
    }

    public int ExpectedPid { get; }

    public int ActualPid { get; }
}

/// <summary>
/// 客户端核对服务端（总方案第 21 节第 34 条、威胁模型 M1 第 6 节第 2 条）：
/// Core 连 MCP 管道、Shell 连审批管道时，用 <c>GetNamedPipeServerProcessId</c> 确认对面就是 Supervisor 拉起的那个 Guard。
/// 必须在写出令牌（握手行）<b>之前</b>核对，对不上就断开，令牌不会交给冒充者。
/// </summary>
public static class PipeServerVerifier
{
    public static int GetServerPid(PipeStream pipe)
    {
        if (!PInvoke.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid))
        {
            throw new IOException("GetNamedPipeServerProcessId failed: " + Marshal.GetLastPInvokeError());
        }

        return (int)pid;
    }

    /// <summary>核对失败抛 <see cref="PipeImpostorException"/>（由调用方断开并告警）。</summary>
    public static void Verify(PipeStream pipe, int expectedGuardPid, string pipeName)
    {
        var actual = GetServerPid(pipe);
        if (actual != expectedGuardPid)
        {
            throw new PipeImpostorException(expectedGuardPid, actual, pipeName);
        }
    }

    /// <summary>
    /// 连接并核对；核对失败时先断开再抛异常，绝不写任何字节。
    /// 显式仅请求读/写数据与属性权限（0x00100183，不申请 FILE_CREATE_PIPE_INSTANCE），
    /// 以兼容 Guard 服务态加固管道 SDDL（0x00120183，ADR-036）。
    /// </summary>
    public static async Task<NamedPipeClientStream> ConnectVerifiedAsync(string pipeName, int expectedGuardPid, TimeSpan timeout, CancellationToken ct)
    {
        var fullName = pipeName.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
            ? pipeName
            : $@"\\.\pipe\{pipeName}";

        // FILE_READ_DATA (0x1) | FILE_WRITE_DATA (0x2) | FILE_READ_ATTRIBUTES (0x80)
        // | FILE_WRITE_ATTRIBUTES (0x100) | SYNCHRONIZE (0x100000) — 严格落入服务态 0x00120183 内
        const uint pipeClientAccess = 0x00100183u;
        const uint securitySqosPresent = 0x00100000u;
        const uint securityIdentification = 0x00010000u;
        var flags = FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OVERLAPPED
            | (FILE_FLAGS_AND_ATTRIBUTES)(securitySqosPresent | securityIdentification);

        var deadline = Environment.TickCount64 + (long)Math.Max(1, timeout.TotalMilliseconds);
        SafePipeHandle? safeHandle = null;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var h = PInvoke.CreateFile(
                fullName,
                pipeClientAccess,
                FILE_SHARE_MODE.FILE_SHARE_NONE,
                null,
                FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                flags,
                null);

            if (!h.IsInvalid)
            {
                safeHandle = new SafePipeHandle(h.DangerousGetHandle(), ownsHandle: true);
                h.SetHandleAsInvalid();
                break;
            }

            var err = Marshal.GetLastPInvokeError();
            h.Dispose();

            // ERROR_FILE_NOT_FOUND (2) 或 ERROR_PIPE_BUSY (231)：服务端尚未就绪或忙碌，超时前重试
            if (err is 2 or 231)
            {
                var remaining = deadline - Environment.TickCount64;
                if (remaining <= 0)
                {
                    throw new TimeoutException($"Timed out connecting to pipe '{pipeName}' (win32={err}).");
                }

                await Task.Delay((int)Math.Min(50, remaining), ct).ConfigureAwait(false);
                continue;
            }

            if (err == 5)
            {
                throw new UnauthorizedAccessException($"Access to the pipe '{pipeName}' is denied (win32=5).");
            }

            throw new IOException($"Failed to connect to pipe '{pipeName}' (win32={err}).");
        }

        NamedPipeClientStream? pipe = null;
        try
        {
            pipe = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safeHandle);
            Verify(pipe, expectedGuardPid, pipeName);
            return pipe;
        }
        catch
        {
            if (pipe != null)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                safeHandle.Dispose();
            }

            throw;
        }
    }
}
