using System.IO.Pipes;
using System.Runtime.InteropServices;
using Windows.Win32;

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

    /// <summary>连接并核对；核对失败时先断开再抛异常，绝不写任何字节。</summary>
    public static async Task<NamedPipeClientStream> ConnectVerifiedAsync(string pipeName, int expectedGuardPid, TimeSpan timeout, CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            await pipe.ConnectAsync(cts.Token).ConfigureAwait(false);
            Verify(pipe, expectedGuardPid, pipeName);
            return pipe;
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
