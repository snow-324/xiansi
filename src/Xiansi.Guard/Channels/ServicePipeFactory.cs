using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Storage.FileSystem;
using Windows.Win32.System.Pipes;

namespace Xiansi.Guard.Channels;

/// <summary>
/// 服务态与加固命名管道构造器（ADR-036 第 3 节、S5 实证）：
/// - 显式 SDDL：Owner = 服务 SID，DACL 拒绝 NETWORK(NU)/ANONYMOUS(AN)，对用户 SID 仅授 <c>0x00120183</c>
///   （剥离 <c>FILE_CREATE_PIPE_INSTANCE (0x0004)</c> 与 <c>WRITE_DAC (0x00040000)</c>），SACL 为 Medium IL + NO_WRITE_UP；
/// - 首实例强制 <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c>，全部实例强制 <c>PIPE_REJECT_REMOTE_CLIENTS</c>。
/// </summary>
public static unsafe class ServicePipeFactory
{
    private const uint PIPE_ACCESS_DUPLEX = 0x00000003u;
    private const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000u;
    private const uint FILE_FLAG_OVERLAPPED = 0x40000000u;
    private const uint PIPE_TYPE_BYTE = 0x00000000u;
    private const uint PIPE_READMODE_BYTE = 0x00000000u;
    private const uint PIPE_WAIT = 0x00000000u;
    private const uint PIPE_REJECT_REMOTE_CLIENTS = 0x00000008u;

    public static string BuildServicePipeSddl(string serverSid, string allowedUserSid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serverSid);
        ArgumentException.ThrowIfNullOrWhiteSpace(allowedUserSid);
        if (string.Equals(serverSid, allowedUserSid, StringComparison.OrdinalIgnoreCase))
        {
            return $"O:{serverSid}D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;{serverSid})S:(ML;;NW;;;ME)";
        }

        return $"O:{serverSid}D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;{serverSid})(A;;0x00120183;;;{allowedUserSid})S:(ML;;NW;;;ME)";
    }

    public static NamedPipeServerStream CreateHardenedServer(
        string pipeName,
        bool first,
        string serverSid,
        string allowedUserSid,
        uint maxInstances = 16)
    {
        var sddl = BuildServicePipeSddl(serverSid, allowedUserSid);
        var fullName = pipeName.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
            ? pipeName
            : $@"\\.\pipe\{pipeName}";

        PSECURITY_DESCRIPTOR pSd = default;
        fixed (char* pSddl = sddl)
        {
            if (!PInvoke.ConvertStringSecurityDescriptorToSecurityDescriptor(
                new PCWSTR(pSddl),
                PInvoke.SDDL_REVISION_1,
                &pSd,
                null))
            {
                throw new IOException($"ConvertStringSecurityDescriptorToSecurityDescriptor failed: win32={Marshal.GetLastPInvokeError()}");
            }
        }

        try
        {
            var sa = new SECURITY_ATTRIBUTES
            {
                nLength = (uint)sizeof(SECURITY_ATTRIBUTES),
                lpSecurityDescriptor = pSd.Value,
                bInheritHandle = false,
            };

            var openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0u);
            var pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

            HANDLE hPipe;
            fixed (char* pName = fullName)
            {
                hPipe = PInvoke.CreateNamedPipe(
                    new PCWSTR(pName),
                    (FILE_FLAGS_AND_ATTRIBUTES)openMode,
                    (NAMED_PIPE_MODE)pipeMode,
                    maxInstances,
                    65536,
                    65536,
                    5000,
                    &sa);
            }

            if (hPipe.IsNull || hPipe.Value == (void*)(-1))
            {
                throw new IOException($"CreateNamedPipeW({fullName}, first={first}) failed: win32={Marshal.GetLastPInvokeError()}");
            }

            var safe = new SafePipeHandle((nint)hPipe.Value, ownsHandle: true);
            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, safe);
            }
            catch
            {
                safe.Dispose();
                throw;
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
