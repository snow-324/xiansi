using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Security.Authorization;
using Windows.Win32.Storage.FileSystem;

namespace Spike.Client;

internal sealed record PipePeerIdentity(string OwnerSid, uint ServerPid);

internal static unsafe class PipeClient
{
    // 明确不含 FILE_CREATE_PIPE_INSTANCE(0x0004) 与 WRITE_DAC(0x00040000)
    private const uint PipeClientDesiredAccess = 0x00120183;
    private const uint SECURITY_SQOS_PRESENT = 0x00100000;
    private const uint SECURITY_IMPERSONATION = 0x00020000;

    public static string QueryServiceSid(string serviceName)
    {
        var psi = new ProcessStartInfo("sc.exe", $"showsid {serviceName}")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("无法启动 sc.exe showsid");
        var stdout = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit(5000);
        var m = Regex.Match(stdout, @"S-1-5-80-[0-9-]+");
        if (!m.Success)
        {
            throw new InvalidOperationException($"sc.exe showsid {serviceName} 未返回 S-1-5-80 SID：{stdout.Trim()}");
        }

        return m.Value;
    }

    public static PipePeerIdentity InspectPipePeer(string pipeName)
    {
        using var h = ConnectRaw(pipeName, out var rawHandle);
        var ownerSid = GetPipeOwnerSid(rawHandle);
        uint serverPid = 0;
        if (!PInvoke.GetNamedPipeServerProcessId(rawHandle, &serverPid))
        {
            throw new IOException($"GetNamedPipeServerProcessId failed: win32={Marshal.GetLastPInvokeError()}");
        }

        return new PipePeerIdentity(ownerSid, serverPid);
    }

    public static (JsonDocument Response, PipePeerIdentity Peer) Call(string pipeName, object request, string? expectedOwnerSid = null)
    {
        using var safeHandle = ConnectRaw(pipeName, out var rawHandle);
        var ownerSid = GetPipeOwnerSid(rawHandle);
        uint serverPid = 0;
        PInvoke.GetNamedPipeServerProcessId(rawHandle, &serverPid);
        var peer = new PipePeerIdentity(ownerSid, serverPid);

        if (expectedOwnerSid != null && !string.Equals(ownerSid, expectedOwnerSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException($"管道 Owner SID 校验失败：actual={ownerSid}, expected={expectedOwnerSid}");
        }

        using var stream = new FileStream(safeHandle, FileAccess.ReadWrite, bufferSize: 4096, isAsync: false);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false), bufferSize: 4096, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

        writer.WriteLine(JsonSerializer.Serialize(request));
        var line = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(line))
        {
            throw new IOException($"管道 {pipeName} 未返回任何响应。");
        }

        return (JsonDocument.Parse(line), peer);
    }

    private static SafeFileHandle ConnectRaw(string pipeName, out HANDLE rawHandle)
    {
        var pipePath = $@"\\.\pipe\{pipeName}";
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        int lastErr = 0;

        while (true)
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
                    (FILE_FLAGS_AND_ATTRIBUTES)(SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION),
                    HANDLE.Null);
            }

            if (!h.IsNull && h.Value != (void*)(-1))
            {
                rawHandle = h;
                return new SafeFileHandle((nint)h.Value, ownsHandle: true);
            }

            lastErr = Marshal.GetLastPInvokeError();
            // ERROR_PIPE_BUSY (231) 短暂重试
            if (lastErr == 231 && DateTimeOffset.UtcNow < deadline)
            {
                Thread.Sleep(50);
                continue;
            }

            throw new IOException($"CreateFileW({pipePath}) failed: win32={lastErr}");
        }
    }

    private static string GetPipeOwnerSid(HANDLE hPipe)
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
