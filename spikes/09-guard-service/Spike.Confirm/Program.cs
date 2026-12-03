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
using Windows.Win32.System.LibraryLoader;

namespace Spike.Confirm;

internal static unsafe class Program
{
    // 与 Spike.GuardService 管道 DACL 对齐（不含 FILE_CREATE_PIPE_INSTANCE / WRITE_DAC）
    private const uint PipeClientDesiredAccess = 0x00120183;
    private const uint SECURITY_SQOS_PRESENT = 0x00100000;
    private const uint SECURITY_IMPERSONATION = 0x00020000;

    public static int Main(string[] args)
    {
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.Title = "闲思 M7-0 提权确认窗口（Spike.Confirm）";

        if (OperatingSystem.IsWindowsVersionAtLeast(8))
        {
            PInvoke.SetDefaultDllDirectories(
                LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        }

        string? actionId = null;
        var pipeName = "xiansi-spike";
        var serviceName = "XiansiGuardSpike";

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--action" when i + 1 < args.Length:
                    actionId = args[++i];
                    break;
                case "--pipe" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--service-name" when i + 1 < args.Length:
                    serviceName = args[++i];
                    break;
            }
        }

        // 只允许从命令行接收动作号，绝不从命令行或客户端接收摘要
        if (string.IsNullOrWhiteSpace(actionId))
        {
            Console.Error.WriteLine("[Spike.Confirm] 缺少 --action <actionId> 参数。");
            PauseBeforeExit();
            return 2;
        }

        try
        {
            var (selfSid, isElevated, ilRid) = InspectSelfToken();
            var expectedServiceSid = QueryServiceSid(serviceName);

            Console.WriteLine("============================================================");
            Console.WriteLine("  闲思 M7-0 提权确认窗口（Spike.Confirm）");
            Console.WriteLine("============================================================");
            Console.WriteLine($"  进程 PID      : {Environment.ProcessId}");
            Console.WriteLine($"  当前用户 SID  : {selfSid}");
            Console.WriteLine($"  令牌已提权    : {isElevated}");
            Console.WriteLine($"  完整性级别    : 0x{ilRid:X4} ({DescribeIl(ilRid)})");
            Console.WriteLine($"  目标服务 SID  : {expectedServiceSid}");
            Console.WriteLine("------------------------------------------------------------");

            // 1. 连上管道并核对服务端 Owner SID，再向服务取动作摘要
            var (getResp, ownerSid, serverPid) = CallServiceVerified(
                pipeName,
                expectedServiceSid,
                new { action = "s9_get_action", actionId, callerPid = Environment.ProcessId });

            using (getResp)
            {
                var root = getResp.RootElement;
                if (!root.TryGetProperty("ok", out var okProp) || !okProp.GetBoolean())
                {
                    var err = root.TryGetProperty("error", out var ep) ? ep.GetString() : "unknown";
                    Console.Error.WriteLine($"[Spike.Confirm] 向服务获取动作摘要失败：{err}");
                    PauseBeforeExit();
                    return 3;
                }

                var summary = root.GetProperty("summary").GetString() ?? "(无摘要)";
                var status = root.GetProperty("status").GetString() ?? "unknown";

                Console.WriteLine($"  管道 Owner SID: {ownerSid} (已核对匹配)");
                Console.WriteLine($"  服务进程 PID  : {serverPid}");
                Console.WriteLine($"  动作号        : {actionId}");
                Console.WriteLine($"  当前状态      : {status}");
                Console.WriteLine();
                Console.WriteLine($"  >>> 待确认动作摘要（来自服务）：{summary}");
                Console.WriteLine("============================================================");
                Console.WriteLine();
                Console.Write("请核对以上摘要。输入 y 并回车以确认，输入其他内容取消：");
            }

            var input = Console.ReadLine()?.Trim();
            if (!string.Equals(input, "y", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("[Spike.Confirm] 已取消，未提交确认。");
                Thread.Sleep(1000);
                return 1;
            }

            // 2. 向服务提交确认（服务会校验 TokenElevation + High IL + UserSid）
            var (confirmResp, _, _) = CallServiceVerified(
                pipeName,
                expectedServiceSid,
                new { action = "s9_confirm_action", actionId });

            using (confirmResp)
            {
                var root = confirmResp.RootElement;
                var confirmed = root.TryGetProperty("confirmed", out var cp) && cp.GetBoolean();
                if (confirmed)
                {
                    Console.WriteLine("[Spike.Confirm] 服务已验证提权令牌并标记动作「已确认」。");
                    Thread.Sleep(1500);
                    return 0;
                }

                var err = root.TryGetProperty("error", out var ep) ? ep.GetString() : "unknown";
                var reason = root.TryGetProperty("reason", out var rp) ? rp.GetString() : "";
                Console.Error.WriteLine($"[Spike.Confirm] 服务拒绝确认：{err} ({reason})");
                PauseBeforeExit();
                return 4;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[Spike.Confirm] 发生错误：{ex.GetType().Name}: {ex.Message}");
            PauseBeforeExit();
            return 5;
        }
    }

    private static (JsonDocument Response, string OwnerSid, uint ServerPid) CallServiceVerified(
        string pipeName,
        string expectedServiceSid,
        object requestPayload)
    {
        var pipePath = $@"\\.\pipe\{pipeName}";
        HANDLE hPipe;
        fixed (char* pPath = pipePath)
        {
            hPipe = PInvoke.CreateFile(
                new PCWSTR(pPath),
                PipeClientDesiredAccess,
                FILE_SHARE_MODE.FILE_SHARE_NONE,
                null,
                FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                (FILE_FLAGS_AND_ATTRIBUTES)(SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION),
                HANDLE.Null);
        }

        if (hPipe.IsNull || hPipe.Value == (void*)(-1))
        {
            throw new IOException($"无法连接管道 {pipePath}：win32={Marshal.GetLastPInvokeError()}");
        }

        using var safeHandle = new SafeFileHandle((nint)hPipe.Value, ownsHandle: true);

        // 在发送任何字节前先核对管道 Owner SID
        var ownerSid = GetPipeOwnerSid(hPipe);
        if (!string.Equals(ownerSid, expectedServiceSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException($"管道 Owner SID 不匹配：actual={ownerSid}, expected={expectedServiceSid}");
        }

        uint serverPid = 0;
        PInvoke.GetNamedPipeServerProcessId(hPipe, &serverPid);

        using var stream = new FileStream(safeHandle, FileAccess.ReadWrite, bufferSize: 4096, isAsync: false);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false), bufferSize: 4096, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

        writer.WriteLine(JsonSerializer.Serialize(requestPayload));
        var line = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(line))
        {
            throw new IOException("服务未返回响应。");
        }

        return (JsonDocument.Parse(line), ownerSid, serverPid);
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

    private static (string UserSid, bool IsElevated, uint IlRid) InspectSelfToken()
    {
        HANDLE hToken = HANDLE.Null;
        if (!PInvoke.OpenProcessToken(PInvoke.GetCurrentProcess(), TOKEN_ACCESS_MASK.TOKEN_QUERY, &hToken))
        {
            throw new InvalidOperationException($"OpenProcessToken failed: {Marshal.GetLastPInvokeError()}");
        }

        try
        {
            var userBuf = QueryToken(hToken, TOKEN_INFORMATION_CLASS.TokenUser);
            string sidStr;
            fixed (byte* p = userBuf)
            {
                var tu = (TOKEN_USER*)p;
                PWSTR strSid = default;
                PInvoke.ConvertSidToStringSid(tu->User.Sid, &strSid);
                try
                {
                    sidStr = strSid.Value != null ? strSid.ToString() : "<unknown>";
                }
                finally
                {
                    if (strSid.Value != null)
                    {
                        PInvoke.LocalFree(new HLOCAL(strSid.Value));
                    }
                }
            }

            var elevBuf = QueryToken(hToken, TOKEN_INFORMATION_CLASS.TokenElevation);
            bool isElevated;
            fixed (byte* p = elevBuf)
            {
                isElevated = ((TOKEN_ELEVATION*)p)->TokenIsElevated != 0;
            }

            var ilBuf = QueryToken(hToken, TOKEN_INFORMATION_CLASS.TokenIntegrityLevel);
            uint rid = 0;
            fixed (byte* p = ilBuf)
            {
                var sid = ((TOKEN_MANDATORY_LABEL*)p)->Label.Sid;
                var cnt = PInvoke.GetSidSubAuthorityCount(sid);
                if (cnt != null && *cnt > 0)
                {
                    var sub = PInvoke.GetSidSubAuthority(sid, (uint)(*cnt - 1));
                    if (sub != null)
                    {
                        rid = *sub;
                    }
                }
            }

            return (sidStr, isElevated, rid);
        }
        finally
        {
            PInvoke.CloseHandle(hToken);
        }
    }

    private static byte[] QueryToken(HANDLE hToken, TOKEN_INFORMATION_CLASS cls)
    {
        uint len = 0;
        PInvoke.GetTokenInformation(hToken, cls, null, 0, &len);
        var buf = new byte[len];
        fixed (byte* p = buf)
        {
            if (!PInvoke.GetTokenInformation(hToken, cls, p, len, &len))
            {
                throw new InvalidOperationException($"GetTokenInformation({cls}) failed: {Marshal.GetLastPInvokeError()}");
            }
        }

        return buf;
    }

    private static string QueryServiceSid(string serviceName)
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
            throw new InvalidOperationException($"sc.exe showsid 未返回 S-1-5-80 SID：{stdout}");
        }

        return m.Value;
    }

    private static string DescribeIl(uint rid) => rid switch
    {
        < 0x1000 => "Untrusted",
        < 0x2000 => "Low",
        < 0x2100 => "Medium",
        < 0x3000 => "MediumPlus",
        < 0x4000 => "High",
        < 0x5000 => "System",
        _ => "Protected",
    };

    private static void PauseBeforeExit()
    {
        Console.WriteLine("按回车键退出窗口...");
        Console.ReadLine();
    }
}
