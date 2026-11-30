using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace Xiansi.Guard.Channels;

public enum PeerRole
{
    Brain,
    Shell,
}

/// <summary>管道对端进程的事实（由 Guard 自己查，客户端无法伪造）。</summary>
public sealed record PeerFacts(int Pid, uint SessionId, long CreationFileTime, string? Image, bool IsAppContainer, int IntegrityRid, string? UserSid);

/// <summary>
/// 登记过的对端进程（大脑、Shell）。登记时打开并一直持有进程句柄：句柄不关，PID 就不会被系统复用，
/// 再配合创建时间比对，防止「原进程退出后别的进程拿到同一个 PID」。
/// 登记只能由启动 Guard 的父进程（M2 的 Supervisor）经标准输入完成；M1 测试里直接调用。
/// </summary>
public sealed class PeerRegistry : IDisposable
{
    private readonly Dictionary<PeerRole, (int Pid, long Created, SafeProcessHandle Handle)> _peers = [];
    private readonly object _lock = new();

    public void Register(PeerRole role, int pid)
    {
        var h = PeerInspector.OpenProcess(pid) ?? throw new InvalidOperationException($"cannot open process {pid}");
        var created = PeerInspector.CreationTime(h);
        lock (_lock)
        {
            if (_peers.TryGetValue(role, out var old))
            {
                old.Handle.Dispose();
            }

            _peers[role] = (pid, created, h);
        }
    }

    public void Unregister(PeerRole role)
    {
        lock (_lock)
        {
            if (_peers.Remove(role, out var old))
            {
                old.Handle.Dispose();
            }
        }
    }

    /// <summary>对端是否就是登记的那个进程。返回 null 表示通过，否则返回拒绝原因。</summary>
    public string? Check(PeerRole role, PeerFacts f)
    {
        lock (_lock)
        {
            if (!_peers.TryGetValue(role, out var p))
            {
                return "peer_not_registered";
            }

            if (p.Pid != f.Pid)
            {
                return "peer_pid_mismatch";
            }

            if (p.Created != f.CreationFileTime)
            {
                return "peer_pid_reused";
            }
        }

        if (f.SessionId != PeerInspector.CurrentSessionId)
        {
            return "peer_other_session";
        }

        if (f.IsAppContainer)
        {
            return "peer_appcontainer";
        }

        if (f.IntegrityRid < 0x2000)
        {
            return "peer_low_integrity";
        }

        return f.UserSid != PeerInspector.CurrentUserSid ? "peer_other_user" : null;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            foreach (var p in _peers.Values)
            {
                p.Handle.Dispose();
            }

            _peers.Clear();
        }
    }
}

/// <summary>管道 ACL 与对端进程检查（Win32）。</summary>
public static unsafe class PeerInspector
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SYNCHRONIZE = 0x00100000;

    public static uint CurrentSessionId { get; } = GetSession((uint)Environment.ProcessId);

    public static string CurrentUserSid { get; } = WindowsIdentity.GetCurrent().User!.Value;

    /// <summary>
    /// 管道安全描述符：只允许当前用户（读写 + 建新实例），显式拒绝 NETWORK 登录。
    /// 没有 ALL APPLICATION PACKAGES，也没有任何 AppContainer SID，所以 MXC 容器里的进程打不开。
    /// </summary>
    public static PipeSecurity CreatePipeSecurity()
    {
        var ps = new PipeSecurity();
        var me = WindowsIdentity.GetCurrent().User!;
        ps.SetOwner(me);
        ps.AddAccessRule(new PipeAccessRule(me, PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance | PipeAccessRights.Synchronize, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        ps.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        return ps;
    }

    public static NamedPipeServerStream CreateServer(string name, bool first)
    {
        var opts = PipeOptions.Asynchronous | PipeOptions.WriteThrough;
        if (first)
        {
            // 第一个实例必须由 Guard 创建：防止别的进程抢先占用这个管道名冒充 Guard
            opts |= PipeOptions.FirstPipeInstance;
        }

        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, opts, 64 * 1024, 64 * 1024, CreatePipeSecurity());
    }

    public static PeerFacts Inspect(NamedPipeServerStream pipe)
    {
        if (!PInvoke.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
        {
            throw new IOException("GetNamedPipeClientProcessId failed: " + Marshal.GetLastPInvokeError());
        }

        PInvoke.GetNamedPipeClientSessionId(pipe.SafePipeHandle, out var session);
        using var h = OpenProcess((int)pid);
        if (h == null)
        {
            return new PeerFacts((int)pid, session, 0, null, true, 0, null);
        }

        var (isAc, rid, sid) = TokenFacts(h);
        return new PeerFacts((int)pid, session, CreationTime(h), Image(h), isAc, rid, sid);
    }

    public static SafeProcessHandle? OpenProcess(int pid)
    {
        var h = PInvoke.OpenProcess((PROCESS_ACCESS_RIGHTS)(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE), false, (uint)pid);
        return h.IsNull ? null : new SafeProcessHandle((nint)h.Value, ownsHandle: true);
    }

    public static long CreationTime(SafeProcessHandle h)
    {
        if (!PInvoke.GetProcessTimes(h, out var c, out _, out _, out _))
        {
            return 0;
        }

        return ((long)c.dwHighDateTime << 32) | (uint)c.dwLowDateTime;
    }

    private static string? Image(SafeProcessHandle h)
    {
        Span<char> buf = stackalloc char[1024];
        uint size = (uint)buf.Length;
        return PInvoke.QueryFullProcessImageName(h, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, buf, ref size) ? new string(buf[..(int)size]) : null;
    }

    private static (bool IsAppContainer, int IntegrityRid, string? Sid) TokenFacts(SafeProcessHandle h)
    {
        if (!PInvoke.OpenProcessToken(h, TOKEN_ACCESS_MASK.TOKEN_QUERY, out var tok))
        {
            // 查不了令牌就当最不可信处理
            return (true, 0, null);
        }

        using (tok)
        {
            uint isAc = 1;
            PInvoke.GetTokenInformation(tok, TOKEN_INFORMATION_CLASS.TokenIsAppContainer, &isAc, sizeof(uint), out _);

            var rid = 0;
            var buf = stackalloc byte[256];
            if (PInvoke.GetTokenInformation(tok, TOKEN_INFORMATION_CLASS.TokenIntegrityLevel, buf, 256, out _))
            {
                var label = (TOKEN_MANDATORY_LABEL*)buf;
                var psid = label->Label.Sid;
                var count = *PInvoke.GetSidSubAuthorityCount(psid);
                rid = (int)*PInvoke.GetSidSubAuthority(psid, (uint)(count - 1));
            }

            string? sid = null;
            var ubuf = stackalloc byte[256];
            if (PInvoke.GetTokenInformation(tok, TOKEN_INFORMATION_CLASS.TokenUser, ubuf, 256, out _))
            {
                var user = (TOKEN_USER*)ubuf;
                sid = new SecurityIdentifier((nint)user->User.Sid.Value).Value;
            }

            return (isAc != 0, rid, sid);
        }
    }

    private static uint GetSession(uint pid) => PInvoke.ProcessIdToSessionId(pid, out var s) ? s : uint.MaxValue;
}
