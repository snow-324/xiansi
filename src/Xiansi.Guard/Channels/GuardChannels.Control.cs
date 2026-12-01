using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;

namespace Xiansi.Guard.Channels;

/// <summary>控制通道的执行结果（写进 Guard 标准输出的确认行和审计）。</summary>
public sealed record ControlResult(bool Ok, string Code, int? OldPid = null, int Dropped = 0);

/// <summary>
/// 对端重新登记（ADR-021，总方案第 21 节第 34 条）。大脑或 Shell 重启后，Supervisor 经 Guard 的标准输入（继承的匿名管道）
/// 发来新的 PID 和令牌。新登记生效时：旧连接立即断开、旧令牌立即作废、旧登记的进程句柄关闭。
/// 本文件只新增，不改 M1 已有逻辑；<see cref="GuardChannels"/> 里只有极小的钩子（partial、令牌与连接的取用点）。
/// </summary>
public sealed partial class GuardChannels
{
    private readonly object _ctl = new();
    private readonly Dictionary<PeerRole, long> _gen = [];
    private readonly Dictionary<PeerRole, byte[]> _tok = [];
    private readonly Dictionary<PeerRole, int> _pid = [];
    private readonly Dictionary<PeerRole, List<NamedPipeServerStream>> _live = [];

    private void InitControl()
    {
        foreach (var r in new[] { PeerRole.Brain, PeerRole.Shell })
        {
            _gen[r] = 0;
            _live[r] = [];
        }

        _tok[PeerRole.Brain] = _o.McpToken;
        _tok[PeerRole.Shell] = _o.ApprovalToken;
    }

    /// <summary>记下启动时登记的两个 PID（用于审计里写明「旧 PID」）。</summary>
    public void SeedPids(int brainPid, int shellPid)
    {
        lock (_ctl)
        {
            _pid[PeerRole.Brain] = brainPid;
            _pid[PeerRole.Shell] = shellPid;
        }
    }

    private (byte[] Token, long Gen) Snapshot(PeerRole role)
    {
        lock (_ctl)
        {
            return (_tok[role], _gen[role]);
        }
    }

    /// <summary>握手通过之后登记这条连接；登记代数已变（期间发生了重新登记）就拒绝。</summary>
    private bool TryTrack(PeerRole role, NamedPipeServerStream pipe, long gen)
    {
        lock (_ctl)
        {
            if (_gen[role] != gen)
            {
                return false;
            }

            var live = _live[role];
            live.RemoveAll(p => !p.IsConnected);
            live.Add(pipe);
            return true;
        }
    }

    /// <summary>登记（或替换）一个角色的对端：新 PID + 新令牌；旧连接断开、旧令牌作废。</summary>
    public ControlResult RegisterPeer(PeerRole role, int pid, byte[] token)
    {
        if (pid == Environment.ProcessId)
        {
            return new ControlResult(false, "pid_is_guard");
        }

        using var probe = PeerInspector.OpenProcess(pid);
        if (probe == null)
        {
            return new ControlResult(false, "process_not_found");
        }

        if (HasExited(probe))
        {
            return new ControlResult(false, "process_exited");
        }

        lock (_ctl)
        {
            var other = role == PeerRole.Brain ? PeerRole.Shell : PeerRole.Brain;
            if (_pid.TryGetValue(other, out var otherPid) && otherPid == pid)
            {
                return new ControlResult(false, "pid_in_use_by_other_role");
            }

            if (_tok[other].AsSpan().SequenceEqual(token))
            {
                return new ControlResult(false, "token_reused");
            }

            try
            {
                _peers.Register(role, pid);
            }
            catch (InvalidOperationException)
            {
                return new ControlResult(false, "process_not_found");
            }

            _pid.TryGetValue(role, out var old);
            _tok[role] = token;
            _gen[role]++;
            _pid[role] = pid;
            var dropped = DropLive(role);
            return new ControlResult(true, "registered", old == 0 ? null : old, dropped);
        }
    }

    /// <summary>撤销一个角色的登记（对应进程已经退出）：断开连接、令牌作废；之后该角色没有任何进程可以连入，直到重新登记。</summary>
    public ControlResult UnregisterPeer(PeerRole role)
    {
        lock (_ctl)
        {
            _pid.TryGetValue(role, out var old);
            _peers.Unregister(role);
            _tok[role] = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
            _gen[role]++;
            _pid.Remove(role);
            return new ControlResult(true, "unregistered", old == 0 ? null : old, DropLive(role));
        }
    }

    private int DropLive(PeerRole role)
    {
        var live = _live[role];
        var n = 0;
        foreach (var p in live)
        {
            if (p.IsConnected)
            {
                n++;
            }

            try
            {
                p.Dispose();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                // 已经断开
            }
        }

        live.Clear();
        return n;
    }

    private static bool HasExited(SafeProcessHandle h)
    {
        // 进程句柄在进程退出后变为有信号；0 毫秒等待即可判定。不拥有句柄（调用方释放）。
        using var wh = new ManualResetEvent(false) { SafeWaitHandle = new SafeWaitHandle(h.DangerousGetHandle(), ownsHandle: false) };
        return wh.WaitOne(0);
    }
}
