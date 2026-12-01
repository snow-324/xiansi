using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Spike.Mxc;

/// <summary>
/// 手写回退方案：AppContainer + Job Object。
/// 流程：CreateAppContainerProfile → 给 playground/临时目录授读写、给探针和运行时授只读（改 DACL，目录归当前用户所有，无需管理员）
/// → CreateProcessW(CREATE_SUSPENDED, SECURITY_CAPABILITIES, HANDLE_LIST) → 绑 Job（KILL_ON_JOB_CLOSE + UI 限制）→ ResumeThread
/// → 超时则 TerminateJobObject。
/// </summary>
public sealed unsafe class AppContainerRunner : IDisposable
{
    public const string ProfileName = "Xiansi.M0.Spike.FreeZone";
    private readonly nint _sid;
    public string SidString { get; }
    public bool Lpac { get; init; }
    private readonly List<(string path, FileSystemRights rights)> _grants = new();

    public AppContainerRunner()
    {
        int hr = CreateAppContainerProfile(ProfileName, "Xiansi M0 spike", "Xiansi M0 spike free zone", 0, 0, out _sid);
        if (hr == unchecked((int)0x800700B7)) // ALREADY_EXISTS
            hr = DeriveAppContainerSidFromAppContainerName(ProfileName, out _sid);
        if (hr != 0) throw new Win32Exception(hr, $"AppContainer profile hr=0x{hr:X8}");
        SidString = new SecurityIdentifier(_sid).Value;
    }

    public void Grant(string dir, bool write)
    {
        var rights = write ? FileSystemRights.Modify | FileSystemRights.Synchronize : FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        var di = new DirectoryInfo(dir);
        var acl = di.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(SidString), rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(acl);
        _grants.Add((dir, rights));
    }

    public void RevokeAll()
    {
        foreach (var (dir, _) in _grants)
        {
            var di = new DirectoryInfo(dir);
            var acl = di.GetAccessControl();
            acl.PurgeAccessRules(new SecurityIdentifier(SidString));
            di.SetAccessControl(acl);
        }
        _grants.Clear();
    }

    public record Result(int ExitCode, bool TimedOut, string Stdout, long ElapsedMs, string? Error);

    public Result Run(string commandLine, IDictionary<string, string> env, uint timeoutMs, string[] capabilitySids)
    {
        var sw = Stopwatch.StartNew();
        using var outPipe = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        using var inPipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
        nint childOut = outPipe.ClientSafePipeHandle.DangerousGetHandle();
        nint childIn = inPipe.ClientSafePipeHandle.DangerousGetHandle();

        // 能力 SID
        var capSids = capabilitySids.Select(s => { ConvertStringSidToSidW(s, out var p); return p; }).ToArray();
        var caps = (SID_AND_ATTRIBUTES*)Marshal.AllocHGlobal(sizeof(SID_AND_ATTRIBUTES) * Math.Max(1, capSids.Length));
        for (int i = 0; i < capSids.Length; i++) { caps[i].Sid = capSids[i]; caps[i].Attributes = 4; /* SE_GROUP_ENABLED */ }
        var sc = new SECURITY_CAPABILITIES { AppContainerSid = _sid, Capabilities = capSids.Length > 0 ? (nint)caps : 0, CapabilityCount = (uint)capSids.Length };

        nint size = 0;
        int attrCount = Lpac ? 3 : 2;
        InitializeProcThreadAttributeList(0, attrCount, 0, ref size);
        var attrList = Marshal.AllocHGlobal(size);
        if (!InitializeProcThreadAttributeList(attrList, attrCount, 0, ref size)) throw new Win32Exception();
        var handles = stackalloc nint[2] { childOut, childIn };
        uint lpacPolicy = 1; // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
        if (!UpdateProcThreadAttribute(attrList, 0, 0x00020009 /*SECURITY_CAPABILITIES*/, &sc, sizeof(SECURITY_CAPABILITIES), 0, 0)) throw new Win32Exception();
        if (!UpdateProcThreadAttribute(attrList, 0, 0x00020002 /*HANDLE_LIST*/, handles, sizeof(nint) * 2, 0, 0)) throw new Win32Exception();
        if (Lpac && !UpdateProcThreadAttribute(attrList, 0, 0x0002000F /*ALL_APPLICATION_PACKAGES_POLICY*/, &lpacPolicy, sizeof(uint), 0, 0)) throw new Win32Exception();

        var si = new STARTUPINFOEXW();
        si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
        si.StartupInfo.dwFlags = 0x100; // STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput = childIn;
        si.StartupInfo.hStdOutput = childOut;
        si.StartupInfo.hStdError = childOut;
        si.lpAttributeList = attrList;

        var envBlock = new StringBuilder();
        foreach (var kv in env.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase)) envBlock.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        envBlock.Append('\0');

        var job = CreateJob();
        PROCESS_INFORMATION pi;
        const uint flags = 0x00000004 /*SUSPENDED*/ | 0x00080000 /*EXTENDED_STARTUPINFO_PRESENT*/ | 0x00000400 /*UNICODE_ENV*/ | 0x08000000 /*NO_WINDOW*/;
        var cmd = new StringBuilder(commandLine);
        bool ok;
        fixed (char* envp = envBlock.ToString())
            ok = CreateProcessW(null, cmd, 0, 0, true, flags, (nint)envp, Paths.RunTmp, ref si, out pi);
        DeleteProcThreadAttributeList(attrList);
        Marshal.FreeHGlobal(attrList);
        Marshal.FreeHGlobal((nint)caps);
        if (!ok) { CloseHandle(job); return new Result(-1, false, "", sw.ElapsedMilliseconds, "CreateProcessW: " + new Win32Exception().Message); }

        try
        {
            if (!AssignProcessToJobObject(job, pi.hProcess))
            {
                TerminateProcess(pi.hProcess, 1);
                return new Result(-1, false, "", sw.ElapsedMilliseconds, "AssignProcessToJobObject: " + new Win32Exception().Message);
            }
            ResumeThread(pi.hThread);
            outPipe.DisposeLocalCopyOfClientHandle();
            inPipe.DisposeLocalCopyOfClientHandle();
            inPipe.Dispose(); // 子进程 stdin 立即 EOF
            var readTask = Task.Run(() => new StreamReader(outPipe, Encoding.UTF8).ReadToEnd());
            uint w = WaitForSingleObject(pi.hProcess, timeoutMs);
            bool timedOut = w == 0x102;
            if (timedOut) TerminateJobObject(job, 0xDEAD);
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, out uint code);
            readTask.Wait(5000);
            return new Result((int)code, timedOut, readTask.IsCompletedSuccessfully ? readTask.Result : "", sw.ElapsedMilliseconds, null);
        }
        finally
        {
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(job);
            foreach (var s in capSids) LocalFree(s);
        }
    }

    private static nint CreateJob()
    {
        var h = CreateJobObjectW(0, null);
        var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        ext.BasicLimitInformation.LimitFlags = 0x2000 /*KILL_ON_JOB_CLOSE*/ | 0x400 /*DIE_ON_UNHANDLED_EXCEPTION*/ | 0x200 /*JOB_MEMORY*/;
        ext.JobMemoryLimit = (nuint)(1024UL * 1024 * 1024);
        if (!SetInformationJobObject(h, 9, &ext, sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION))) throw new Win32Exception();
        uint ui = 0xFF; // JOB_OBJECT_UILIMIT_ALL：桌面、显示设置、注销、全局原子、句柄、读写剪贴板、系统参数
        if (!SetInformationJobObject(h, 4, &ui, sizeof(uint))) throw new Win32Exception();
        return h;
    }

    public void Dispose()
    {
        try { RevokeAll(); } catch { }
        FreeSid(_sid);
    }

    public static int DeleteProfile() => DeleteAppContainerProfile(ProfileName);

    // ---- P/Invoke ----
    [StructLayout(LayoutKind.Sequential)] struct SID_AND_ATTRIBUTES { public nint Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] struct SECURITY_CAPABILITIES { public nint AppContainerSid; public nint Capabilities; public uint CapabilityCount; public uint Reserved; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFOW
    {
        public int cb; public nint lpReserved, lpDesktop, lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2; public nint lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEXW { public STARTUPINFOW StartupInfo; public nint lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public nint hProcess, hThread; public uint dwProcessId, dwThreadId; }
    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public nuint MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public nuint Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public nuint ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }

    [DllImport("userenv", CharSet = CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string desc, nint caps, uint count, out nint sid);
    [DllImport("userenv", CharSet = CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name, out nint sid);
    [DllImport("userenv", CharSet = CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32")] static extern nint FreeSid(nint sid);
    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertStringSidToSidW(string s, out nint sid);
    [DllImport("kernel32")] static extern nint LocalFree(nint p);
    [DllImport("kernel32", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(nint list, int count, int flags, ref nint size);
    [DllImport("kernel32", SetLastError = true)] static extern bool UpdateProcThreadAttribute(nint list, uint flags, nint attr, void* value, nint size, nint prev, nint ret);
    [DllImport("kernel32")] static extern void DeleteProcThreadAttributeList(nint list);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string? app, StringBuilder cmd, nint pa, nint ta, bool inherit, uint flags, nint env, string cwd, ref STARTUPINFOEXW si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern nint CreateJobObjectW(nint a, string? n);
    [DllImport("kernel32", SetLastError = true)] static extern bool SetInformationJobObject(nint h, int c, void* i, int l);
    [DllImport("kernel32", SetLastError = true)] static extern bool AssignProcessToJobObject(nint j, nint p);
    [DllImport("kernel32", SetLastError = true)] static extern bool TerminateJobObject(nint j, uint code);
    [DllImport("kernel32", SetLastError = true)] static extern bool TerminateProcess(nint p, uint code);
    [DllImport("kernel32")] static extern uint ResumeThread(nint t);
    [DllImport("kernel32")] static extern uint WaitForSingleObject(nint h, uint ms);
    [DllImport("kernel32")] static extern bool GetExitCodeProcess(nint h, out uint code);
    [DllImport("kernel32")] static extern bool CloseHandle(nint h);
}
