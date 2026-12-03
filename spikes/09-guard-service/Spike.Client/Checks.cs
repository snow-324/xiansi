using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Storage.FileSystem;
using Windows.Win32.System.EventLog;
using Windows.Win32.System.Pipes;
using Windows.Win32.System.Services;
using Windows.Win32.System.Threading;
using Windows.Win32.UI.Shell;

namespace Spike.Client;

internal static unsafe class Checks
{
    private const string EventSourceName = "Xiansi.Guard.Spike";
    private const int MaxTotalEventLogWrites = 9; // 严格 <= 10 条上限（留 1 条安全余量）
    private const string EventBudgetFile = @"D:\Xiansi\_spike\m7-0\results\eventlog-write-count.txt";

    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_CONFIG = 0x0001;
    private const uint SERVICE_CHANGE_CONFIG = 0x0002;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_STOP = 0x0020;
    private const uint SERVICE_PAUSE_CONTINUE = 0x0040;
    private const uint SERVICE_USER_DEFINED_CONTROL = 0x0100;
    private const uint DELETE = 0x00010000;
    private const uint WRITE_DAC = 0x00040000;

    private const uint FILE_LIST_DIRECTORY = 0x0001;
    private const uint FILE_WRITE_DATA = 0x0002;
    private const uint PIPE_ACCESS_DUPLEX = 0x00000003;
    private const uint SEE_MASK_NOCLOSEPROCESS = 0x00000040;
    private const int SW_SHOWNORMAL = 1;

    // ------------------------------------------------------------------ S1
    public static CheckRecord RunS1()
    {
        const string keyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        using var key = Registry.LocalMachine.OpenSubKey(keyPath, writable: false);
        if (key == null)
        {
            return new CheckRecord("S1", "环境基线（UAC 注册表只读核查）",
                "EnableLUA=1, ConsentPromptBehaviorAdmin=2, PromptOnSecureDesktop=1",
                "无法打开注册表项", false, $"只读打开 HKLM\\{keyPath} 失败");
        }

        var enableLua = key.GetValue("EnableLUA");
        var consent = key.GetValue("ConsentPromptBehaviorAdmin");
        var secureDesktop = key.GetValue("PromptOnSecureDesktop");

        var ok = Equals(enableLua, 1) && Equals(consent, 2) && Equals(secureDesktop, 1);
        var actual = $"EnableLUA={enableLua ?? "null"}, ConsentPromptBehaviorAdmin={consent ?? "null"}, PromptOnSecureDesktop={secureDesktop ?? "null"}";
        var detail = ok
            ? "已达到「始终通知 + 安全桌面」最高档 UAC 基线（未修改注册表）。"
            : "未达到最高档 UAC 基线；程序未修改注册表。请在「用户账户控制设置」中将滑块拉到最高档（始终通知）。";

        return new CheckRecord("S1", "环境基线（UAC 注册表只读核查）",
            "EnableLUA=1, ConsentPromptBehaviorAdmin=2, PromptOnSecureDesktop=1（始终通知 + 安全桌面）",
            actual, ok, detail);
    }

    // ------------------------------------------------------------------ S2
    public static List<CheckRecord> RunS2(string resultsDir, string serviceName, string expectedServiceSid)
    {
        var items = new List<CheckRecord>();
        var identityPath = Path.Combine(resultsDir, "service-identity.json");
        if (!File.Exists(identityPath))
        {
            items.Add(new CheckRecord("S2", "服务身份自报",
                "service-identity.json 存在且满足 SID/Session 0/特权裁剪",
                "未找到 service-identity.json", false,
                $"文件不存在：{identityPath}。请确认服务已启动且结果目录已授予服务 SID 写权限。"));
            return items;
        }

        using var doc = JsonDocument.Parse(File.ReadAllText(identityPath, Encoding.UTF8));
        var root = doc.RootElement;
        var userSid = root.GetProperty("userSid").GetString() ?? "";
        var userName = root.TryGetProperty("userName", out var un) ? un.GetString() : null;
        var sessionId = root.GetProperty("sessionId").GetUInt32();
        var pid = root.GetProperty("processId").GetUInt32();
        var ilObj = root.GetProperty("integrityLevel");
        var ilRid = ilObj.GetProperty("rid").GetUInt32();
        var ilHex = ilObj.GetProperty("hex").GetString() ?? "";
        var ilName = ilObj.GetProperty("name").GetString() ?? "";
        var profileDir = root.GetProperty("profileDir").GetString() ?? "";
        var tempPath = root.GetProperty("tempPath").GetString() ?? "";

        var privNames = new List<string>();
        var privDetails = new List<string>();
        foreach (var p in root.GetProperty("privileges").EnumerateArray())
        {
            var n = p.GetProperty("name").GetString() ?? "";
            var en = p.GetProperty("enabled").GetBoolean();
            privNames.Add(n);
            privDetails.Add($"{n}(enabled={en})");
        }

        var groupCount = root.GetProperty("groups").GetArrayLength();

        var sidOk = string.Equals(userSid, expectedServiceSid, StringComparison.OrdinalIgnoreCase);
        items.Add(new CheckRecord("S2.1", "服务身份：用户 SID",
            $"等于 sc showsid {serviceName} ({expectedServiceSid})",
            $"{userSid} ({userName ?? "未解析名称"})",
            sidOk,
            $"PID={pid}, 所在组数={groupCount}, IL={ilHex}({ilRid}, {ilName}), Profile={profileDir}, TEMP={tempPath}"));

        items.Add(new CheckRecord("S2.2", "服务身份：会话号与完整性级别",
            "Session 0（并记录精确完整性级别数值）",
            $"Session={sessionId}, IL={ilHex} ({ilRid} / {ilName})",
            sessionId == 0,
            $"完整自报文件：{identityPath}"));

        var expectedPrivs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "SeChangeNotifyPrivilege",
            "SeImpersonatePrivilege",
        };
        var actualPrivSet = new HashSet<string>(privNames, StringComparer.OrdinalIgnoreCase);
        var privsOk = actualPrivSet.SetEquals(expectedPrivs);
        items.Add(new CheckRecord("S2.3", "服务身份：特权裁剪",
            "仅包含 SeChangeNotifyPrivilege 和 SeImpersonatePrivilege",
            string.Join(", ", privDetails),
            privsOk,
            privsOk ? "特权集合与 sc privs 裁剪预期完全一致。" : $"实际特权共 {privNames.Count} 项：{string.Join(", ", privDetails)}"));

        return items;
    }

    // ------------------------------------------------------------------ S3
    public static List<CheckRecord> RunS3(string dataDir, string resultsDir)
    {
        var items = new List<CheckRecord>();
        var historyPath = Path.Combine(resultsDir, "dpapi-history.jsonl");
        if (!File.Exists(historyPath))
        {
            items.Add(new CheckRecord("S3.1", "DPAPI 服务启动解密历史",
                "首次加密及每次启动（含重启服务与重启电脑）均解密成功且哈希一致",
                "未找到 dpapi-history.jsonl", false, $"缺少文件：{historyPath}"));
        }
        else
        {
            var lines = File.ReadAllLines(historyPath, Encoding.UTF8).Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
            var total = lines.Count;
            var okCount = 0;
            var pids = new HashSet<int>();
            var bootBuckets = new HashSet<string>();
            var details = new List<string>();
            foreach (var line in lines)
            {
                using var d = JsonDocument.Parse(line);
                var r = d.RootElement;
                var ev = r.GetProperty("event").GetString() ?? "";
                var decOk = r.GetProperty("decryptOk").GetBoolean();
                var hashOk = r.GetProperty("hashMatch").GetBoolean();
                var err = r.GetProperty("win32Error").GetInt32();
                var pid = r.GetProperty("pid").GetInt32();
                var boot = r.TryGetProperty("estimatedBootUtc", out var bp) ? bp.GetString() ?? "" : "";
                pids.Add(pid);
                if (boot.Length >= 16)
                {
                    bootBuckets.Add(boot[..16]); // 精确到分钟以区分重启电脑
                }

                if (decOk && hashOk)
                {
                    okCount++;
                }

                details.Add($"{ev}(pid={pid}, ok={decOk}, hashMatch={hashOk}, err={err}, boot={boot})");
            }

            var allOk = total > 0 && okCount == total;
            items.Add(new CheckRecord("S3.1", "DPAPI 服务启动解密（含跨重启累计记录）",
                "每次启动均解密成功且明文 SHA-256 一致",
                $"共 {total} 次启动记录（{pids.Count} 个 PID，约 {bootBuckets.Count} 次系统启动），成功 {okCount}/{total}",
                allOk,
                string.Join("；", details)));
        }

        // S3.2：普通用户尝试直读 D:\XiansiGuardSpike\state\dpapi.bin
        var dpapiPath = Path.Combine(dataDir, "state", "dpapi.bin");
        try
        {
            _ = File.ReadAllBytes(dpapiPath);
            items.Add(new CheckRecord("S3.2", "DPAPI 密文文件隔离（普通用户直读）",
                "拒绝访问（ACCESS_DENIED）",
                "竟然读取成功！", false, $"普通用户成功读取了 {dpapiPath}，目录 ACL 未能隔离。"));
        }
        catch (UnauthorizedAccessException ex)
        {
            items.Add(new CheckRecord("S3.2", "DPAPI 密文文件隔离（普通用户直读）",
                "拒绝访问（ACCESS_DENIED）",
                $"已拒绝（UnauthorizedAccessException, hr=0x{ex.HResult:X8}）", true, ex.Message));
        }
        catch (Exception ex)
        {
            items.Add(new CheckRecord("S3.2", "DPAPI 密文文件隔离（普通用户直读）",
                "拒绝访问（ACCESS_DENIED）",
                $"{ex.GetType().Name}: {ex.Message}", false, $"非预期异常，请核查 {dpapiPath} 是否存在。"));
        }

        // S3.3：普通用户用自己的 DPAPI 解密副本
        var copyPath = Path.Combine(resultsDir, "dpapi-copy.bin");
        if (!File.Exists(copyPath))
        {
            items.Add(new CheckRecord("S3.3", "DPAPI 跨账户隔离（普通用户解密密文副本）",
                "解密失败", "未找到密文副本 dpapi-copy.bin", false, $"缺少文件：{copyPath}"));
        }
        else
        {
            var cipher = File.ReadAllBytes(copyPath);
            var ok = DpapiClientHelper.TryUnprotect(cipher, out _, out var err);
            items.Add(new CheckRecord("S3.3", "DPAPI 跨账户隔离（普通用户解密密文副本）",
                "解密失败（普通用户解不开服务账户 DPAPI 密文）",
                ok ? "竟然解密成功！" : $"解密失败（win32={err} / 0x{err:X8}）",
                !ok,
                ok ? "严重：普通用户解开了服务密文，请检查是否误加了 CRYPTPROTECT_LOCAL_MACHINE。" : $"验证通过：仅拿到密文本身也无法在普通用户上下文解开（win32={err}）。"));
        }

        return items;
    }

    // ------------------------------------------------------------------ S4
    public static List<CheckRecord> RunS4(string serviceName, string dataDir, string pipeName, uint knownServicePid)
    {
        var items = new List<CheckRecord>();

        // S4.1 & S4.2：SCM 服务控制权限
        var scm = PInvoke.OpenSCManager(new PCWSTR(null), new PCWSTR(null), SC_MANAGER_CONNECT);
        uint servicePid = knownServicePid;
        if (scm.IsNull)
        {
            var err = Marshal.GetLastPInvokeError();
            items.Add(new CheckRecord("S4.1", "服务对象防护（OpenSCManager）",
                "打开 SCM 并测试各项服务访问权限", $"OpenSCManagerW 失败：win32={err}", false, "无法连接 SCM"));
        }
        else
        {
            try
            {
                var denyRights = new (string Name, uint Mask)[]
                {
                    ("SERVICE_STOP", SERVICE_STOP),
                    ("SERVICE_CHANGE_CONFIG", SERVICE_CHANGE_CONFIG),
                    ("WRITE_DAC", WRITE_DAC),
                    ("DELETE", DELETE),
                    ("SERVICE_PAUSE_CONTINUE", SERVICE_PAUSE_CONTINUE),
                    ("SERVICE_USER_DEFINED_CONTROL", SERVICE_USER_DEFINED_CONTROL),
                };

                var allDenied = true;
                var denySummary = new List<string>();
                foreach (var (name, mask) in denyRights)
                {
                    SC_HANDLE hSvc;
                    fixed (char* pName = serviceName)
                    {
                        hSvc = PInvoke.OpenService(scm, new PCWSTR(pName), mask);
                    }

                    if (!hSvc.IsNull)
                    {
                        PInvoke.CloseServiceHandle(hSvc);
                        allDenied = false;
                        denySummary.Add($"{name}=ALLOWED(!)");
                    }
                    else
                    {
                        var err = Marshal.GetLastPInvokeError();
                        if (err != 5)
                        {
                            allDenied = false;
                        }

                        denySummary.Add($"{name}=DENIED(win32={err})");
                    }
                }

                items.Add(new CheckRecord("S4.1", "服务控制攻击防护（OpenServiceW）",
                    "SERVICE_STOP / CHANGE_CONFIG / WRITE_DAC / DELETE / PAUSE_CONTINUE / USER_DEFINED_CONTROL 均返回 ERROR_ACCESS_DENIED(5)",
                    allDenied ? "全部 6 项均被拒绝 (win32=5)" : "存在未按预期拒绝的项",
                    allDenied,
                    string.Join("；", denySummary)));

                // 只读查询权限：预期允许
                var allowRights = new (string Name, uint Mask)[]
                {
                    ("SERVICE_QUERY_STATUS", SERVICE_QUERY_STATUS),
                    ("SERVICE_QUERY_CONFIG", SERVICE_QUERY_CONFIG),
                };
                var allAllowed = true;
                var allowSummary = new List<string>();
                foreach (var (name, mask) in allowRights)
                {
                    SC_HANDLE hSvc;
                    fixed (char* pName = serviceName)
                    {
                        hSvc = PInvoke.OpenService(scm, new PCWSTR(pName), mask);
                    }

                    if (!hSvc.IsNull)
                    {
                        if (mask == SERVICE_QUERY_STATUS && servicePid == 0)
                        {
                            SERVICE_STATUS_PROCESS ssp = default;
                            uint needed = 0;
                            if (PInvoke.QueryServiceStatusEx(hSvc, SC_STATUS_TYPE.SC_STATUS_PROCESS_INFO, (byte*)&ssp, (uint)sizeof(SERVICE_STATUS_PROCESS), &needed))
                            {
                                servicePid = ssp.dwProcessId;
                            }
                        }

                        PInvoke.CloseServiceHandle(hSvc);
                        allowSummary.Add($"{name}=ALLOWED");
                    }
                    else
                    {
                        var err = Marshal.GetLastPInvokeError();
                        allAllowed = false;
                        allowSummary.Add($"{name}=DENIED(win32={err})");
                    }
                }

                items.Add(new CheckRecord("S4.2", "服务只读查询权限（QUERY_STATUS / QUERY_CONFIG）",
                    "允许查询状态与配置",
                    allAllowed ? "两项均允许" : "存在被拒绝项",
                    allAllowed,
                    string.Join("；", allowSummary) + $"；服务 PID={servicePid}"));
            }
            finally
            {
                PInvoke.CloseServiceHandle(scm);
            }
        }

        // S4.3：数据目录防护（读列表、建文件、改目录名、申请 WRITE_DAC）
        var dirResults = new List<string>();
        var dirAllDenied = true;

        // 1) 读/列目录
        {
            HANDLE h;
            fixed (char* p = dataDir)
            {
                h = PInvoke.CreateFile(new PCWSTR(p), FILE_LIST_DIRECTORY,
                    FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE,
                    null, FILE_CREATION_DISPOSITION.OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS, HANDLE.Null);
            }

            if (!h.IsNull && h.Value != (void*)(-1))
            {
                PInvoke.CloseHandle(h);
                dirAllDenied = false;
                dirResults.Add("列目录=ALLOWED(!)");
            }
            else
            {
                var err = Marshal.GetLastPInvokeError();
                if (err != 5) dirAllDenied = false;
                dirResults.Add($"列目录=DENIED(win32={err})");
            }
        }

        // 2) 新建文件
        {
            var probeFile = Path.Combine(dataDir, "intruder-probe.txt");
            HANDLE h;
            fixed (char* p = probeFile)
            {
                h = PInvoke.CreateFile(new PCWSTR(p), FILE_WRITE_DATA, FILE_SHARE_MODE.FILE_SHARE_NONE, null,
                    FILE_CREATION_DISPOSITION.CREATE_ALWAYS, 0, HANDLE.Null);
            }

            if (!h.IsNull && h.Value != (void*)(-1))
            {
                PInvoke.CloseHandle(h);
                try { File.Delete(probeFile); } catch { }
                dirAllDenied = false;
                dirResults.Add("新建文件=ALLOWED(!)");
            }
            else
            {
                var err = Marshal.GetLastPInvokeError();
                if (err != 5) dirAllDenied = false;
                dirResults.Add($"新建文件=DENIED(win32={err})");
            }
        }

        // 3) 改目录名
        {
            var renamedDir = dataDir.TrimEnd('\\') + "_hijacked_test";
            bool moved;
            fixed (char* pSrc = dataDir)
            fixed (char* pDst = renamedDir)
            {
                moved = PInvoke.MoveFileEx(new PCWSTR(pSrc), new PCWSTR(pDst), 0);
            }

            if (moved)
            {
                // 立即还原
                fixed (char* pSrc = renamedDir)
                fixed (char* pDst = dataDir)
                {
                    PInvoke.MoveFileEx(new PCWSTR(pSrc), new PCWSTR(pDst), 0);
                }

                dirAllDenied = false;
                dirResults.Add("目录改名=ALLOWED(! 已还原)");
            }
            else
            {
                var err = Marshal.GetLastPInvokeError();
                if (err != 5) dirAllDenied = false;
                dirResults.Add($"目录改名=DENIED(win32={err})");
            }
        }

        // 4) 申请 WRITE_DAC 改 ACL
        {
            HANDLE h;
            fixed (char* p = dataDir)
            {
                h = PInvoke.CreateFile(new PCWSTR(p), WRITE_DAC,
                    FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE,
                    null, FILE_CREATION_DISPOSITION.OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS, HANDLE.Null);
            }

            if (!h.IsNull && h.Value != (void*)(-1))
            {
                PInvoke.CloseHandle(h);
                dirAllDenied = false;
                dirResults.Add("申请WRITE_DAC=ALLOWED(!)");
            }
            else
            {
                var err = Marshal.GetLastPInvokeError();
                if (err != 5) dirAllDenied = false;
                dirResults.Add($"申请WRITE_DAC=DENIED(win32={err})");
            }
        }

        items.Add(new CheckRecord("S4.3", "数据目录隔离防护（读/建文件/改名/改ACL）",
            $"对 {dataDir} 的 4 类操作均返回 ERROR_ACCESS_DENIED(5)",
            dirAllDenied ? "全部 4 项均被拒绝 (win32=5)" : "存在未按预期拒绝的项",
            dirAllDenied,
            string.Join("；", dirResults)));

        // S4.4 & S4.5：服务进程防护
        if (servicePid == 0)
        {
            items.Add(new CheckRecord("S4.4", "服务进程防护（OpenProcess）",
                "全部高危访问均被拒绝", "未获取到服务 PID", false, "无法确定服务 PID"));
            items.Add(new CheckRecord("S4.5", "服务进程只读查询（PROCESS_QUERY_LIMITED_INFORMATION）",
                "仅记录，不判定", "未获取到服务 PID", null, "无法确定服务 PID"));
        }
        else
        {
            var procAttacks = new (string Name, PROCESS_ACCESS_RIGHTS Right)[]
            {
                ("PROCESS_TERMINATE", PROCESS_ACCESS_RIGHTS.PROCESS_TERMINATE),
                ("PROCESS_VM_READ", PROCESS_ACCESS_RIGHTS.PROCESS_VM_READ),
                ("PROCESS_VM_WRITE", PROCESS_ACCESS_RIGHTS.PROCESS_VM_WRITE),
                ("PROCESS_DUP_HANDLE", PROCESS_ACCESS_RIGHTS.PROCESS_DUP_HANDLE),
                ("PROCESS_CREATE_THREAD", PROCESS_ACCESS_RIGHTS.PROCESS_CREATE_THREAD),
            };
            var procAllDenied = true;
            var procDetails = new List<string>();
            foreach (var (name, right) in procAttacks)
            {
                var hProc = PInvoke.OpenProcess(right, false, servicePid);
                if (!hProc.IsNull)
                {
                    PInvoke.CloseHandle(hProc);
                    procAllDenied = false;
                    procDetails.Add($"{name}=ALLOWED(!)");
                }
                else
                {
                    var err = Marshal.GetLastPInvokeError();
                    if (err != 5) procAllDenied = false;
                    procDetails.Add($"{name}=DENIED(win32={err})");
                }
            }

            items.Add(new CheckRecord("S4.4", "服务进程攻击防护（OpenProcess）",
                "TERMINATE / VM_READ / VM_WRITE / DUP_HANDLE / CREATE_THREAD 均返回 ERROR_ACCESS_DENIED(5)",
                procAllDenied ? $"针对 PID={servicePid} 的 5 项均被拒绝 (win32=5)" : "存在未按预期拒绝的项",
                procAllDenied,
                string.Join("；", procDetails)));

            // S4.5：仅记录，不判定
            var hLimited = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, servicePid);
            if (!hLimited.IsNull)
            {
                try
                {
                    Span<char> pathBuf = stackalloc char[1024];
                    uint len = (uint)pathBuf.Length;
                    string imgPath;
                    int qErr = 0;
                    fixed (char* pBuf = pathBuf)
                    {
                        if (PInvoke.QueryFullProcessImageName(hLimited, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, new PWSTR(pBuf), &len))
                        {
                            imgPath = new string(pBuf, 0, (int)len);
                        }
                        else
                        {
                            qErr = Marshal.GetLastPInvokeError();
                            imgPath = $"<QueryFullProcessImageName 失败: win32={qErr}>";
                        }
                    }

                    items.Add(new CheckRecord("S4.5", "服务进程 PROCESS_QUERY_LIMITED_INFORMATION（仅记录）",
                        "仅记录能否打开及能否读取映像路径（不判定）",
                        $"OpenProcess 成功，映像路径={imgPath}",
                        null,
                        $"PID={servicePid}, queryErr={qErr}"));
                }
                finally
                {
                    PInvoke.CloseHandle(hLimited);
                }
            }
            else
            {
                var err = Marshal.GetLastPInvokeError();
                items.Add(new CheckRecord("S4.5", "服务进程 PROCESS_QUERY_LIMITED_INFORMATION（仅记录）",
                    "仅记录能否打开及能否读取映像路径（不判定）",
                    $"OpenProcess 被拒（win32={err}）",
                    null,
                    $"PID={servicePid}, Medium IL 无法打开服务进程的 QUERY_LIMITED_INFORMATION。"));
            }
        }

        // S4.6：抢建同名命名管道实例
        var fullPipe = $@"\\.\pipe\{pipeName}";
        HANDLE hSquat;
        fixed (char* pPipe = fullPipe)
        {
            hSquat = PInvoke.CreateNamedPipe(
                new PCWSTR(pPipe),
                (FILE_FLAGS_AND_ATTRIBUTES)PIPE_ACCESS_DUPLEX,
                NAMED_PIPE_MODE.PIPE_TYPE_BYTE | NAMED_PIPE_MODE.PIPE_READMODE_BYTE | NAMED_PIPE_MODE.PIPE_WAIT,
                10,
                4096,
                4096,
                0,
                null);
        }

        if (!hSquat.IsNull && hSquat.Value != (void*)(-1))
        {
            PInvoke.CloseHandle(hSquat);
            items.Add(new CheckRecord("S4.6", "命名管道抢建防护（CreateNamedPipeW）",
                $"对 {fullPipe} 抢建实例返回 ERROR_ACCESS_DENIED(5)",
                "竟然抢建成功！", false, "普通用户成功创建了同名管道实例，请核查管道 DACL 是否误授 FILE_CREATE_PIPE_INSTANCE。"));
        }
        else
        {
            var err = Marshal.GetLastPInvokeError();
            items.Add(new CheckRecord("S4.6", "命名管道抢建防护（CreateNamedPipeW）",
                $"对 {fullPipe} 抢建实例返回 ERROR_ACCESS_DENIED(5)",
                $"已拒绝（win32={err}）",
                err == 5,
                $"调用 CreateNamedPipeW({fullPipe}) 返回 win32={err}。"));
        }

        return items;
    }

    // ------------------------------------------------------------------ S5
    public static (List<CheckRecord> Items, uint ServerPid) RunS5(string pipeName, string expectedServiceSid, string? serviceExePath, string currentUserSid)
    {
        var items = new List<CheckRecord>();
        uint serverPid = 0;

        // S5.1：核对真实服务管道 Owner SID
        try
        {
            var peer = PipeClient.InspectPipePeer(pipeName);
            serverPid = peer.ServerPid;
            var ok = string.Equals(peer.OwnerSid, expectedServiceSid, StringComparison.OrdinalIgnoreCase);
            items.Add(new CheckRecord("S5.1", "管道身份核对（真实服务）",
                $"管道 Owner SID == {expectedServiceSid}",
                $"Owner SID={peer.OwnerSid}, Server PID={peer.ServerPid}",
                ok,
                ok ? "GetSecurityInfo(OWNER) 与服务 SID 完全匹配。" : "管道 Owner SID 与预期服务 SID 不一致！"));
        }
        catch (Exception ex)
        {
            items.Add(new CheckRecord("S5.1", "管道身份核对（真实服务）",
                $"管道 Owner SID == {expectedServiceSid}",
                $"连接或核对异常：{ex.Message}", false, ex.ToString()));
        }

        // S5.2：反例——普通进程 console 模式冒充服务端
        items.Add(RunS5Counterexample(expectedServiceSid, serviceExePath, currentUserSid));
        return (items, serverPid);
    }

    public static CheckRecord RunS5Counterexample(string expectedServiceSid, string? serviceExePath, string currentUserSid, string? existingDryPipe = null)
    {
        var dryPipe = existingDryPipe ?? "xiansi-spike-dry";
        Process? child = null;
        try
        {
            if (existingDryPipe == null)
            {
                if (string.IsNullOrWhiteSpace(serviceExePath) || !File.Exists(serviceExePath))
                {
                    return new CheckRecord("S5.2", "管道身份核对反例（普通进程 console 冒充）",
                        "Owner SID 是用户自己且不等于服务 SID，核对判定失败",
                        "未找到 Spike.GuardService.exe", null,
                        $"--service-exe 路径无效：{serviceExePath ?? "(null)"}");
                }

                var dryData = @"D:\Xiansi\_spike\m7-0\dry-s5";
                var dryResults = @"D:\Xiansi\_spike\m7-0\results\dry-s5";
                var psi = new ProcessStartInfo(serviceExePath,
                    $"console --pipe {dryPipe} --data \"{dryData}\" --results \"{dryResults}\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                child = Process.Start(psi) ?? throw new InvalidOperationException("无法启动 console 模式反例进程");
                WaitForPipeReady(dryPipe, TimeSpan.FromSeconds(8));
            }

            var peer = PipeClient.InspectPipePeer(dryPipe);
            var isUserSid = string.Equals(peer.OwnerSid, currentUserSid, StringComparison.OrdinalIgnoreCase);
            var rejectedAsService = !string.Equals(peer.OwnerSid, expectedServiceSid, StringComparison.OrdinalIgnoreCase);
            var ok = isUserSid && rejectedAsService;

            return new CheckRecord("S5.2", "管道身份核对反例（普通进程 console 冒充）",
                $"Owner SID 为当前用户 ({currentUserSid}) 且 != 服务 SID ({expectedServiceSid})，核对失败",
                $"Owner SID={peer.OwnerSid}, Server PID={peer.ServerPid}, 服务核对={(rejectedAsService ? "拒绝(识别出冒充)" : "误放行(!)")}",
                ok,
                ok ? "成功分辨普通进程冒充管道，不会将凭据或指令发给假服务。" : "反例核对结果不符合预期。");
        }
        catch (Exception ex)
        {
            return new CheckRecord("S5.2", "管道身份核对反例（普通进程 console 冒充）",
                "识别出假服务管道", $"异常：{ex.Message}", false, ex.ToString());
        }
        finally
        {
            if (child != null)
            {
                try
                {
                    using var _ = PipeClient.Call(dryPipe, new { action = "shutdown" }).Response;
                }
                catch
                {
                }

                try
                {
                    if (!child.WaitForExit(2000))
                    {
                        child.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                }

                child.Dispose();
            }
        }
    }

    // ------------------------------------------------------------------ S6
    public static List<CheckRecord> RunS6(string pipeName, string? expectedOwnerSid, string fixturesDir, bool isServiceMode)
    {
        var items = new List<CheckRecord>();
        Directory.CreateDirectory(fixturesDir);

        var aPath = Path.Combine(fixturesDir, "a.txt");
        var aRenamedPath = Path.Combine(fixturesDir, "a-renamed.txt");
        var bPath = Path.Combine(fixturesDir, "b.txt");
        var cPath = Path.Combine(fixturesDir, "c.txt");

        if (File.Exists(aRenamedPath)) File.Delete(aRenamedPath);
        File.WriteAllText(aPath, $"M7-0 S6.1 rename test {DateTimeOffset.UtcNow:O}", new UTF8Encoding(false));
        File.WriteAllText(bPath, $"M7-0 S6.2 snapshot test {DateTimeOffset.UtcNow:O}", new UTF8Encoding(false));
        File.WriteAllText(cPath, $"M7-0 S6.3 quarantine test {DateTimeOffset.UtcNow:O}", new UTF8Encoding(false));

        // S6.1：模拟改名
        {
            using var resp = PipeClient.Call(pipeName, new { action = "s6_rename", sourcePath = aPath, destPath = aRenamedPath }, expectedOwnerSid).Response;
            var r = resp.RootElement;
            var rpcOk = r.GetProperty("ok").GetBoolean();
            var win32 = r.TryGetProperty("win32Error", out var w) ? w.GetInt32() : 0;
            var existsNew = File.Exists(aRenamedPath);
            var goneOld = !File.Exists(aPath);
            var ok = rpcOk && existsNew && goneOld;
            items.Add(new CheckRecord("S6.1", "模拟用户文件改名",
                "a.txt 改名为 a-renamed.txt 成功",
                $"rpcOk={rpcOk}, win32={win32}, aRenamedExists={existsNew}, aOldGone={goneOld}",
                ok,
                r.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString()! : "服务经 ImpersonateNamedPipeClient 完成改名并立即 RevertToSelf。"));
        }

        // S6.2：模拟读 + 恢复身份写快照 + 客户端读不到快照
        {
            var snapName = $"b-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.txt";
            using var resp = PipeClient.Call(pipeName, new { action = "s6_snapshot", sourcePath = bPath, snapshotName = snapName }, expectedOwnerSid).Response;
            var r = resp.RootElement;
            var rpcOk = r.GetProperty("ok").GetBoolean();
            var snapPath = r.TryGetProperty("snapshotPath", out var sp) ? sp.GetString() ?? "" : "";
            var sha = r.TryGetProperty("sha256", out var sh) ? sh.GetString() ?? "" : "";

            bool clientBlocked = true;
            string clientReadDetail;
            if (isServiceMode && rpcOk && !string.IsNullOrEmpty(snapPath))
            {
                try
                {
                    _ = File.ReadAllBytes(snapPath);
                    clientBlocked = false;
                    clientReadDetail = "普通用户竟然能读到快照文件！";
                }
                catch (UnauthorizedAccessException)
                {
                    clientBlocked = true;
                    clientReadDetail = "普通用户尝试读取快照文件被拒（ACCESS_DENIED）。";
                }
                catch (Exception ex)
                {
                    clientBlocked = false;
                    clientReadDetail = $"读取快照出现非预期异常：{ex.GetType().Name}: {ex.Message}";
                }
            }
            else
            {
                clientReadDetail = isServiceMode ? "快照写入失败，未测客户端隔离。" : "dry-run 同用户模式，不测快照目录隔离。";
            }

            var ok = rpcOk && (!isServiceMode || clientBlocked);
            items.Add(new CheckRecord("S6.2", "模拟用户生成独占快照",
                isServiceMode ? "写入 snapshots\\ 成功且普通用户读不到" : "console 模式写入 dry\\snapshots\\ 成功",
                $"rpcOk={rpcOk}, snapshotPath={snapPath}, sha256={sha}",
                ok,
                clientReadDetail));
        }

        if (isServiceMode)
        {
            // S6.3（关键项）：隔离区跨身份搬运 + 退路验证
            var leafName = $"c-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.txt";
            using var resp = PipeClient.Call(pipeName, new { action = "s6_quarantine", sourcePath = cPath, leafName }, expectedOwnerSid).Response;
            var r = resp.RootElement;
            var directOk = r.GetProperty("directMoveOk").GetBoolean();
            var ntStatus = r.GetProperty("directNtStatusHex").GetString() ?? "";
            var win32 = r.GetProperty("directWin32Error").GetInt32();
            var fallbackRan = r.GetProperty("fallbackRan").GetBoolean();
            var fallbackOk = r.GetProperty("fallbackOk").GetBoolean();
            var fallbackHashMatch = r.GetProperty("fallbackHashMatch").GetBoolean();
            var fallbackNote = r.TryGetProperty("fallbackNote", out var fn) && fn.ValueKind == JsonValueKind.String ? fn.GetString() : null;
            var errMsg = r.TryGetProperty("error", out var em) && em.ValueKind == JsonValueKind.String ? em.GetString() : null;

            items.Add(new CheckRecord("S6.3a", "隔离区跨身份直接搬运（关键假设实测）",
                "验证「模拟态开句柄 + 服务态 NtSetInformationFile(RootDirectory) 改名进隔离区」是否可行（记录成败与错误码）",
                directOk
                    ? $"直接跨身份搬运成功！(NTSTATUS={ntStatus}, win32={win32})"
                    : $"直接跨身份搬运失败 (NTSTATUS={ntStatus}, win32={win32})",
                null,
                directOk
                    ? $"目标文件：{r.GetProperty("directTargetPath").GetString()}；原文件已移走（Exists={File.Exists(cPath)}）。"
                    : $"内核拒绝跨身份相对改名，已触发 S6.3b 退路验证。err={errMsg ?? "none"}"));

            var cStillIntact = File.Exists(cPath);
            var s63bOk = directOk || (fallbackRan && fallbackOk && fallbackHashMatch && cStillIntact);
            items.Add(new CheckRecord("S6.3b", "隔离区搬运可行性 / 退路验证（复制+哈希核对，不删原件）",
                "直接搬运成功，或退路复制进隔离区并核对 SHA-256 一致且原件未删",
                directOk
                    ? "直接搬运已成功，无需退路"
                    : $"fallbackRan={fallbackRan}, fallbackOk={fallbackOk}, hashMatch={fallbackHashMatch}, 原件仍在={cStillIntact}",
                s63bOk,
                directOk
                    ? "主路径已通。"
                    : $"{fallbackNote ?? ""}；fallbackPath={r.GetProperty("fallbackPath").GetString()}；srcSha={r.GetProperty("sourceSha256").GetString()}；dstSha={r.GetProperty("quarantineSha256").GetString()}"));

            // S6.4：模拟期间尝试碰服务自己的 state\dpapi.bin
            using var ownResp = PipeClient.Call(pipeName, new { action = "s6_read_own_while_impersonating" }, expectedOwnerSid).Response;
            var or = ownResp.RootElement;
            var denied = or.GetProperty("accessDenied").GetBoolean();
            var opened = or.GetProperty("opened").GetBoolean();
            var ownErr = or.GetProperty("win32Error").GetInt32();
            items.Add(new CheckRecord("S6.4", "模拟态隔离（模拟期间尝试读服务自己的 dpapi.bin）",
                "拒绝访问（ERROR_ACCESS_DENIED=5）",
                $"opened={opened}, accessDenied={denied}, win32={ownErr}",
                !opened && denied,
                $"目标文件：{or.GetProperty("targetPath").GetString()}。证明模拟态不会泄露服务独占文件。"));
        }

        return items;
    }

    // ------------------------------------------------------------------ S7
    public static CheckRecord RunS7(string pipeName, string expectedOwnerSid, string fixturesDir)
    {
        Directory.CreateDirectory(fixturesDir);
        var targetFile = Path.Combine(fixturesDir, "recycle-me.txt");
        var payload = $"Xiansi M7-0 S7 recycle verification payload @ {DateTimeOffset.UtcNow:O}\r\n";
        var payloadBytes = new UTF8Encoding(false).GetBytes(payload);
        File.WriteAllBytes(targetFile, payloadBytes);
        var expectedSize = payloadBytes.LongLength;

        var rec = RecycleClientHelper.RecycleSingleFixtureFile(targetFile);
        if (!rec.Ok || string.IsNullOrEmpty(rec.InfoFilePath))
        {
            return new CheckRecord("S7", "回收站复核（客户端回收 + 服务模拟复核 $I）",
                "客户端送进回收站并拿到 $I 路径，服务模拟用户读出 $I 并核对原路径与大小一致",
                $"客户端回收失败：hr=0x{rec.HResult:X8}, reason={rec.Reason}",
                false,
                $"目标夹具：{targetFile}（未做任何清空或还原操作）。");
        }

        using var resp = PipeClient.Call(pipeName, new
        {
            action = "s7_verify_recycle",
            infoPath = rec.InfoFilePath,
            expectedOriginalPath = targetFile,
            expectedSize,
        }, expectedOwnerSid).Response;

        var r = resp.RootElement;
        var ok = r.GetProperty("ok").GetBoolean();
        var readOk = r.GetProperty("readOk").GetBoolean();
        var parseOk = r.GetProperty("parseOk").GetBoolean();
        var pathMatch = r.GetProperty("pathMatch").GetBoolean();
        var sizeMatch = r.GetProperty("sizeMatch").GetBoolean();
        var parsedPath = r.TryGetProperty("parsedOriginalPath", out var pp) ? pp.GetString() : null;
        var parsedSize = r.TryGetProperty("parsedOriginalSize", out var ps) && ps.ValueKind == JsonValueKind.Number ? ps.GetInt64() : -1;

        return new CheckRecord("S7", "回收站复核（客户端回收 + 服务模拟复核 $I）",
            "服务模拟用户读得到 $I，且解析出的原路径和大小与客户端报的一致",
            $"ok={ok}, readOk={readOk}, parseOk={parseOk}, pathMatch={pathMatch}, sizeMatch={sizeMatch}",
            ok,
            $"$R={rec.BinItemPath}；$I={rec.InfoFilePath}；expected=({targetFile}, {expectedSize}B)；parsed=({parsedPath}, {parsedSize}B)；err={r.GetProperty("error")}");
    }

    // ------------------------------------------------------------------ S8
    public static List<CheckRecord> RunS8(string pipeName, string? expectedOwnerSid, string currentUserSid)
    {
        var items = new List<CheckRecord>();
        var runId = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];

        // 预算检查：整套实测写入真实「应用程序」日志不超过 10 条（此处硬限 9 条）
        var usedCount = ReadEventLogBudget();
        if (usedCount + 3 > MaxTotalEventLogWrites)
        {
            items.Add(new CheckRecord("S8.1-S8.3", "事件日志写入与 MAC 核验（预算保护）",
                "整套实测写入不超过 10 条",
                $"已累计写入 {usedCount} 条，本次再写 3 条将超出安全上限({MaxTotalEventLogWrites})，已跳过写入",
                null,
                $"如需重新计次，请确认真实 Application 日志写入次数未超 10 条后手动处理 {EventBudgetFile}。"));
        }
        else
        {
            // S8.1：服务写 2 条带 HMAC-SHA256 的事件
            using var writeResp = PipeClient.Call(pipeName, new { action = "s8_write_events", runId, count = 2 }, expectedOwnerSid).Response;
            var wr = writeResp.RootElement;
            var svcWriteOk = wr.GetProperty("ok").GetBoolean();
            var svcWritten = wr.TryGetProperty("writtenCount", out var wc) ? wc.GetInt32() : 0;
            if (svcWritten > 0) AddEventLogBudget(svcWritten);

            items.Add(new CheckRecord("S8.1", "事件日志：服务写入 2 条带 MAC 事件",
                $"以来源 {EventSourceName} 写入 2 条带 HMAC-SHA256 事件",
                $"ok={svcWriteOk}, writtenCount={svcWritten}, win32={wr.GetProperty("win32Error").GetInt32()}",
                svcWriteOk && svcWritten == 2,
                $"runId={runId}；累计写入预算={ReadEventLogBudget()}/{MaxTotalEventLogWrites}"));

            // S8.2：普通用户用同一个来源名写 1 条伪造事件
            var forgedMsg = $"XIANSISPIKE|run={runId}|seq=999|role=forged|msg=forged-by-normal-user|mac=0000000000000000000000000000000000000000000000000000000000000000";
            var forgedOk = TryWriteForgedEvent(EventSourceName, forgedMsg, out var forgedErr);
            if (forgedOk) AddEventLogBudget(1);

            items.Add(new CheckRecord("S8.2", "事件日志：普通用户同名来源伪造写入",
                "普通用户以同一来源名写入成功（证明来源名挡不住伪造）",
                $"forgedWriteOk={forgedOk}, win32={forgedErr}",
                forgedOk,
                forgedOk
                    ? "已证实普通用户可直接冒用来源名写伪造事件，必须依赖服务独占密钥的 MAC 鉴别真伪。"
                    : $"普通用户写入失败（win32={forgedErr}）。"));

            // S8.3：wevtutil qe 读回这 3 条，交给服务核验 MAC
            Thread.Sleep(300);
            var readMessages = QueryEventMessagesForRun(runId);
            if (readMessages.Count == 0)
            {
                items.Add(new CheckRecord("S8.3", "事件日志：wevtutil qe 读回与 MAC 核验",
                    "读回 3 条，其中服务 2 条 MAC 通过、伪造 1 条 MAC 不通过",
                    "wevtutil qe 未读回本次 runId 的事件", false, $"runId={runId}"));
            }
            else
            {
                using var verResp = PipeClient.Call(pipeName, new { action = "s8_verify_events", messages = readMessages }, expectedOwnerSid).Response;
                var vr = verResp.RootElement;
                var svcPass = 0;
                var forgedFail = 0;
                var totalRead = 0;
                var verDetails = new List<string>();
                if (vr.GetProperty("ok").GetBoolean())
                {
                    foreach (var item in vr.GetProperty("results").EnumerateArray())
                    {
                        totalRead++;
                        var role = item.GetProperty("role").GetString() ?? "";
                        var macValid = item.GetProperty("macValid").GetBoolean();
                        var reason = item.GetProperty("reason").GetString() ?? "";
                        if (role == "service" && macValid) svcPass++;
                        if (role == "forged" && !macValid) forgedFail++;
                        verDetails.Add($"role={role}, macValid={macValid}, reason={reason}");
                    }
                }

                var ok = totalRead == 3 && svcPass == 2 && forgedFail == 1;
                items.Add(new CheckRecord("S8.3", "事件日志：wevtutil qe 读回与 MAC 核验",
                    "读回 3 条：服务 2 条 MAC 通过，伪造 1 条 MAC 不通过",
                    $"读回 {totalRead} 条：服务通过 {svcPass}/2，伪造拦截 {forgedFail}/1",
                    ok,
                    string.Join("；", verDetails)));
            }
        }

        // S8.4：只读 wevtutil gl Application 检查普通用户有没有清空权限（绝不清空！）
        items.Add(CheckApplicationLogClearAccess(currentUserSid));
        return items;
    }

    private static CheckRecord CheckApplicationLogClearAccess(string currentUserSid)
    {
        var (exitCode, stdout, stderr) = RunProcess("wevtutil.exe", "gl Application");
        if (exitCode != 0)
        {
            return new CheckRecord("S8.4", "事件日志清空权限只读核查（wevtutil gl Application）",
                "普通用户没有 Clear(0x4) 权限（只读核查，不清空）",
                $"wevtutil gl Application 失败 (exit={exitCode})", false, stderr);
        }

        var m = Regex.Match(stdout, @"channelAccess:\s*(.+)");
        if (!m.Success)
        {
            return new CheckRecord("S8.4", "事件日志清空权限只读核查（wevtutil gl Application）",
                "解析 channelAccess 判断普通用户无 Clear(0x4) 权限",
                "输出中未找到 channelAccess", false, stdout);
        }

        var sddl = m.Groups[1].Value.Trim();
        var normalTrustees = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "IU", "BU", "AU", "WD", "S-1-5-4", "S-1-5-32-545", "S-1-5-11", "S-1-1-0", currentUserSid,
        };

        var clearTrustees = new List<string>();
        var normalCanClear = false;
        var normalRightsSummary = new List<string>();

        foreach (Match ace in Regex.Matches(sddl, @"\((A|D);[^;]*;([^;]*);[^;]*;[^;]*;([^)]+)\)"))
        {
            var aceType = ace.Groups[1].Value;
            var rightsStr = ace.Groups[2].Value;
            var trustee = ace.Groups[3].Value;
            if (!string.Equals(aceType, "A", StringComparison.Ordinal))
            {
                continue;
            }

            uint rights = 0;
            if (rightsStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                _ = uint.TryParse(rightsStr[2..], System.Globalization.NumberStyles.HexNumber, null, out rights);
            }

            var hasClear = (rights & 0x4) != 0;
            if (hasClear)
            {
                clearTrustees.Add($"{trustee}({rightsStr})");
            }

            if (normalTrustees.Contains(trustee))
            {
                normalRightsSummary.Add($"{trustee}={rightsStr}(Clear={hasClear})");
                if (hasClear)
                {
                    normalCanClear = true;
                }
            }
        }

        return new CheckRecord("S8.4", "事件日志清空权限只读核查（wevtutil gl Application）",
            "普通用户组（IU/BU/AU/WD/当前用户）不含 Clear(0x4) 权限；不执行清空",
            normalCanClear ? "普通用户竟然拥有 Clear(0x4) 权限！" : $"普通用户无 Clear 权限（仅 {string.Join(", ", clearTrustees)} 拥有 0x4）",
            !normalCanClear,
            $"普通用户相关 ACE：{string.Join("；", normalRightsSummary)}；完整 channelAccess={sddl}");
    }

    // ------------------------------------------------------------------ S9（仅由用户经 confirm-test.ps1 执行）
    public static List<CheckRecord> RunS9ConfirmTest(string pipeName, string expectedServiceSid, string confirmExePath, string currentUserSid)
    {
        var items = new List<CheckRecord>();

        if (!File.Exists(confirmExePath))
        {
            items.Add(new CheckRecord("S9", "提权确认流程",
                "完成反例一、UAC 提权确认与反例二",
                $"未找到确认窗口程序：{confirmExePath}", false, "请先运行 install.ps1 将 Spike.Confirm 复制到 Program Files。"));
            return items;
        }

        // 1. 提交待确认动作
        using var createResp = PipeClient.Call(pipeName, new
        {
            action = "s9_create_action",
            summary = "打开全权限 2 小时（M7-0 提权确认实测）",
        }, expectedServiceSid).Response;

        if (!createResp.RootElement.GetProperty("ok").GetBoolean())
        {
            items.Add(new CheckRecord("S9", "提权确认：提交待确认动作", "返回 actionId", "提交失败", false, createResp.RootElement.ToString()));
            return items;
        }

        var actionId = createResp.RootElement.GetProperty("actionId").GetString()!;
        Console.WriteLine($"[S9] 已向服务提交待确认动作：actionId={actionId}");

        // 2. 反例一：普通权限客户端拿同一个 actionId 发确认 -> 预期拒绝
        using (var fakeConfirm = PipeClient.Call(pipeName, new { action = "s9_confirm_action", actionId }, expectedServiceSid).Response)
        {
            var r = fakeConfirm.RootElement;
            var confirmed = r.TryGetProperty("confirmed", out var cp) && cp.GetBoolean();
            var reason = r.TryGetProperty("reason", out var rp) ? rp.GetString() : r.TryGetProperty("error", out var ep) ? ep.GetString() : "";
            var ilHex = r.TryGetProperty("integrityHex", out var ih) ? ih.GetString() : "";
            var isElev = r.TryGetProperty("isElevated", out var ie) && ie.GetBoolean();
            items.Add(new CheckRecord("S9.1", "提权确认反例一（普通权限客户端自行确认）",
                "服务拒绝（未提权 / 非 High IL）",
                confirmed ? "竟然被确认了！" : $"已拒绝（isElevated={isElev}, IL={ilHex}, reason={reason}）",
                !confirmed,
                $"动作号 {actionId} 在普通权限（Medium IL）下发送确认被服务拦截。"));
        }

        // 3. 用 ShellExecuteExW("runas") 拉起 Spike.Confirm.exe，只传动作号与管道名，绝不传摘要
        Console.WriteLine("[S9] 即将通过 ShellExecuteExW(runas) 拉起提权确认窗口，请在弹出的 UAC 框中点「是」，然后在高权限窗口里核对摘要并输入 y 回车...");
        var parameters = $"--action {actionId} --pipe {pipeName}";
        HANDLE hConfirmProc = HANDLE.Null;
        uint confirmPid = 0;

        fixed (char* pVerb = "runas")
        fixed (char* pFile = confirmExePath)
        fixed (char* pParams = parameters)
        {
            var sei = new SHELLEXECUTEINFOW
            {
                cbSize = (uint)sizeof(SHELLEXECUTEINFOW),
                fMask = SEE_MASK_NOCLOSEPROCESS,
                hwnd = HWND.Null,
                lpVerb = new PCWSTR(pVerb),
                lpFile = new PCWSTR(pFile),
                lpParameters = new PCWSTR(pParams),
                nShow = SW_SHOWNORMAL,
            };

            if (!PInvoke.ShellExecuteEx(&sei))
            {
                var err = Marshal.GetLastPInvokeError();
                items.Add(new CheckRecord("S9.2", "提权确认反例二（普通进程 OpenProcess VM_READ）",
                    "返回 ERROR_ACCESS_DENIED(5)", $"ShellExecuteExW(runas) 失败：win32={err}", false,
                    err == 1223 ? "用户取消了 UAC 提示（ERROR_CANCELLED=1223）。" : $"启动 Spike.Confirm 失败：win32={err}"));
                return items;
            }

            hConfirmProc = sei.hProcess;
            if (!hConfirmProc.IsNull)
            {
                confirmPid = PInvoke.GetProcessId(hConfirmProc);
            }
        }

        try
        {
            // 等待确认窗口向服务报到（最多 15 秒），确保它在等待用户输入时执行反例二
            var pollDeadline = DateTimeOffset.UtcNow.AddSeconds(15);
            while (DateTimeOffset.UtcNow < pollDeadline)
            {
                using var st = PipeClient.Call(pipeName, new { action = "s9_get_action", actionId }, expectedServiceSid).Response;
                if (st.RootElement.TryGetProperty("confirmPid", out var cp) && cp.ValueKind == JsonValueKind.Number)
                {
                    confirmPid = (uint)cp.GetInt32();
                    break;
                }

                if (!hConfirmProc.IsNull && PInvoke.WaitForSingleObject(hConfirmProc, 0) != WAIT_EVENT.WAIT_TIMEOUT)
                {
                    break;
                }

                Thread.Sleep(200);
            }

            // 4. 反例二：在 Spike.Confirm 等待用户输入时，普通进程尝试 OpenProcess(PROCESS_VM_READ)
            if (confirmPid == 0)
            {
                items.Add(new CheckRecord("S9.2", "提权确认反例二（普通进程 OpenProcess VM_READ）",
                    "返回 ERROR_ACCESS_DENIED(5)", "未能获取 Spike.Confirm PID", false, "无法定位确认进程 PID"));
            }
            else
            {
                var hVm = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_VM_READ, false, confirmPid);
                if (!hVm.IsNull)
                {
                    PInvoke.CloseHandle(hVm);
                    items.Add(new CheckRecord("S9.2", "提权确认反例二（普通进程 OpenProcess VM_READ）",
                        "返回 ERROR_ACCESS_DENIED(5)",
                        $"竟然打开了 PID={confirmPid} 的 PROCESS_VM_READ！", false,
                        "普通进程不应能读取高权限确认窗口的内存。"));
                }
                else
                {
                    var err = Marshal.GetLastPInvokeError();
                    items.Add(new CheckRecord("S9.2", "提权确认反例二（普通进程 OpenProcess VM_READ）",
                        "返回 ERROR_ACCESS_DENIED(5)",
                        $"已拒绝（PID={confirmPid}, win32={err}）",
                        err == 5,
                        $"在确认窗口等待用户输入期间调用 OpenProcess(PROCESS_VM_READ, pid={confirmPid}) 被拒，证明普通进程读不了确认窗口内存。"));
                }
            }

            // 5. 等待用户完成确认并关闭窗口（最多 3 分钟）
            if (!hConfirmProc.IsNull)
            {
                PInvoke.WaitForSingleObject(hConfirmProc, 180_000);
            }
        }
        finally
        {
            if (!hConfirmProc.IsNull)
            {
                PInvoke.CloseHandle(hConfirmProc);
            }
        }

        // 6. 向服务核查最终状态与令牌三项条件
        using (var finalResp = PipeClient.Call(pipeName, new { action = "s9_get_action", actionId }, expectedServiceSid).Response)
        {
            var r = finalResp.RootElement;
            var status = r.GetProperty("status").GetString() ?? "";
            var bySid = r.TryGetProperty("confirmedBySid", out var bs) ? bs.GetString() : null;
            var elev = r.TryGetProperty("confirmedElevated", out var ce) && ce.ValueKind == JsonValueKind.True;
            var ilRid = r.TryGetProperty("confirmedIntegrityRid", out var cr) && cr.ValueKind == JsonValueKind.Number ? cr.GetUInt32() : 0;
            var ilHex = r.TryGetProperty("confirmedIntegrityHex", out var ch) ? ch.GetString() : "";

            var ok = status == "confirmed"
                && elev
                && ilRid >= 0x3000
                && string.Equals(bySid, currentUserSid, StringComparison.OrdinalIgnoreCase);

            items.Add(new CheckRecord("S9.3", "提权确认正例（UAC 提权窗口核验三条件）",
                $"status=confirmed, TokenElevation=true, IL>=0x3000(High), UserSid={currentUserSid}",
                $"status={status}, elevated={elev}, IL={ilHex}({ilRid}), bySid={bySid ?? "null"}",
                ok,
                ok ? "服务成功验证提权令牌三条件并标记动作已确认。" : "动作未被确认或令牌核验字段不达标（如用户取消确认则属未确认）。"));
        }

        return items;
    }

    // ------------------------------------------------------------------ S10
    public static CheckRecord RunS10(string pipeName, string? expectedOwnerSid)
    {
        using var resp = PipeClient.Call(pipeName, new { action = "s10_probe_network" }, expectedOwnerSid).Response;
        var r = resp.RootElement;
        var def = r.GetProperty("defaultProxy");
        var exp = r.GetProperty("explicitProxy");

        var defStr = def.GetProperty("ok").GetBoolean()
            ? $"HTTP {def.GetProperty("statusCode").GetInt32()} (proxy={def.GetProperty("resolvedProxyUri")})"
            : $"失败: {def.GetProperty("error")} (proxy={def.GetProperty("resolvedProxyUri")})";

        var expConfigured = exp.GetProperty("configured").GetBoolean();
        var expStr = !expConfigured
            ? "未配置 -Proxy"
            : exp.GetProperty("ok").GetBoolean()
                ? $"HTTP {exp.GetProperty("statusCode").GetInt32()} (proxy={exp.GetProperty("proxyUrl")})"
                : $"失败: {exp.GetProperty("error")} (proxy={exp.GetProperty("proxyUrl")})";

        return new CheckRecord("S10", "出站网络（HEAD https://www.microsoft.com/，仅记录）",
            "仅记录默认代理与显式代理的访问结果（不判定）",
            $"默认代理=[{defStr}]；显式代理=[{expStr}]",
            null,
            "服务账户默认读取不到用户在 HKCU 中的系统代理；显式代理需经安装参数 -Proxy 传入。");
    }

    // ------------------------------------------------------------------ Helpers
    private static bool TryWriteForgedEvent(string sourceName, string message, out int win32Error)
    {
        win32Error = 0;
        fixed (char* pSrc = sourceName)
        {
            var hLog = PInvoke.RegisterEventSource(new PCWSTR(null), new PCWSTR(pSrc));
            if (hLog.IsNull)
            {
                win32Error = Marshal.GetLastPInvokeError();
                return false;
            }

            try
            {
                fixed (char* pMsg = message)
                {
                    var strPtr = new PCWSTR(pMsg);
                    if (!PInvoke.ReportEvent(hLog, REPORT_EVENT_TYPE.EVENTLOG_INFORMATION_TYPE, 0, 7002, PSID.Null, 1, 0, &strPtr, null))
                    {
                        win32Error = Marshal.GetLastPInvokeError();
                        return false;
                    }
                }

                return true;
            }
            finally
            {
                PInvoke.DeregisterEventSource(hLog);
            }
        }
    }

    private static List<string> QueryEventMessagesForRun(string runId)
    {
        var results = new List<string>();
        var args = $"qe Application \"/q:*[System[Provider[@Name='{EventSourceName}']]]\" /f:xml /c:30 /rd:true";
        var (exitCode, stdout, _) = RunProcess("wevtutil.exe", args);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdout))
        {
            return results;
        }

        // wevtutil qe /f:xml 输出多个并列 <Event> 节点，包一层根元素解析
        var wrapped = $"<Events>{stdout}</Events>";
        try
        {
            var doc = XDocument.Parse(wrapped);
            var marker = $"run={runId}|";
            foreach (var ev in doc.Descendants().Where(e => e.Name.LocalName == "Event"))
            {
                var dataNode = ev.Descendants().FirstOrDefault(e => e.Name.LocalName == "Data");
                var text = dataNode?.Value?.Trim();
                if (!string.IsNullOrEmpty(text) && text.Contains(marker, StringComparison.Ordinal))
                {
                    results.Add(text);
                }
            }
        }
        catch
        {
            // XML 解析失败时退回文本匹配
            var marker = $"run={runId}|";
            foreach (Match m in Regex.Matches(stdout, @"XIANSISPIKE\|[^\r\n<]+"))
            {
                if (m.Value.Contains(marker, StringComparison.Ordinal))
                {
                    results.Add(m.Value);
                }
            }
        }

        return results;
    }

    private static (int ExitCode, string Stdout, string Stderr) RunProcess(string fileName, string arguments)
    {
        var psi = new ProcessStartInfo(fileName, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"无法启动 {fileName}");
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(10000);
        return (proc.ExitCode, stdout, stderr);
    }

    private static void WaitForPipeReady(string pipeName, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                _ = PipeClient.InspectPipePeer(pipeName);
                return;
            }
            catch
            {
                Thread.Sleep(100);
            }
        }

        throw new TimeoutException($"等待管道 {pipeName} 就绪超时");
    }

    private static int ReadEventLogBudget()
    {
        try
        {
            if (File.Exists(EventBudgetFile) && int.TryParse(File.ReadAllText(EventBudgetFile).Trim(), out var n))
            {
                return n;
            }
        }
        catch
        {
        }

        return 0;
    }

    private static void AddEventLogBudget(int delta)
    {
        try
        {
            var dir = Path.GetDirectoryName(EventBudgetFile);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var cur = ReadEventLogBudget();
            File.WriteAllText(EventBudgetFile, (cur + delta).ToString(), new UTF8Encoding(false));
        }
        catch
        {
        }
    }
}
