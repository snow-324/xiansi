using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;
using Windows.Win32.System.Com;
using Windows.Win32.UI.Shell;

namespace Windows.Win32
{
    internal static unsafe partial class ComHelpers
    {
        static partial void PopulateIUnknownImpl<TComInterface>(System.Com.IUnknown.Vtbl* vtable)
            where TComInterface : unmanaged
        {
            ComWrappers.GetIUnknownImpl(out var qi, out var addRef, out var release);
            vtable->QueryInterface_1 = (delegate* unmanaged[Stdcall]<System.Com.IUnknown*, Guid*, void**, Foundation.HRESULT>)qi;
            vtable->AddRef_2 = (delegate* unmanaged[Stdcall]<System.Com.IUnknown*, uint>)addRef;
            vtable->Release_3 = (delegate* unmanaged[Stdcall]<System.Com.IUnknown*, uint>)release;
        }
    }
}

namespace Xiansi.Guard.Platform
{
    /// <summary>
    /// 短命回收辅助进程入口（<c>Xiansi.Guard.exe recycle-helper</c>，RT-01～RT-03 / 报告第 4.3 节）：
    /// 在 STA 线程上通过 IFileOperation + IFileOperationProgressSink 执行回收并核验 $I/$R 凭据。
    /// 从标准输入读取一行 JSON 请求，向标准输出写一行 JSON 结果后立即退出。
    /// </summary>
    internal static unsafe class RecycleHelper
    {
        public const uint TSF_DELETE_RECYCLE_IF_POSSIBLE = 0x00000080;
        public const int COPYENGINE_S_NOT_HANDLED = 0x00270003;
        public const int E_ABORT = unchecked((int)0x80004004);

        public static int RunFromStdin()
        {
            Console.InputEncoding = new UTF8Encoding(false);
            Console.OutputEncoding = new UTF8Encoding(false);
            var line = Console.In.ReadLine();
            if (string.IsNullOrWhiteSpace(line))
            {
                WriteJson(new { outcome = "failed", code = IoCodes.RecycleUnavailable, reason = "missing_request" });
                return 2;
            }

            string mode = "recycle";
            string path = "";
            string? expectedFileId = null;
            bool skipPrecheck = false;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                if (root.TryGetProperty("mode", out var mv) && mv.ValueKind == JsonValueKind.String)
                {
                    mode = mv.GetString() ?? "recycle";
                }

                if (string.Equals(mode, "recycle", StringComparison.Ordinal))
                {
                    path = root.GetProperty("path").GetString() ?? "";
                    if (root.TryGetProperty("expected_file_id", out var fid) && fid.ValueKind == JsonValueKind.String)
                    {
                        expectedFileId = fid.GetString();
                    }

                    if (root.TryGetProperty("skip_precheck", out var sp) && sp.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    {
                        skipPrecheck = sp.GetBoolean();
                    }
                }
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                WriteJson(new { outcome = "failed", code = IoCodes.RecycleUnavailable, reason = "invalid_request: " + ex.Message });
                return 2;
            }

            object? result = null;
            var sta = new Thread(() => result = string.Equals(mode, "self-test", StringComparison.Ordinal)
                ? RunComSelfTestOnSta()
                : ExecuteOnSta(path, expectedFileId, skipPrecheck))
            {
                IsBackground = false,
            };
            sta.SetApartmentState(ApartmentState.STA);
            sta.Start();
            sta.Join();

            WriteJson(result ?? new { outcome = "failed", code = IoCodes.RecycleUnavailable, reason = "helper_no_result" });
            return 0;
        }

        /// <summary>
        /// 只诊断、不碰任何文件与回收站的自检模式：验证 STA COM 初始化、IFileOperation 创建、
        /// ComWrappers + QueryInterface(IFileOperationProgressSink)、Advise/Unadvise 以及原生 vtable 回调解包。
        /// </summary>
        private static object RunComSelfTestOnSta()
        {
            var initHr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
            var shouldUninit = initHr.Succeeded;
            IFileOperation* op = null;
            nint sinkUnk = 0;
            IFileOperationProgressSink* sinkPtr = null;
            uint cookie = 0;
            var advised = false;
            var sink = new RecycleProgressSink();

            try
            {
                var hrCreate = FileOperation.CreateInstance(out op);
                if (hrCreate.Failed || op == null)
                {
                    return new { outcome = "failed", stage = "CoCreateInstance", co_init_hr = initHr.Value, hr = hrCreate.Value };
                }

                op->SetOperationFlags(FILEOPERATION_FLAGS.FOFX_RECYCLEONDELETE
                    | FILEOPERATION_FLAGS.FOF_ALLOWUNDO
                    | FILEOPERATION_FLAGS.FOF_NOCONFIRMATION
                    | FILEOPERATION_FLAGS.FOF_SILENT
                    | FILEOPERATION_FLAGS.FOF_NOERRORUI
                    | FILEOPERATION_FLAGS.FOFX_EARLYFAILURE);

                sinkUnk = RecycleSinkComWrappers.Instance.GetOrCreateComInterfaceForObject(sink, CreateComInterfaceFlags.None);
                var sinkIid = IFileOperationProgressSink.IID_Guid;
                var hrQi = (HRESULT)Marshal.QueryInterface(sinkUnk, in sinkIid, out var sinkCom);
                if (hrQi.Failed || sinkCom == 0)
                {
                    return new { outcome = "failed", stage = "QueryInterface", co_init_hr = initHr.Value, hr = hrQi.Value };
                }

                sinkPtr = (IFileOperationProgressSink*)sinkCom;
                op->Advise(sinkPtr, out cookie);
                advised = true;

                // 经真实 COM vtable 槽位验证 StartOperations (lpVtbl[3]) 与 PreDeleteItem (lpVtbl[11])
                sinkPtr->StartOperations();
                var vetoHr = 0;
                try
                {
                    sinkPtr->PreDeleteItem(0, null);
                }
                catch (COMException ex)
                {
                    vetoHr = ex.HResult;
                }

                return new
                {
                    outcome = "self_test_ok",
                    co_init_hr = initHr.Value,
                    cookie,
                    start_called = sink.StartCalled,
                    vetoed_probe = sink.Vetoed,
                    veto_hr = vetoHr,
                };
            }
            catch (Exception ex)
            {
                return new { outcome = "failed", stage = "exception", co_init_hr = initHr.Value, hr = ex.HResult, reason = ex.GetType().Name + ": " + ex.Message };
            }
            finally
            {
                if (advised && op != null)
                {
                    try
                    {
                        op->Unadvise(cookie);
                    }
                    catch (COMException)
                    {
                    }
                }

                if (op != null)
                {
                    op->Release();
                }

                if (sinkPtr != null)
                {
                    Marshal.Release((nint)sinkPtr);
                }

                if (sinkUnk != 0)
                {
                    Marshal.Release(sinkUnk);
                }

                GC.KeepAlive(sink);
                if (shouldUninit)
                {
                    PInvoke.CoUninitialize();
                }
            }
        }

        private static object ExecuteOnSta(string path, string? expectedFileId, bool skipPrecheck)
        {
            long expectedSize = -1;
            bool isDir = false;

            if (!skipPrecheck)
            {
                // 预检时持有带 FILE_SHARE_DELETE 的句柄，核对真实路径、重解析点、硬链接与文件 ID
                const FILE_SHARE_MODE shareAll = FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE;
                using var h = Win32.Open(path, Win32.FILE_READ_ATTRIBUTES | Win32.SYNCHRONIZE, shareAll, FILE_CREATION_DISPOSITION.OPEN_EXISTING, out var openErr);
                if (h == null)
                {
                    var code = openErr is Win32.ERROR_FILE_NOT_FOUND or Win32.ERROR_PATH_NOT_FOUND ? IoCodes.NotFound : IoCodes.RecycleUnavailable;
                    return new { outcome = "precheck_failed", code, reason = "open_failed:" + openErr };
                }

                try
                {
                    var facts = Win32.Facts(h);
                    if (facts.IsReparsePoint || !Win32FileSystem.SamePath(facts.FinalPath, path))
                    {
                        return new { outcome = "precheck_failed", code = IoCodes.Race, reason = "path_changed_or_reparse" };
                    }

                    if (expectedFileId != null && !string.Equals(expectedFileId, facts.FileId, StringComparison.Ordinal))
                    {
                        return new { outcome = "precheck_failed", code = IoCodes.Race, reason = "file_id_changed" };
                    }

                    if (!facts.IsDirectory && facts.LinkCount > 1)
                    {
                        return new { outcome = "precheck_failed", code = Policy.RejectCodes.HardLink, reason = "hardlink_refused" };
                    }

                    isDir = facts.IsDirectory;
                    expectedSize = facts.Size;
                    ShellRecycleBin.RunPrecheck(path);
                }
                catch (GuardIoException ex)
                {
                    return new { outcome = "precheck_failed", code = ex.Code, reason = ex.Message };
                }
            }
            else
            {
                try
                {
                    var attrs = File.GetAttributes(Win32.Long(path));
                    isDir = (attrs & FileAttributes.Directory) != 0;
                    if (!isDir)
                    {
                        expectedSize = new FileInfo(Win32.Long(path)).Length;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            var initHr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
            var shouldUninit = initHr.Succeeded;
            try
            {
                return RunFileOperationRecycle(path, isDir, expectedSize);
            }
            finally
            {
                if (shouldUninit)
                {
                    PInvoke.CoUninitialize();
                }
            }
        }

        private static object RunFileOperationRecycle(string path, bool isDir, long expectedSize)
        {
            IFileOperation* op = null;
            IShellItem* item = null;
            nint sinkUnk = 0;
            IFileOperationProgressSink* sinkPtr = null;
            uint cookie = 0;
            var advised = false;
            var sink = new RecycleProgressSink();
            int performHr = 0;

            try
            {
                var hrCreate = FileOperation.CreateInstance(out op);
                if (hrCreate.Failed || op == null)
                {
                    return new { outcome = "failed", code = IoCodes.RecycleUnavailable, hr = hrCreate.Value, reason = "CoCreateInstance(FileOperation) failed" };
                }

                // 不加 FOF_WANTNUKEWARNING（会弹窗）；绝不静默允许非回收删除（由 PreDeleteItem 否决）
                var flags = FILEOPERATION_FLAGS.FOFX_RECYCLEONDELETE
                    | FILEOPERATION_FLAGS.FOF_ALLOWUNDO
                    | FILEOPERATION_FLAGS.FOF_NOCONFIRMATION
                    | FILEOPERATION_FLAGS.FOF_SILENT
                    | FILEOPERATION_FLAGS.FOF_NOERRORUI
                    | FILEOPERATION_FLAGS.FOF_NOCONFIRMMKDIR
                    | FILEOPERATION_FLAGS.FOFX_EARLYFAILURE;
                op->SetOperationFlags(flags);

                // ComWrappers.GetOrCreateComInterfaceForObject 返回的是 IUnknown*（仅 3 槽），
                // 必须 QueryInterface 取得真正的 IFileOperationProgressSink* 指针才能传给 Advise，
                // 否则 IFileOperation 调用 lpVtbl[3..] 会越界触发 CFG 快速失败 0xC0000409。
                sinkUnk = RecycleSinkComWrappers.Instance.GetOrCreateComInterfaceForObject(sink, CreateComInterfaceFlags.None);
                var sinkIid = IFileOperationProgressSink.IID_Guid;
                var hrQi = (HRESULT)Marshal.QueryInterface(sinkUnk, in sinkIid, out var sinkCom);
                if (hrQi.Failed || sinkCom == 0)
                {
                    return new { outcome = "failed", code = IoCodes.RecycleUnavailable, hr = hrQi.Value, reason = "QueryInterface(IFileOperationProgressSink) failed" };
                }

                sinkPtr = (IFileOperationProgressSink*)sinkCom;
                op->Advise(sinkPtr, out cookie);
                advised = true;

                fixed (char* pPath = path)
                {
                    var iid = IShellItem.IID_Guid;
                    void* voidItem = null;
                    var hrItem = PInvoke.SHCreateItemFromParsingName(new PCWSTR(pPath), null, &iid, &voidItem);
                    if (hrItem.Failed || voidItem == null)
                    {
                        return new { outcome = "failed", code = IoCodes.RecycleUnavailable, hr = hrItem.Value, reason = "SHCreateItemFromParsingName failed" };
                    }

                    item = (IShellItem*)voidItem;
                }

                op->DeleteItem(item, null);
                try
                {
                    op->PerformOperations();
                }
                catch (COMException ex)
                {
                    performHr = ex.HResult;
                }
            }
            catch (COMException ex)
            {
                performHr = ex.HResult;
            }
            finally
            {
                if (advised && op != null)
                {
                    try
                    {
                        op->Unadvise(cookie);
                    }
                    catch (COMException)
                    {
                    }
                }

                if (item != null)
                {
                    item->Release();
                }

                if (op != null)
                {
                    op->Release();
                }

                if (sinkPtr != null)
                {
                    Marshal.Release((nint)sinkPtr);
                }

                if (sinkUnk != 0)
                {
                    Marshal.Release(sinkUnk);
                }

                GC.KeepAlive(sink);
            }

            if (sink.Vetoed)
            {
                return new { outcome = "vetoed", code = IoCodes.RecycleUnavailable, hr = performHr, reason = "PreDeleteItem missing TSF_DELETE_RECYCLE_IF_POSSIBLE" };
            }

            if (sink.RecycledItemPath is { } binItem)
            {
                var infoPath = RecycleBinInfoParser.InfoPathForBinItem(binItem);
                if (infoPath != null && RecycleBinInfoParser.TryParseFile(infoPath, out var hdr) && hdr != null
                    && string.Equals(hdr.OriginalPath.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                    && (isDir || expectedSize < 0 || hdr.OriginalSize == expectedSize))
                {
                    return new
                    {
                        outcome = "recycled",
                        bin_item = binItem,
                        info_file = infoPath,
                        original_path = hdr.OriginalPath,
                        original_size = hdr.OriginalSize,
                    };
                }

                // 拿到了 $R 路径但 $I 凭据校验不过：若源已消失，视为未证实删除
                if (!Exists(path))
                {
                    return new { outcome = "deleted_unverified", code = IoCodes.RecycleUnverified, hr = performHr, reason = "info_file_verification_failed" };
                }

                return new { outcome = "failed", code = IoCodes.RecycleUnavailable, hr = performHr, reason = "info_file_verification_failed" };
            }

            if (sink.PermanentlyDeleted || !Exists(path))
            {
                return new { outcome = "deleted_unverified", code = IoCodes.RecycleUnverified, hr = performHr, reason = "PostDeleteItem_null_newly_created" };
            }

            return new { outcome = "failed", code = IoCodes.RecycleUnavailable, hr = performHr, reason = "PerformOperations_failed_item_intact" };
        }

        /// <summary>
        /// 仅用于经用户同意后的真实回收站集成测试清理测试自己放进去的那一项（绝不清空回收站）。
        /// 要求路径必须位于 \$Recycle.Bin\ 下。
        /// </summary>
        internal static bool DeleteSingleRecycledItemForTestCleanup(string binItemPath)
        {
            if (!binItemPath.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("refusing to permanently delete path outside $Recycle.Bin");
            }

            var infoPath = RecycleBinInfoParser.InfoPathForBinItem(binItemPath)
                ?? throw new InvalidOperationException("refusing to permanently delete non-$R recycle item");

            var ok = false;
            var sta = new Thread(() =>
            {
                var initHr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
                var shouldUninit = initHr.Succeeded;
                IFileOperation* op = null;
                IShellItem* item = null;
                try
                {
                    if (FileOperation.CreateInstance(out op).Failed || op == null)
                    {
                        return;
                    }

                    // 不加 FOF_ALLOWUNDO：仅彻底删除回收站里的这一项（$R）
                    op->SetOperationFlags(FILEOPERATION_FLAGS.FOF_NOCONFIRMATION | FILEOPERATION_FLAGS.FOF_SILENT | FILEOPERATION_FLAGS.FOF_NOERRORUI | FILEOPERATION_FLAGS.FOFX_EARLYFAILURE);
                    fixed (char* pPath = binItemPath)
                    {
                        var iid = IShellItem.IID_Guid;
                        void* voidItem = null;
                        if (PInvoke.SHCreateItemFromParsingName(new PCWSTR(pPath), null, &iid, &voidItem).Failed || voidItem == null)
                        {
                            return;
                        }

                        item = (IShellItem*)voidItem;
                    }

                    op->DeleteItem(item, null);
                    op->PerformOperations();
                    ok = !Exists(binItemPath);
                }
                catch (COMException)
                {
                    ok = false;
                }
                finally
                {
                    if (item != null)
                    {
                        item->Release();
                    }

                    if (op != null)
                    {
                        op->Release();
                    }

                    if (shouldUninit)
                    {
                        PInvoke.CoUninitialize();
                    }
                }
            }) { IsBackground = false };
            sta.SetApartmentState(ApartmentState.STA);
            sta.Start();
            sta.Join();

            // 物理路径删除 $R 后，如对应的单个 $I 元数据文件仍在，一并清除以免留孤儿 $I
            if (ok && File.Exists(Win32.Long(infoPath)))
            {
                try
                {
                    File.Delete(Win32.Long(infoPath));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    ok = false;
                }
            }

            return ok && !Exists(binItemPath) && !File.Exists(Win32.Long(infoPath));
        }

        private static bool Exists(string path) => File.Exists(Win32.Long(path)) || Directory.Exists(Win32.Long(path));

        private static void WriteJson(object o) => Console.Out.WriteLine(JsonSerializer.Serialize(o));
    }

    /// <summary>
    /// IFileOperation 进度回调：
    /// - PreDeleteItem：标志位不含 TSF_DELETE_RECYCLE_IF_POSSIBLE (0x80) 即返回 E_ABORT 否决；
    /// - PostDeleteItem：排除 COPYENGINE_S_NOT_HANDLED (0x00270003)；成功且新项为 NULL 判定为被永久删除；
    ///   成功且拿到新项，取出回收站中的 $R 路径。
    /// </summary>
    internal sealed unsafe class RecycleProgressSink : IFileOperationProgressSink.Interface
    {
        public bool StartCalled { get; private set; }
        public bool Vetoed { get; private set; }
        public bool PermanentlyDeleted { get; private set; }
        public string? RecycledItemPath { get; private set; }

        internal int EvaluatePreDelete(uint dwFlags)
        {
            if ((dwFlags & RecycleHelper.TSF_DELETE_RECYCLE_IF_POSSIBLE) == 0)
            {
                Vetoed = true;
                return RecycleHelper.E_ABORT;
            }

            return 0;
        }

        internal void EvaluatePostDelete(int hrDelete, string? newlyCreatedPath)
        {
            if (hrDelete < 0 || hrDelete == RecycleHelper.COPYENGINE_S_NOT_HANDLED)
            {
                return;
            }

            if (!string.IsNullOrEmpty(newlyCreatedPath))
            {
                RecycledItemPath ??= newlyCreatedPath;
            }
            else
            {
                PermanentlyDeleted = true;
            }
        }

        public HRESULT StartOperations()
        {
            StartCalled = true;
            return (HRESULT)0;
        }

        public HRESULT FinishOperations(HRESULT hrResult) => (HRESULT)0;
        public HRESULT PreRenameItem(uint dwFlags, IShellItem* psiItem, PCWSTR pszNewName) => (HRESULT)0;
        public HRESULT PostRenameItem(uint dwFlags, IShellItem* psiItem, PCWSTR pszNewName, HRESULT hrRename, IShellItem* psiNewlyCreated) => (HRESULT)0;
        public HRESULT PreMoveItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName) => (HRESULT)0;
        public HRESULT PostMoveItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName, HRESULT hrMove, IShellItem* psiNewlyCreated) => (HRESULT)0;
        public HRESULT PreCopyItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName) => (HRESULT)0;
        public HRESULT PostCopyItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName, HRESULT hrCopy, IShellItem* psiNewlyCreated) => (HRESULT)0;

        public HRESULT PreDeleteItem(uint dwFlags, IShellItem* psiItem) => (HRESULT)EvaluatePreDelete(dwFlags);

        public HRESULT PostDeleteItem(uint dwFlags, IShellItem* psiItem, HRESULT hrDelete, IShellItem* psiNewlyCreated)
        {
            string? createdPath = null;
            if (psiNewlyCreated != null)
            {
                createdPath = TryGetDisplayName(psiNewlyCreated, SIGDN.SIGDN_FILESYSPATH)
                    ?? TryGetDisplayName(psiNewlyCreated, SIGDN.SIGDN_DESKTOPABSOLUTEPARSING);
            }

            EvaluatePostDelete(hrDelete.Value, createdPath);
            return (HRESULT)0;
        }

        private static string? TryGetDisplayName(IShellItem* item, SIGDN sigdn)
        {
            try
            {
                item->GetDisplayName(sigdn, out var pwstr);
                if (pwstr.Value != null)
                {
                    try
                    {
                        return pwstr.ToString();
                    }
                    finally
                    {
                        PInvoke.CoTaskMemFree(pwstr.Value);
                    }
                }
            }
            catch (COMException)
            {
            }

            return null;
        }

        public HRESULT PreNewItem(uint dwFlags, IShellItem* psiDestinationFolder, PCWSTR pszNewName) => (HRESULT)0;
        public HRESULT PostNewItem(uint dwFlags, IShellItem* psiDestinationFolder, PCWSTR pszNewName, PCWSTR pszTemplateName, uint dwFileAttributes, HRESULT hrNew, IShellItem* psiNewItem) => (HRESULT)0;
        public HRESULT UpdateProgress(uint iWorkTotal, uint iWorkSoFar) => (HRESULT)0;
        public HRESULT ResetTimer() => (HRESULT)0;
        public HRESULT PauseTimer() => (HRESULT)0;
        public HRESULT ResumeTimer() => (HRESULT)0;
    }

    internal sealed unsafe class RecycleSinkComWrappers : ComWrappers
    {
        public static RecycleSinkComWrappers Instance { get; } = new();

        private static readonly ComInterfaceEntry* SinkEntry = BuildEntry();

        private static ComInterfaceEntry* BuildEntry()
        {
            var vtbl = (IFileOperationProgressSink.Vtbl*)RuntimeHelpers.AllocateTypeAssociatedMemory(typeof(RecycleSinkComWrappers), sizeof(IFileOperationProgressSink.Vtbl));
            ComHelpers.PopulateIUnknown<IFileOperationProgressSink>((Windows.Win32.System.Com.IUnknown.Vtbl*)vtbl);
            IFileOperationProgressSink.PopulateVTable(vtbl);

            var entry = (ComInterfaceEntry*)RuntimeHelpers.AllocateTypeAssociatedMemory(typeof(RecycleSinkComWrappers), sizeof(ComInterfaceEntry));
            entry->IID = IFileOperationProgressSink.IID_Guid;
            entry->Vtable = (nint)vtbl;
            return entry;
        }

        protected override ComInterfaceEntry* ComputeVtables(object obj, CreateComInterfaceFlags flags, out int count)
        {
            if (obj is IFileOperationProgressSink.Interface)
            {
                count = 1;
                return SinkEntry;
            }

            count = 0;
            return null;
        }

        protected override object? CreateObject(nint externalComObject, CreateObjectFlags flags) => null;

        protected override void ReleaseObjects(System.Collections.IEnumerable objects)
        {
        }
    }
}
