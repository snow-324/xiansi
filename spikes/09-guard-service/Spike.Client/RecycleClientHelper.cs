using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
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

namespace Spike.Client
{
    internal sealed record RecycleOutcome(
        bool Ok,
        string? BinItemPath,
        string? InfoFilePath,
        int HResult,
        string? Reason);

    /// <summary>
    /// 改编自 src/Xiansi.Guard/Platform/RecycleHelper.cs：
    /// 仅回收 D:\Xiansi\_spike\m7-0\ 下的测试夹具文件，绝不清空、还原或删除回收站中任何内容。
    /// </summary>
    internal static unsafe class RecycleClientHelper
    {
        private const uint TSF_DELETE_RECYCLE_IF_POSSIBLE = 0x00000080;
        private const int COPYENGINE_S_NOT_HANDLED = 0x00270003;
        private const int E_ABORT = unchecked((int)0x80004004);

        public static RecycleOutcome RecycleSingleFixtureFile(string filePath)
        {
            var full = Path.GetFullPath(filePath);
            if (!full.StartsWith(@"D:\Xiansi\_spike\m7-0\", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"安全保护：拒绝回收非 M7-0 夹具路径：{full}");
            }

            RecycleOutcome? outcome = null;
            var sta = new Thread(() => outcome = RunOnSta(full)) { IsBackground = false };
            sta.SetApartmentState(ApartmentState.STA);
            sta.Start();
            sta.Join();

            return outcome ?? new RecycleOutcome(false, null, null, -1, "sta_no_result");
        }

        private static RecycleOutcome RunOnSta(string path)
        {
            var initHr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
            var shouldUninit = initHr.Succeeded;
            IFileOperation* op = null;
            IShellItem* item = null;
            nint sinkUnk = 0;
            IFileOperationProgressSink* sinkPtr = null;
            uint cookie = 0;
            var advised = false;
            var sink = new ProgressSink();
            int performHr = 0;

            try
            {
                var hrCreate = FileOperation.CreateInstance(out op);
                if (hrCreate.Failed || op == null)
                {
                    return new RecycleOutcome(false, null, null, hrCreate.Value, "CoCreateInstance(FileOperation) failed");
                }

                var flags = FILEOPERATION_FLAGS.FOFX_RECYCLEONDELETE
                    | FILEOPERATION_FLAGS.FOF_ALLOWUNDO
                    | FILEOPERATION_FLAGS.FOF_NOCONFIRMATION
                    | FILEOPERATION_FLAGS.FOF_SILENT
                    | FILEOPERATION_FLAGS.FOF_NOERRORUI
                    | FILEOPERATION_FLAGS.FOF_NOCONFIRMMKDIR
                    | FILEOPERATION_FLAGS.FOFX_EARLYFAILURE;
                op->SetOperationFlags(flags);

                sinkUnk = SinkComWrappers.Instance.GetOrCreateComInterfaceForObject(sink, CreateComInterfaceFlags.None);
                var sinkIid = IFileOperationProgressSink.IID_Guid;
                var hrQi = (HRESULT)Marshal.QueryInterface(sinkUnk, in sinkIid, out var sinkCom);
                if (hrQi.Failed || sinkCom == 0)
                {
                    return new RecycleOutcome(false, null, null, hrQi.Value, "QueryInterface(IFileOperationProgressSink) failed");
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
                        return new RecycleOutcome(false, null, null, hrItem.Value, "SHCreateItemFromParsingName failed");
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
                if (shouldUninit)
                {
                    PInvoke.CoUninitialize();
                }
            }

            if (sink.Vetoed)
            {
                return new RecycleOutcome(false, null, null, performHr, "PreDeleteItem vetoed (missing TSF_DELETE_RECYCLE_IF_POSSIBLE)");
            }

            if (sink.RecycledItemPath is { } binItem)
            {
                var infoPath = InfoPathForBinItem(binItem);
                return new RecycleOutcome(infoPath != null, binItem, infoPath, performHr, infoPath != null ? null : "unable_to_derive_$I_path");
            }

            return new RecycleOutcome(false, null, null, performHr, sink.PermanentlyDeleted ? "permanently_deleted_without_$R" : "perform_operations_no_recycled_item");
        }

        private static string? InfoPathForBinItem(string binItemPath)
        {
            var dir = Path.GetDirectoryName(binItemPath);
            var leaf = Path.GetFileName(binItemPath);
            if (string.IsNullOrEmpty(dir) || leaf.Length < 3 || !leaf.StartsWith("$R", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return Path.Combine(dir, "$I" + leaf[2..]);
        }

        private sealed unsafe class ProgressSink : IFileOperationProgressSink.Interface
        {
            public bool Vetoed { get; private set; }
            public bool PermanentlyDeleted { get; private set; }
            public string? RecycledItemPath { get; private set; }

            public HRESULT StartOperations() => (HRESULT)0;
            public HRESULT FinishOperations(HRESULT hrResult) => (HRESULT)0;
            public HRESULT PreRenameItem(uint dwFlags, IShellItem* psiItem, PCWSTR pszNewName) => (HRESULT)0;
            public HRESULT PostRenameItem(uint dwFlags, IShellItem* psiItem, PCWSTR pszNewName, HRESULT hrRename, IShellItem* psiNewlyCreated) => (HRESULT)0;
            public HRESULT PreMoveItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName) => (HRESULT)0;
            public HRESULT PostMoveItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName, HRESULT hrMove, IShellItem* psiNewlyCreated) => (HRESULT)0;
            public HRESULT PreCopyItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName) => (HRESULT)0;
            public HRESULT PostCopyItem(uint dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, PCWSTR pszNewName, HRESULT hrCopy, IShellItem* psiNewlyCreated) => (HRESULT)0;

            public HRESULT PreDeleteItem(uint dwFlags, IShellItem* psiItem)
            {
                if ((dwFlags & TSF_DELETE_RECYCLE_IF_POSSIBLE) == 0)
                {
                    Vetoed = true;
                    return (HRESULT)E_ABORT;
                }

                return (HRESULT)0;
            }

            public HRESULT PostDeleteItem(uint dwFlags, IShellItem* psiItem, HRESULT hrDelete, IShellItem* psiNewlyCreated)
            {
                if (hrDelete.Value < 0 || hrDelete.Value == COPYENGINE_S_NOT_HANDLED)
                {
                    return (HRESULT)0;
                }

                string? created = null;
                if (psiNewlyCreated != null)
                {
                    created = TryGetDisplayName(psiNewlyCreated, SIGDN.SIGDN_FILESYSPATH)
                        ?? TryGetDisplayName(psiNewlyCreated, SIGDN.SIGDN_DESKTOPABSOLUTEPARSING);
                }

                if (!string.IsNullOrEmpty(created))
                {
                    RecycledItemPath ??= created;
                }
                else
                {
                    PermanentlyDeleted = true;
                }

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

        private sealed unsafe class SinkComWrappers : ComWrappers
        {
            public static SinkComWrappers Instance { get; } = new();
            private static readonly ComInterfaceEntry* SinkEntry = BuildEntry();

            private static ComInterfaceEntry* BuildEntry()
            {
                var vtbl = (IFileOperationProgressSink.Vtbl*)RuntimeHelpers.AllocateTypeAssociatedMemory(typeof(SinkComWrappers), sizeof(IFileOperationProgressSink.Vtbl));
                ComHelpers.PopulateIUnknown<IFileOperationProgressSink>((Windows.Win32.System.Com.IUnknown.Vtbl*)vtbl);
                IFileOperationProgressSink.PopulateVTable(vtbl);

                var entry = (ComInterfaceEntry*)RuntimeHelpers.AllocateTypeAssociatedMemory(typeof(SinkComWrappers), sizeof(ComInterfaceEntry));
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
            protected override void ReleaseObjects(System.Collections.IEnumerable objects) { }
        }
    }
}
