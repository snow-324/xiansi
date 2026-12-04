using System.Runtime.InteropServices;
using System.Text.Json;
using Xiansi.Guard.Policy.VirtualDesktop;

namespace Xiansi.Guard.VirtualDesktop;

internal sealed record UiaWorkerRequest(
    string Mode,
    long TargetHwnd,
    string? ElementId = null,
    string? Action = null,
    string? Value = null,
    int MaxNodes = 128);

internal sealed record UiaWorkerResponse(
    bool Succeeded,
    string? WindowTitle,
    IReadOnlyList<VirtualDesktopUiaNode>? Nodes = null,
    string? StateBefore = null,
    string? StateAfter = null,
    string? ReadbackValue = null,
    string? ErrorCode = null,
    string? ErrorDetail = null);

/// <summary>
/// 通过 CreateProcessW(STARTUPINFO.lpDesktop) 直接启动在隐藏桌面上的原生 STA UIA Worker。
/// 无需切换线程桌面，零 WPF 依赖，直接通过系统内置 COM CUIAutomation 执行只读树枚举与控件模式操作。
/// </summary>
internal static class HiddenDesktopUiaWorker
{
    private const int TreeScopeDescendants = 4;
    private const int PropertyControlType = 30003;
    private const int PropertyName = 30005;
    private const int PropertyIsEnabled = 30010;
    private const int PropertyAutomationId = 30011;
    private const int PatternInvoke = 10000;
    private const int PatternValue = 10002;
    private const int PatternSelectionItem = 10010;
    private const int PatternToggle = 10015;
    private const uint ClsctxInprocServer = 1;
    private const uint CoinitApartmentThreaded = 0x2;

    private static readonly Guid ClsidCuiAutomation = new("FF48DBA4-60EF-4201-AA87-54103EEF594E");
    private static readonly Guid IidIuiAutomation = new("30CBE57D-D9D0-452A-AB13-7AC5AC4825EE");

    [DllImport("ole32.dll")]
    private static extern int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [DllImport("ole32.dll")]
    private static extern void CoUninitialize();

    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(
        ref Guid rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IUIAutomation ppv);

    public static int Run(string[] args)
    {
        string? reqPath = null;
        string? respPath = null;
        for (var i = 0; i + 1 < args.Length; i += 2)
        {
            if (args[i] == "--req")
            {
                reqPath = args[i + 1];
            }
            else if (args[i] == "--resp")
            {
                respPath = args[i + 1];
            }
        }

        if (string.IsNullOrWhiteSpace(reqPath) || string.IsNullOrWhiteSpace(respPath))
        {
            return 2;
        }

        var hrInit = CoInitializeEx(0, CoinitApartmentThreaded);
        try
        {
            var req = JsonSerializer.Deserialize<UiaWorkerRequest>(File.ReadAllText(reqPath));
            if (req == null || req.TargetHwnd == 0)
            {
                WriteResponse(respPath, new UiaWorkerResponse(false, string.Empty, ErrorCode: "invalid_worker_request"));
                return 1;
            }

            var clsid = ClsidCuiAutomation;
            var iid = IidIuiAutomation;
            var hr = CoCreateInstance(ref clsid, 0, ClsctxInprocServer, ref iid, out var uia);
            if (hr < 0 || uia == null)
            {
                WriteResponse(respPath, new UiaWorkerResponse(false, string.Empty, ErrorCode: "uia_init_failed", ErrorDetail: $"hr=0x{hr:X8}"));
                return 1;
            }

            var hwnd = new nint(req.TargetHwnd);
            var title = VirtualDesktopWin32.ReadWindowTitle(hwnd);
            uia.ElementFromHandle(hwnd, out var root);
            if (root == null)
            {
                WriteResponse(respPath, new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeUiaUnsupported));
                return 0;
            }

            uia.CreateTrueCondition(out var trueCond);
            root.FindAll(TreeScopeDescendants, trueCond, out var all);
            if (all == null)
            {
                WriteResponse(respPath, new UiaWorkerResponse(true, title, Nodes: []));
                return 0;
            }

            all.GetLength(out var count);
            if (string.Equals(req.Mode, "tree", StringComparison.Ordinal))
            {
                var limit = Math.Clamp(req.MaxNodes, 1, 512);
                var take = Math.Min(count, limit);
                var nodes = new List<VirtualDesktopUiaNode>(take);
                for (var i = 0; i < take; i++)
                {
                    all.GetElement(i, out var el);
                    if (el != null)
                    {
                        nodes.Add(ReadNode(el, $"el_{i}"));
                    }
                }

                WriteResponse(respPath, new UiaWorkerResponse(true, title, Nodes: nodes));
                return 0;
            }

            if (string.Equals(req.Mode, "action", StringComparison.Ordinal))
            {
                var resp = ExecuteAction(all, count, req, title);
                WriteResponse(respPath, resp);
                return 0;
            }

            WriteResponse(respPath, new UiaWorkerResponse(false, title, ErrorCode: "unknown_worker_mode"));
            return 1;
        }
        catch (Exception ex)
        {
            WriteResponse(respPath, new UiaWorkerResponse(false, string.Empty, ErrorCode: "uia_worker_error", ErrorDetail: ex.Message));
            return 1;
        }
        finally
        {
            if (hrInit >= 0)
            {
                CoUninitialize();
            }
        }
    }

    private static UiaWorkerResponse ExecuteAction(
        IUIAutomationElementArray all,
        int count,
        UiaWorkerRequest req,
        string title)
    {
        if (string.IsNullOrWhiteSpace(req.ElementId)
            || !req.ElementId.StartsWith("el_", StringComparison.Ordinal)
            || !int.TryParse(req.ElementId.AsSpan(3), out var index)
            || index < 0
            || index >= count)
        {
            return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeElementNotFound);
        }

        all.GetElement(index, out var el);
        if (el == null)
        {
            return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeElementNotFound);
        }

        var before = ReadStateSnapshot(el);
        switch (req.Action)
        {
            case "invoke":
                el.GetCurrentPattern(PatternInvoke, out var invObj);
                if (invObj is not IUIAutomationInvokePattern inv)
                {
                    return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeUiaUnsupported);
                }

                inv.Invoke();
                break;

            case "set_value":
                el.GetCurrentPattern(PatternValue, out var valObj);
                if (valObj is not IUIAutomationValuePattern vp)
                {
                    return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeUiaUnsupported);
                }

                vp.SetValue(req.Value ?? string.Empty);
                break;

            case "toggle":
                el.GetCurrentPattern(PatternToggle, out var togObj);
                if (togObj is not IUIAutomationTogglePattern tp)
                {
                    return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeUiaUnsupported);
                }

                tp.Toggle();
                break;

            case "select":
                el.GetCurrentPattern(PatternSelectionItem, out var selObj);
                if (selObj is not IUIAutomationSelectionItemPattern sp)
                {
                    return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeUiaUnsupported);
                }

                sp.Select();
                break;

            default:
                return new UiaWorkerResponse(false, title, ErrorCode: VirtualDesktopPolicy.CodeActionNotAllowed);
        }

        Thread.Sleep(100);
        var after = ReadStateSnapshot(el);
        return new UiaWorkerResponse(true, title, StateBefore: before, StateAfter: after, ReadbackValue: after);
    }

    private static VirtualDesktopUiaNode ReadNode(IUIAutomationElement el, string elementId)
    {
        var ctrlType = ReadControlTypeName(el);
        var autoId = ReadStringProperty(el, PropertyAutomationId);
        var name = ReadStringProperty(el, PropertyName);
        var enabled = ReadBoolProperty(el, PropertyIsEnabled);
        var patterns = new List<string>(4);
        if (HasPattern(el, PatternInvoke)) patterns.Add("invoke");
        if (HasPattern(el, PatternValue)) patterns.Add("value");
        if (HasPattern(el, PatternToggle)) patterns.Add("toggle");
        if (HasPattern(el, PatternSelectionItem)) patterns.Add("selection_item");
        return new VirtualDesktopUiaNode(elementId, ctrlType, autoId, name, patterns, enabled);
    }

    private static string ReadStateSnapshot(IUIAutomationElement el)
    {
        try
        {
            el.GetCurrentPattern(PatternValue, out var valObj);
            if (valObj is IUIAutomationValuePattern vp)
            {
                vp.GetCurrentValue(out var v);
                return v ?? string.Empty;
            }

            el.GetCurrentPattern(PatternToggle, out var togObj);
            if (togObj is IUIAutomationTogglePattern tp)
            {
                tp.GetCurrentToggleState(out var st);
                return st switch { 1 => "on", 2 => "indeterminate", _ => "off" };
            }

            el.GetCurrentPattern(PatternSelectionItem, out var selObj);
            if (selObj is IUIAutomationSelectionItemPattern sp)
            {
                sp.GetCurrentIsSelected(out var selected);
                return selected != 0 ? "selected" : "unselected";
            }
        }
        catch
        {
        }

        return ReadStringProperty(el, PropertyName);
    }

    private static bool HasPattern(IUIAutomationElement el, int patternId)
    {
        try
        {
            el.GetCurrentPattern(patternId, out var obj);
            return obj != null;
        }
        catch
        {
            return false;
        }
    }

    private static string ReadStringProperty(IUIAutomationElement el, int propId)
    {
        try
        {
            el.GetCurrentPropertyValue(propId, out var val);
            return val as string ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static bool ReadBoolProperty(IUIAutomationElement el, int propId)
    {
        try
        {
            el.GetCurrentPropertyValue(propId, out var val);
            return val is bool b && b;
        }
        catch
        {
            return false;
        }
    }

    private static string ReadControlTypeName(IUIAutomationElement el)
    {
        try
        {
            el.GetCurrentPropertyValue(PropertyControlType, out var val);
            if (val is int id)
            {
                return id switch
                {
                    50000 => "Button",
                    50002 => "CheckBox",
                    50003 => "ComboBox",
                    50004 => "Edit",
                    50005 => "Hyperlink",
                    50007 => "ListItem",
                    50008 => "List",
                    50011 => "MenuItem",
                    50013 => "RadioButton",
                    50019 => "TabItem",
                    50020 => "Text",
                    50030 => "Document",
                    50032 => "Window",
                    50033 => "Pane",
                    _ => $"Control({id})",
                };
            }
        }
        catch
        {
        }

        return "Unknown";
    }

    private static void WriteResponse(string path, UiaWorkerResponse resp)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(path, JsonSerializer.Serialize(resp));
    }

    // COM vtable definitions matching Windows SDK UIAutomationClient.h (IUnknown-based)
    [ComImport, Guid("30CBE57D-D9D0-452A-AB13-7AC5AC4825EE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomation
    {
        void Reserved03();
        void Reserved04();
        void Reserved05();
        void ElementFromHandle(nint hwnd, [MarshalAs(UnmanagedType.Interface)] out IUIAutomationElement? element);
        void Reserved07();
        void Reserved08();
        void Reserved09();
        void Reserved10();
        void Reserved11();
        void Reserved12();
        void Reserved13();
        void Reserved14();
        void Reserved15();
        void Reserved16();
        void Reserved17();
        void Reserved18();
        void Reserved19();
        void Reserved20();
        void CreateTrueCondition([MarshalAs(UnmanagedType.Interface)] out IUIAutomationCondition newCondition);
    }

    [ComImport, Guid("352FFBA8-0973-437C-A61F-F64CAFD81DF9"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationCondition
    {
    }

    [ComImport, Guid("14314595-B4BC-4055-95F2-58F2E42C9855"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationElementArray
    {
        void GetLength(out int length);
        void GetElement(int index, [MarshalAs(UnmanagedType.Interface)] out IUIAutomationElement? element);
    }

    [ComImport, Guid("D22108AA-8AC5-49A5-837B-37BBB3D7591E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationElement
    {
        void Reserved03();
        void Reserved04();
        void Reserved05();
        void FindAll(int scope, [MarshalAs(UnmanagedType.Interface)] IUIAutomationCondition condition, [MarshalAs(UnmanagedType.Interface)] out IUIAutomationElementArray? found);
        void Reserved07();
        void Reserved08();
        void Reserved09();
        void GetCurrentPropertyValue(int propertyId, [MarshalAs(UnmanagedType.Struct)] out object? retVal);
        void Reserved11();
        void Reserved12();
        void Reserved13();
        void Reserved14();
        void Reserved15();
        void GetCurrentPattern(int patternId, [MarshalAs(UnmanagedType.IUnknown)] out object? patternObject);
    }

    [ComImport, Guid("FB377FBE-8EA6-46D5-9C73-6499642D3059"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationInvokePattern
    {
        void Invoke();
    }

    [ComImport, Guid("A94CD8B1-0844-4CD6-9D2D-640537AB39E9"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationValuePattern
    {
        void SetValue([MarshalAs(UnmanagedType.BStr)] string val);
        void GetCurrentValue([MarshalAs(UnmanagedType.BStr)] out string? retVal);
    }

    [ComImport, Guid("94CF8058-9B8D-4AB9-8BFD-4CD0A33C8C70"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationTogglePattern
    {
        void Toggle();
        void GetCurrentToggleState(out int retVal);
    }

    [ComImport, Guid("A8EFA66A-0FDA-421A-9194-38021F3578EA"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationSelectionItemPattern
    {
        void Select();
        void AddToSelection();
        void RemoveFromSelection();
        void GetCurrentIsSelected(out int retVal);
    }
}
