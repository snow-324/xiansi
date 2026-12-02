using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using Microsoft.CodeAnalysis.Text;

namespace Xiansi.Analyzers
{
    /// <summary>
    /// 闲思安全分析器（总方案第 11 节、12.7 节）：
    /// XS0001 禁止输入注入 / 抢前台 / 切桌面 / 全局钩子类 API；
    /// XS0002 禁止监听非回环地址（凡是不能证明绑的是回环地址的都算）；
    /// XS0003 白名单（M6 的出站代理）之外禁止任何 TCP 监听。
    /// 三条规则默认都是错误级别，违规即编译失败。
    /// </summary>
    [DiagnosticAnalyzer(LanguageNames.CSharp)]
    public sealed class XiansiSecurityAnalyzer : DiagnosticAnalyzer
    {
        public const string InputInjectionId = "XS0001";
        public const string NonLoopbackId = "XS0002";
        public const string TcpListenId = "XS0003";
        public const string AllowlistKey = "xiansi.tcp_listen_allowlist";

        private const string Category = "Xiansi.Security";

        public static readonly DiagnosticDescriptor InputInjection = new DiagnosticDescriptor(
            InputInjectionId, "禁止输入注入类 API", "闲思禁止调用或声明 {0}：它会操作你的键鼠、前台窗口或桌面",
            Category, DiagnosticSeverity.Error, isEnabledByDefault: true);

        public static readonly DiagnosticDescriptor NonLoopback = new DiagnosticDescriptor(
            NonLoopbackId, "禁止监听非回环地址", "{0} 不能证明只绑定回环地址（127.0.0.1 / ::1）",
            Category, DiagnosticSeverity.Error, isEnabledByDefault: true);

        public static readonly DiagnosticDescriptor TcpListen = new DiagnosticDescriptor(
            TcpListenId, "白名单之外禁止 TCP 监听", "{0} 在 {1} 中监听 TCP；只有白名单里的类型（出站代理）可以监听",
            Category, DiagnosticSeverity.Error, isEnabledByDefault: true);

        /// <summary>输入注入、抢焦点、切桌面、全局钩子。</summary>
        public static readonly ImmutableHashSet<string> ForbiddenNatives = ImmutableHashSet.Create(StringComparer.Ordinal,
            "SendInput", "keybd_event", "mouse_event", "SetCursorPos", "SetPhysicalCursorPos",
            "SwitchDesktop", "SetThreadDesktop", "SetForegroundWindow", "LockSetForegroundWindow", "AllowSetForegroundWindow",
            "BringWindowToTop", "SetActiveWindow", "SetFocus", "AttachThreadInput", "BlockInput",
            "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW",
            "InjectTouchInput", "InjectSyntheticPointerInput", "InitializeTouchInjection", "CreateSyntheticPointerDevice",
            "SwitchToThisWindow", "ClipCursor", "RegisterHotKey");

        private static readonly ImmutableArray<string> ReflectionForbiddenTokens =
            ForbiddenNatives.Add("SendKeys").ToImmutableArray();

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics =>
            ImmutableArray.Create(InputInjection, NonLoopback, TcpListen);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.Analyze | GeneratedCodeAnalysisFlags.ReportDiagnostics);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(start =>
            {
                start.Options.AnalyzerConfigOptionsProvider.GlobalOptions.TryGetValue(AllowlistKey, out var raw);
                var allow = new HashSet<string>(
                    (raw ?? "").Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0),
                    StringComparer.Ordinal);

                start.RegisterSymbolAction(c => AnalyzeMethodDeclaration(c), SymbolKind.Method);
                start.RegisterOperationAction(c => AnalyzeInvocation(c, allow), OperationKind.Invocation);
                start.RegisterOperationAction(c => AnalyzeCreation(c, allow), OperationKind.ObjectCreation);
                start.RegisterOperationAction(c => AnalyzeAssignment(c), OperationKind.SimpleAssignment);
                start.RegisterAdditionalFileAction(c => AnalyzeNativeMethodsTxt(c));
            });
        }

        // ------------------------------------------------------------ XS0001

        private static void AnalyzeMethodDeclaration(SymbolAnalysisContext c)
        {
            var m = (IMethodSymbol)c.Symbol;
            var entry = NativeEntryPoint(m);
            if (entry != null && (ForbiddenNatives.Contains(entry) || IsOrdinalEntryPoint(entry)))
            {
                c.ReportDiagnostic(Diagnostic.Create(InputInjection, m.Locations.FirstOrDefault(), entry));
            }
        }

        private static void AnalyzeNativeMethodsTxt(AdditionalFileAnalysisContext c)
        {
            // CsWin32 的生成清单：在这里登记被禁 API 也算违规
            if (!string.Equals(Path.GetFileName(c.AdditionalFile.Path), "NativeMethods.txt", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var text = c.AdditionalFile.GetText(c.CancellationToken);
            if (text == null)
            {
                return;
            }

            foreach (var line in text.Lines)
            {
                var name = line.ToString().Trim();
                if (ForbiddenNatives.Contains(name))
                {
                    c.ReportDiagnostic(Diagnostic.Create(InputInjection,
                        Location.Create(c.AdditionalFile.Path, line.Span, text.Lines.GetLinePositionSpan(line.Span)), name));
                }
            }
        }

        /// <summary>P/Invoke 方法的入口名：DllImport/LibraryImport 的 EntryPoint，或方法名；CsWin32 生成在 Windows.Win32 命名空间下的方法也算。</summary>
        private static string? NativeEntryPoint(IMethodSymbol m)
        {
            foreach (var a in m.GetAttributes())
            {
                var n = a.AttributeClass?.ToDisplayString();
                if (n == "System.Runtime.InteropServices.DllImportAttribute" || n == "System.Runtime.InteropServices.LibraryImportAttribute")
                {
                    foreach (var kv in a.NamedArguments)
                    {
                        if (kv.Key == "EntryPoint" && kv.Value.Value is string ep)
                        {
                            return ep;
                        }
                    }

                    return m.Name;
                }
            }

            if (m.IsExtern)
            {
                return m.Name;
            }

            var ns = m.ContainingType?.ContainingNamespace?.ToDisplayString() ?? "";
            return ns == "Windows.Win32" || ns.StartsWith("Windows.Win32.", StringComparison.Ordinal) ? m.Name : null;
        }

        private static void AnalyzeInvocation(OperationAnalysisContext c, HashSet<string> allow)
        {
            var inv = (IInvocationOperation)c.Operation;
            var m = inv.TargetMethod;
            var type = m.ContainingType?.ToDisplayString() ?? "";

            var entry = NativeEntryPoint(m);
            if (entry != null && (ForbiddenNatives.Contains(entry) || IsOrdinalEntryPoint(entry)))
            {
                c.ReportDiagnostic(Diagnostic.Create(InputInjection, inv.Syntax.GetLocation(), entry));
            }

            if (type == "System.Windows.Forms.SendKeys")
            {
                c.ReportDiagnostic(Diagnostic.Create(InputInjection, inv.Syntax.GetLocation(), "SendKeys." + m.Name));
            }

            // RT-16：动态解析（NativeLibrary.GetExport / TryGetExport、任意 GetProcAddress P/Invoke）
            if (IsDynamicNativeResolve(m, type, entry))
            {
                var nameArg = FindArgumentByOrdinal(inv, 1);
                if (nameArg == null || !TryEvaluateConstantString(nameArg.Value, out var exportName))
                {
                    c.ReportDiagnostic(Diagnostic.Create(InputInjection, inv.Syntax.GetLocation(), m.Name + "(非常量函数名)"));
                }
                else if (ForbiddenNatives.Contains(exportName) || IsOrdinalEntryPoint(exportName))
                {
                    c.ReportDiagnostic(Diagnostic.Create(InputInjection, inv.Syntax.GetLocation(), m.Name + "(" + exportName + ")"));
                }
            }

            // RT-16：运行时动态生成 P/Invoke（TypeBuilder / ModuleBuilder 等任意 DefinePInvokeMethod 重载）
            if (m.Name == "DefinePInvokeMethod")
            {
                c.ReportDiagnostic(Diagnostic.Create(InputInjection, inv.Syntax.GetLocation(), type + ".DefinePInvokeMethod"));
            }

            // RT-16：反射查找禁用类型或方法（仅当常量字符串流进反射查找 API 时才报）
            if (IsReflectionLookupMethod(m))
            {
                foreach (var arg in inv.Arguments)
                {
                    if (TryEvaluateConstantString(arg.Value, out var str))
                    {
                        var hit = FindForbiddenReflectionToken(str);
                        if (hit != null)
                        {
                            c.ReportDiagnostic(Diagnostic.Create(InputInjection, inv.Syntax.GetLocation(), m.Name + "(" + hit + ")"));
                            break;
                        }
                    }
                }
            }

            // ---------------- XS0002 / XS0003
            switch (type)
            {
                case "System.Net.Sockets.TcpListener" when m.Name == "Create":
                    c.ReportDiagnostic(Diagnostic.Create(NonLoopback, inv.Syntax.GetLocation(), "TcpListener.Create"));
                    ReportTcp(c, allow, inv.Syntax.GetLocation(), "TcpListener.Create");
                    break;

                case "System.Net.Sockets.TcpListener" when m.Name == "Start":
                    ReportTcp(c, allow, inv.Syntax.GetLocation(), "TcpListener.Start");
                    break;

                case "System.Net.Sockets.Socket" when m.Name == "Bind":
                    if (inv.Arguments.Length == 0 || !IsLoopbackEndPoint(inv.Arguments[0].Value))
                    {
                        c.ReportDiagnostic(Diagnostic.Create(NonLoopback, inv.Syntax.GetLocation(), "Socket.Bind"));
                    }

                    break;

                case "System.Net.Sockets.Socket" when m.Name == "Listen":
                    ReportTcp(c, allow, inv.Syntax.GetLocation(), "Socket.Listen");
                    break;

                case "System.Net.HttpListener" when m.Name == "Start":
                    ReportTcp(c, allow, inv.Syntax.GetLocation(), "HttpListener.Start");
                    break;

                case "System.Net.HttpListenerPrefixCollection" when m.Name == "Add":
                    if (inv.Arguments.Length == 0 || !IsLoopbackUrl(inv.Arguments[0].Value))
                    {
                        c.ReportDiagnostic(Diagnostic.Create(NonLoopback, inv.Syntax.GetLocation(), "HttpListener prefix"));
                    }

                    break;
            }

            if (type.EndsWith("KestrelServerOptions", StringComparison.Ordinal) && m.Name.StartsWith("Listen", StringComparison.Ordinal))
            {
                var loopback = m.Name == "ListenLocalhost"
                    || (m.Name == "Listen" && inv.Arguments.Length > 0 && (IsLoopbackAddress(inv.Arguments[0].Value) || IsLoopbackEndPoint(inv.Arguments[0].Value)));
                if (!loopback)
                {
                    c.ReportDiagnostic(Diagnostic.Create(NonLoopback, inv.Syntax.GetLocation(), "Kestrel " + m.Name));
                }

                ReportTcp(c, allow, inv.Syntax.GetLocation(), "Kestrel " + m.Name);
            }

            if (m.Name == "UseUrls" || (m.Name == "UseKestrel" && type.Contains("WebHost")))
            {
                foreach (var url in UrlArguments(inv))
                {
                    if (!IsLoopbackUrl(url))
                    {
                        c.ReportDiagnostic(Diagnostic.Create(NonLoopback, inv.Syntax.GetLocation(), m.Name));
                        break;
                    }
                }

                ReportTcp(c, allow, inv.Syntax.GetLocation(), m.Name);
            }
        }

        /// <summary>字符串参数（含 params string[] 展开）。</summary>
        private static IEnumerable<IOperation> UrlArguments(IInvocationOperation inv)
        {
            foreach (var a in inv.Arguments)
            {
                var v = Unwrap(a.Value);
                if (v is IArrayCreationOperation arr && arr.Initializer != null)
                {
                    foreach (var e in arr.Initializer.ElementValues)
                    {
                        yield return e;
                    }
                }
                else if (a.Value.Type?.SpecialType == SpecialType.System_String)
                {
                    yield return a.Value;
                }
            }
        }

        private static void AnalyzeCreation(OperationAnalysisContext c, HashSet<string> allow)
        {
            var op = (IObjectCreationOperation)c.Operation;
            var type = op.Type?.ToDisplayString();
            if (type == "System.Net.Sockets.TcpListener")
            {
                var ok = op.Arguments.Length >= 1 && op.Arguments[0].Value.Type?.ToDisplayString() switch
                {
                    "System.Net.IPAddress" => IsLoopbackAddress(op.Arguments[0].Value),
                    "System.Net.IPEndPoint" => IsLoopbackEndPoint(op.Arguments[0].Value),
                    _ => false, // TcpListener(int port) 绑定所有地址
                };
                if (!ok)
                {
                    c.ReportDiagnostic(Diagnostic.Create(NonLoopback, op.Syntax.GetLocation(), "new TcpListener"));
                }

                ReportTcp(c, allow, op.Syntax.GetLocation(), "new TcpListener");
            }
            else if (type == "System.Net.Sockets.UdpClient" && op.Arguments.Length > 0)
            {
                var first = op.Arguments[0];
                var t = first.Value.Type;
                var ok = t?.ToDisplayString() == "System.Net.IPEndPoint"
                    ? IsLoopbackEndPoint(first.Value)
                    : t?.SpecialType != SpecialType.System_Int32; // UdpClient(int port) 绑定所有地址
                if (!ok)
                {
                    c.ReportDiagnostic(Diagnostic.Create(NonLoopback, op.Syntax.GetLocation(), "new UdpClient"));
                }
            }
        }

        private static void AnalyzeAssignment(OperationAnalysisContext c)
        {
            var a = (ISimpleAssignmentOperation)c.Operation;
            if (a.Target is IPropertyReferenceOperation p
                && p.Property.Name == "Position"
                && p.Property.ContainingType?.ToDisplayString() == "System.Windows.Forms.Cursor")
            {
                c.ReportDiagnostic(Diagnostic.Create(InputInjection, a.Syntax.GetLocation(), "Cursor.Position"));
            }
        }

        private static void ReportTcp(OperationAnalysisContext c, HashSet<string> allow, Location loc, string what)
        {
            var owner = c.ContainingSymbol?.ContainingType;
            while (owner?.ContainingType != null && !allow.Contains(owner.ToDisplayString()))
            {
                owner = owner.ContainingType;
            }

            var name = owner?.ToDisplayString() ?? "<global>";
            if (!allow.Contains(name))
            {
                c.ReportDiagnostic(Diagnostic.Create(TcpListen, loc, what, name));
            }
        }

        // ------------------------------------------------------------ 回环判定（只认能静态证明的写法）

        private static IOperation Unwrap(IOperation op)
        {
            while (true)
            {
                if (op is IConversionOperation conv)
                {
                    op = conv.Operand;
                }
                else if (op is IParenthesizedOperation paren)
                {
                    op = paren.Operand;
                }
                else
                {
                    return op;
                }
            }
        }

        private static bool IsOrdinalEntryPoint(string entry)
        {
            return entry.TrimStart().StartsWith("#", StringComparison.Ordinal);
        }

        private static bool IsDynamicNativeResolve(IMethodSymbol m, string type, string? nativeEntry)
        {
            if (type == "System.Runtime.InteropServices.NativeLibrary"
                && (m.Name == "GetExport" || m.Name == "TryGetExport"))
            {
                return true;
            }

            return nativeEntry != null
                && (string.Equals(nativeEntry, "GetProcAddress", StringComparison.Ordinal)
                    || string.Equals(m.Name, "GetProcAddress", StringComparison.Ordinal));
        }

        private static IArgumentOperation? FindArgumentByOrdinal(IInvocationOperation inv, int ordinal)
        {
            foreach (var arg in inv.Arguments)
            {
                if (arg.Parameter != null && arg.Parameter.Ordinal == ordinal)
                {
                    return arg;
                }
            }

            return inv.Arguments.Length > ordinal ? inv.Arguments[ordinal] : null;
        }

        private static bool TryEvaluateConstantString(IOperation op, out string value)
        {
            op = Unwrap(op);
            if (op.ConstantValue.HasValue && op.ConstantValue.Value is string s)
            {
                value = s;
                return true;
            }

            if (op is IBinaryOperation bin && bin.OperatorKind == BinaryOperatorKind.Add)
            {
                if (TryEvaluateConstantString(bin.LeftOperand, out var left)
                    && TryEvaluateConstantString(bin.RightOperand, out var right))
                {
                    value = left + right;
                    return true;
                }
            }

            if (op is IInterpolatedStringOperation interp)
            {
                var sb = new System.Text.StringBuilder();
                foreach (var part in interp.Parts)
                {
                    if (part is IInterpolatedStringTextOperation txt
                        && txt.Text.ConstantValue.HasValue
                        && txt.Text.ConstantValue.Value is string ts)
                    {
                        sb.Append(ts);
                    }
                    else if (part is IInterpolationOperation ip
                        && ip.FormatString == null
                        && ip.Alignment == null
                        && TryEvaluateConstantString(ip.Expression, out var es))
                    {
                        sb.Append(es);
                    }
                    else
                    {
                        value = "";
                        return false;
                    }
                }

                value = sb.ToString();
                return true;
            }

            value = "";
            return false;
        }

        private static bool IsReflectionLookupMethod(IMethodSymbol m)
        {
            var type = m.ContainingType?.ToDisplayString() ?? "";
            switch (m.Name)
            {
                case "GetType":
                    return type == "System.Type"
                        || type == "System.Reflection.Assembly"
                        || type == "System.Reflection.Module"
                        || InheritsFrom(m.ContainingType, "System.Reflection.Assembly")
                        || InheritsFrom(m.ContainingType, "System.Reflection.Module");
                case "GetMethod":
                case "GetMember":
                case "GetProperty":
                case "GetField":
                case "InvokeMember":
                    return type == "System.Type"
                        || type == "System.Reflection.TypeInfo"
                        || type == "System.Reflection.IReflect"
                        || type == "System.Reflection.TypeExtensions"
                        || InheritsFrom(m.ContainingType, "System.Type");
                case "GetRuntimeMethod":
                case "GetRuntimeProperty":
                case "GetRuntimeField":
                    return type == "System.Reflection.RuntimeReflectionExtensions";
                case "CreateInstance":
                case "CreateInstanceFrom":
                    return type == "System.Activator"
                        || type == "System.AppDomain";
                default:
                    return false;
            }
        }

        private static bool InheritsFrom(INamedTypeSymbol? type, string fullName)
        {
            var cur = type?.BaseType;
            while (cur != null)
            {
                if (cur.ToDisplayString() == fullName)
                {
                    return true;
                }

                cur = cur.BaseType;
            }

            return false;
        }

        private static string? FindForbiddenReflectionToken(string text)
        {
            foreach (var token in ReflectionForbiddenTokens)
            {
                if (text.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return token;
                }
            }

            return null;
        }

        internal static bool IsLoopbackAddress(IOperation op)
        {
            op = Unwrap(op);
            if (op is IFieldReferenceOperation f
                && f.Field.ContainingType?.ToDisplayString() == "System.Net.IPAddress"
                && (f.Field.Name == "Loopback" || f.Field.Name == "IPv6Loopback"))
            {
                return true;
            }

            if (op is IInvocationOperation inv
                && inv.TargetMethod.ContainingType?.ToDisplayString() == "System.Net.IPAddress"
                && inv.TargetMethod.Name == "Parse"
                && inv.Arguments.Length == 1
                && inv.Arguments[0].Value.ConstantValue.Value is string s)
            {
                return s == "::1" || s.StartsWith("127.", StringComparison.Ordinal);
            }

            return false;
        }

        internal static bool IsLoopbackEndPoint(IOperation op)
        {
            op = Unwrap(op);
            return op is IObjectCreationOperation oc
                && oc.Type?.ToDisplayString() == "System.Net.IPEndPoint"
                && oc.Arguments.Length >= 1
                && IsLoopbackAddress(oc.Arguments[0].Value);
        }

        internal static bool IsLoopbackUrl(IOperation op)
        {
            op = Unwrap(op);
            if (op.ConstantValue.Value is not string url)
            {
                return false;
            }

            foreach (var prefix in new[] { "http://127.0.0.1:", "https://127.0.0.1:", "http://localhost:", "https://localhost:", "http://[::1]:", "https://[::1]:" })
            {
                if (url.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
    }
}
