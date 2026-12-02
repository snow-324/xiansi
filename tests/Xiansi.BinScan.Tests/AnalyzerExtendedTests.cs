using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xiansi.Analyzers;

namespace Xiansi.BinScan.Tests;

/// <summary>RT-16 分析器（XS0001）扩展边界与非误报测试。</summary>
public sealed class AnalyzerExtendedTests
{
    private static readonly MetadataReference[] Refs =
        ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
            .Where(p => Path.GetFileName(p).StartsWith("System", StringComparison.Ordinal)
                     || Path.GetFileName(p) is "netstandard.dll" or "mscorlib.dll")
            .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p))
            .ToArray();

    private static List<string> Run(string code)
    {
        var tree = CSharpSyntaxTree.ParseText(
            "using System; using System.Reflection; using System.Reflection.Emit; using System.Runtime.InteropServices;\n" + code);
        var comp = CSharpCompilation.Create(
            "t",
            [tree],
            Refs,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));
        var errors = comp.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
        Assert.True(errors.Count == 0, string.Join("\n", errors));
        var diags = comp.WithAnalyzers([new XiansiSecurityAnalyzer()]).GetAnalyzerDiagnosticsAsync().GetAwaiter().GetResult();
        return [.. diags.Select(d => d.Id)];
    }

    [Theory]
    [InlineData("NativeLibrary.TryGetExport 常量拼接禁用名", """
        class C { void M(nint lib) { NativeLibrary.TryGetExport(lib, "Register" + "HotKey", out _); } }
        """)]
    [InlineData("NativeLibrary.GetExport 非常量变量（失败即关闭）", """
        class C { void M(nint lib, string fn) { NativeLibrary.GetExport(lib, fn); } }
        """)]
    [InlineData("NativeLibrary.TryGetExport 非常量变量（失败即关闭）", """
        class C { void M(nint lib, string fn) { NativeLibrary.TryGetExport(lib, fn, out _); } }
        """)]
    [InlineData("NativeLibrary.GetExport 命名参数乱序", """
        class C { void M(nint lib) { NativeLibrary.GetExport(name: "ClipCursor", handle: lib); } }
        """)]
    [InlineData("NativeLibrary.GetExport 按序号字符串", """
        class C { void M(nint lib) { NativeLibrary.GetExport(lib, "#1754"); } }
        """)]
    [InlineData("GetProcAddress 别名 P/Invoke + const 禁用名", """
        class C {
            [DllImport("kernel32", EntryPoint = "GetProcAddress")] static extern nint Resolve(nint m, string n);
            const string Target = "SwitchTo" + "ThisWindow";
            void M(nint m) { Resolve(m, Target); }
        }
        """)]
    [InlineData("GetProcAddress 非常量变量（失败即关闭）", """
        class C {
            [DllImport("kernel32")] static extern nint GetProcAddress(nint m, string n);
            void M(nint m, string fn) { GetProcAddress(m, fn); }
        }
        """)]
    [InlineData("GetProcAddress 整数序号指针（失败即关闭）", """
        class C {
            [DllImport("kernel32")] static extern nint GetProcAddress(nint m, nint ord);
            void M(nint m) { GetProcAddress(m, (nint)1754); }
        }
        """)]
    [InlineData("LibraryImport 按序号导入", """
        partial class C {
            [LibraryImport("user32", EntryPoint = "#1754")]
            static partial void OrdinalLib(uint n);
        }
        """)]
    [InlineData("LibraryImport 禁用 API", """
        partial class C {
            [LibraryImport("user32", EntryPoint = "ClipCursor")]
            static partial void ClipLib(nint p);
        }
        """)]
    [InlineData("ModuleBuilder.DefinePInvokeMethod", """
        class C {
            void M() {
                var ab = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("x"), AssemblyBuilderAccess.Run);
                ab.DefineDynamicModule("x").DefinePInvokeMethod("Foo", "user32.dll",
                    MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
                    CallingConventions.Standard, typeof(bool), Type.EmptyTypes, CallingConvention.Winapi, CharSet.Auto);
            }
        }
        """)]
    [InlineData("Assembly.GetType 含 SendKeys 常量拼接", """
        class C { void M(Assembly a) { a.GetType("System.Windows.Forms." + "SendKeys"); } }
        """)]
    [InlineData("Type.GetMethod 含禁用名", """
        class C { void M(Type t) { t.GetMethod("SetCursor" + "Pos"); } }
        """)]
    public void Extended_bypass_patterns_report_XS0001(string why, string code)
    {
        Assert.True(Run(code).Contains(XiansiSecurityAnalyzer.InputInjectionId), why + "：未报 XS0001");
    }

    [Fact]
    public void Safe_strings_and_safe_constant_dynamic_exports_do_not_false_positive()
    {
        var diags = Run("""
            class C {
                [DllImport("kernel32")] static extern nint GetProcAddress(nint m, string n);
                static readonly string[] Docs = ["SendInput", "SetForegroundWindow", "SendKeys", "SwitchToThisWindow", "ClipCursor", "RegisterHotKey"];
                void M(nint lib, Type t, Assembly a) {
                    _ = Docs.Length;
                    _ = NativeLibrary.GetExport(lib, "sqlite3_version");
                    _ = NativeLibrary.TryGetExport(lib, "sqlite3_libversion", out _);
                    _ = GetProcAddress(lib, "GetCurrentProcessId");
                    _ = Type.GetType("System.String");
                    _ = a.GetType("System.Int32");
                    _ = t.GetMethod("ToString");
                }
            }
            """);

        Assert.Empty(diags);
    }
}
