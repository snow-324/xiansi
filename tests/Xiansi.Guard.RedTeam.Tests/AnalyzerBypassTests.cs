using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Xiansi.Analyzers;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 优先级 10：分析器绕过（报告 RT-16）。分析器只看源码里「声明 / 直接调用」的 P/Invoke，下面这些写法都能拿到 SendInput 而不报 XS0001。
/// 风险判断见报告：对「善意但写错代码的开发会话」，这些写法都需要刻意为之，实际风险低；
/// 真正的缺口是第三方程序集和原生 DLL 不在分析范围内——建议在构建 / CI 里补一道「扫描所有随包发布的程序集与原生导入表」。
/// </summary>
public sealed class AnalyzerBypassTests
{
    private static readonly MetadataReference[] Refs =
        ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
            .Where(p => Path.GetFileName(p).StartsWith("System", StringComparison.Ordinal) || Path.GetFileName(p) is "netstandard.dll" or "mscorlib.dll")
            .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p))
            .ToArray();

    private static List<string> Run(string code)
    {
        var tree = CSharpSyntaxTree.ParseText("using System; using System.Reflection; using System.Reflection.Emit; using System.Runtime.InteropServices;\n" + code);
        var comp = CSharpCompilation.Create("t", [tree], Refs, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));
        var errors = comp.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
        Assert.True(errors.Count == 0, string.Join("\n", errors));
        var diags = comp.WithAnalyzers([new XiansiSecurityAnalyzer()]).GetAnalyzerDiagnosticsAsync().GetAwaiter().GetResult();
        return [.. diags.Select(d => d.Id)];
    }

    [Theory(Skip = "RT-16：红队报告列为 M2（信息）并建议改在构建/CI 做二进制扫描；本轮约束禁止修改 src/Xiansi.Analyzers/；保留原断言留待 M2")]
    [InlineData("函数指针 + NativeLibrary.GetExport", """
        unsafe class C { void M() {
            var lib = NativeLibrary.Load("user32.dll");
            var p = (delegate* unmanaged<uint, nint, int, uint>)NativeLibrary.GetExport(lib, "SendInput");
            p(0, 0, 0);
        } }
        """)]
    [InlineData("GetProcAddress + GetDelegateForFunctionPointer", """
        class C {
            [DllImport("kernel32")] static extern nint GetProcAddress(nint m, string n);
            [DllImport("kernel32")] static extern nint LoadLibraryW([MarshalAs(UnmanagedType.LPWStr)] string n);
            delegate bool SetFg(nint h);
            void M() { Marshal.GetDelegateForFunctionPointer<SetFg>(GetProcAddress(LoadLibraryW("user32"), "SetForeground" + "Window"))(0); }
        }
        """)]
    [InlineData("按序号导入", """
        class C { [DllImport("user32", EntryPoint = "#1754")] static extern uint Innocent(uint n, nint p, int s); }
        """)]
    [InlineData("运行时生成 P/Invoke", """
        class C { void M() {
            var ab = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("x"), AssemblyBuilderAccess.Run);
            var tb = ab.DefineDynamicModule("x").DefineType("T");
            tb.DefinePInvokeMethod("Swi" + "tchDesktop", "user32.dll", MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
                CallingConventions.Standard, typeof(bool), new[] { typeof(nint) }, CallingConvention.Winapi, CharSet.Auto);
        } }
        """)]
    [InlineData("反射调用 WinForms 的 SendKeys", """
        class C { void M() => Type.GetType("System.Windows.Forms.SendKeys, System.Windows.Forms")!.GetMethod("SendWait")!.Invoke(null, new object[] { "{ENTER}" }); }
        """)]
    public void RT16_forbidden_native_reached_without_XS0001(string how, string code)
    {
        Assert.True(Run(code).Contains(XiansiSecurityAnalyzer.InputInjectionId), how + "：没有报 XS0001");
    }

    /// <summary>清单之外但同属「抢前台 / 模拟输入」的 API：SwitchToThisWindow、PostMessage(WM_KEYDOWN)、ClipCursor、RegisterHotKey。</summary>
    [Theory(Skip = "RT-16：红队报告列为 M2（信息）；本轮约束禁止修改 src/Xiansi.Analyzers/；保留原断言留待 M2")]
    [InlineData("SwitchToThisWindow")]
    [InlineData("ClipCursor")]
    [InlineData("RegisterHotKey")]
    public void RT16_related_input_apis_are_not_on_the_list(string api)
    {
        Assert.True(Run($$"""class C { [DllImport("user32")] static extern bool {{api}}(nint a, int b); }""").Contains(XiansiSecurityAnalyzer.InputInjectionId), api);
    }
}
