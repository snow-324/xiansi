using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;
using Xiansi.Analyzers;

namespace Xiansi.Guard.Tests.Analyzers;

/// <summary>Roslyn 分析器测试：XS0001 输入注入、XS0002 非回环监听、XS0003 白名单之外的 TCP 监听。</summary>
public sealed class SecurityAnalyzerTests
{
    private const string Stubs = """
        namespace Windows.Win32 { public static partial class PInvoke { public static bool CloseHandle(nint h) => true; } }
        namespace System.Windows.Forms { public static class SendKeys { public static void SendWait(string k) { } } public static class Cursor { public static System.Drawing.Point Position { get; set; } } }
        namespace System.Drawing { public struct Point { } }
        namespace Microsoft.AspNetCore.Server.Kestrel.Core { public class KestrelServerOptions { public void ListenAnyIP(int p) { } public void ListenLocalhost(int p) { } public void Listen(System.Net.IPAddress a, int p) { } } }
        namespace Microsoft.AspNetCore.Hosting { public interface IWebHostBuilder { } public static class Ext { public static IWebHostBuilder UseUrls(this IWebHostBuilder b, params string[] urls) => b; } }
        """;

    private static readonly MetadataReference[] Refs =
        ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
            .Where(p => Path.GetFileName(p).StartsWith("System", StringComparison.Ordinal) || Path.GetFileName(p) == "netstandard.dll" || Path.GetFileName(p) == "mscorlib.dll")
            .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p))
            .ToArray();

    private sealed class Globals(string allowlist) : AnalyzerConfigOptionsProvider
    {
        public override AnalyzerConfigOptions GlobalOptions { get; } = new Opts(allowlist);
        public override AnalyzerConfigOptions GetOptions(SyntaxTree tree) => new Opts("");
        public override AnalyzerConfigOptions GetOptions(AdditionalText textFile) => new Opts("");

        private sealed class Opts(string allow) : AnalyzerConfigOptions
        {
            public override bool TryGetValue(string key, out string value)
            {
                value = allow;
                return key == XiansiSecurityAnalyzer.AllowlistKey && allow.Length > 0;
            }
        }
    }

    private sealed class Txt(string path, string text) : AdditionalText
    {
        public override string Path { get; } = path;
        public override SourceText GetText(CancellationToken cancellationToken = default) => SourceText.From(text);
    }

    private static List<string> Run(string code, string allowlist = "", params AdditionalText[] extra)
    {
        var tree = CSharpSyntaxTree.ParseText("using System; using System.Net; using System.Net.Sockets; using System.Runtime.InteropServices;\n" + code + "\n" + Stubs);
        var comp = CSharpCompilation.Create("t", [tree], Refs, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));
        var options = new AnalyzerOptions([.. extra], new Globals(allowlist));
        var diags = comp.WithAnalyzers([new XiansiSecurityAnalyzer()], options).GetAnalyzerDiagnosticsAsync().GetAwaiter().GetResult();
        return [.. diags.Select(d => d.Id).Order()];
    }

    [Theory]
    [InlineData("""class C { [DllImport("user32")] static extern uint SendInput(uint n, nint p, int s); }""")]
    [InlineData("""class C { [DllImport("user32", EntryPoint = "SetForegroundWindow")] static extern bool Innocent(nint h); }""")]
    [InlineData("""class C { [DllImport("user32")] static extern void keybd_event(byte a, byte b, uint c, nint d); }""")]
    [InlineData("""class C { [DllImport("user32")] static extern void mouse_event(uint a, int b, int c, uint d, nint e); }""")]
    [InlineData("""class C { [DllImport("user32")] static extern bool SetCursorPos(int x, int y); }""")]
    [InlineData("""class C { [DllImport("user32")] static extern bool SwitchDesktop(nint h); }""")]
    [InlineData("""class C { [DllImport("user32")] static extern nint SetWindowsHookExW(int id, nint fn, nint mod, uint tid); }""")]
    [InlineData("""class C { [DllImport("user32")] static extern bool BlockInput(bool b); }""")]
    public void Input_injection_declarations_are_errors(string code) =>
        Assert.Contains(XiansiSecurityAnalyzer.InputInjectionId, Run(code));

    [Fact]
    public void Calls_to_forbidden_natives_are_errors()
    {
        var ids = Run("""class C { [DllImport("user32")] static extern bool SetCursorPos(int x, int y); void M() { SetCursorPos(0, 0); } }""");
        Assert.Equal(2, ids.Count(i => i == XiansiSecurityAnalyzer.InputInjectionId));
        // CsWin32 生成的方法（Windows.Win32 命名空间）：声明和调用都报
        var cswin32 = Run("namespace Windows.Win32 { public static partial class PInvoke { public static bool SetWindowsHookEx(int a) => true; } } class C { void M() { Windows.Win32.PInvoke.SetWindowsHookEx(1); } }");
        Assert.Equal(2, cswin32.Count(i => i == XiansiSecurityAnalyzer.InputInjectionId));
        Assert.Empty(Run("class C { void M() { Windows.Win32.PInvoke.CloseHandle(0); } }"));
    }

    [Fact]
    public void Managed_input_helpers_are_errors()
    {
        Assert.Contains(XiansiSecurityAnalyzer.InputInjectionId, Run("""class C { void M() { System.Windows.Forms.SendKeys.SendWait("{ENTER}"); } }"""));
        Assert.Contains(XiansiSecurityAnalyzer.InputInjectionId, Run("class C { void M() { System.Windows.Forms.Cursor.Position = default; } }"));
    }

    [Fact]
    public void CsWin32_generation_list_is_checked()
    {
        Assert.Contains(XiansiSecurityAnalyzer.InputInjectionId, Run("class C {}", "", new Txt(@"C:\p\NativeMethods.txt", "CreateFile\nSendInput\n")));
        Assert.Empty(Run("class C {}", "", new Txt(@"C:\p\NativeMethods.txt", "CreateFile\nGetFinalPathNameByHandle\n")));
        Assert.Empty(Run("class C {}", "", new Txt(@"C:\p\other.txt", "SendInput")));
    }

    [Theory]
    [InlineData("new TcpListener(IPAddress.Any, 80)", true)]
    [InlineData("new TcpListener(IPAddress.IPv6Any, 80)", true)]
    [InlineData("new TcpListener(5000)", true)]
    [InlineData("new TcpListener(IPAddress.Parse(\"0.0.0.0\"), 80)", true)]
    [InlineData("new TcpListener(IPAddress.Parse(\"192.168.1.2\"), 80)", true)]
    [InlineData("new TcpListener(new IPEndPoint(IPAddress.Any, 80))", true)]
    [InlineData("new TcpListener(IPAddress.Loopback, 80)", false)]
    [InlineData("new TcpListener(IPAddress.IPv6Loopback, 80)", false)]
    [InlineData("new TcpListener(IPAddress.Parse(\"127.0.0.1\"), 80)", false)]
    [InlineData("new TcpListener(IPAddress.Parse(\"::1\"), 80)", false)]
    [InlineData("new TcpListener(new IPEndPoint(IPAddress.Loopback, 80))", false)]
    public void TcpListener_must_prove_loopback_and_is_never_allowed_outside_allowlist(string expr, bool nonLoopback)
    {
        var ids = Run($"class C {{ object M() => {expr}; }}");
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, ids);
        Assert.Equal(nonLoopback, ids.Contains(XiansiSecurityAnalyzer.NonLoopbackId));
    }

    [Fact]
    public void Variable_address_cannot_be_proven_loopback()
    {
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { object M(IPAddress a) => new TcpListener(a, 1); }"));
    }

    [Fact]
    public void Allowlisted_type_may_listen_on_loopback_only()
    {
        const string code = "namespace P { class EgressProxy { object M() => new TcpListener(IPAddress.Loopback, 1); object N() => new TcpListener(IPAddress.Any, 1); class Inner { object K() => new TcpListener(IPAddress.Loopback, 2); } } }";
        var ids = Run(code, "P.EgressProxy");
        Assert.DoesNotContain(XiansiSecurityAnalyzer.TcpListenId, ids);
        Assert.Single(ids, XiansiSecurityAnalyzer.NonLoopbackId);
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, Run(code, "Other.Type"));
    }

    [Fact]
    public void Other_listen_apis_are_covered()
    {
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { object M() => TcpListener.Create(1); }"));
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, Run("class C { void M(TcpListener l) => l.Start(); }"));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { void M(Socket s) => s.Bind(new IPEndPoint(IPAddress.Any, 0)); }"));
        Assert.DoesNotContain(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { void M(Socket s) => s.Bind(new IPEndPoint(IPAddress.Loopback, 0)); }"));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { void M(Socket s, EndPoint e) => s.Bind(e); }"));
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, Run("class C { void M(Socket s) => s.Listen(); }"));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("""class C { void M(HttpListener h) => h.Prefixes.Add("http://+:80/"); }"""));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("""class C { void M(HttpListener h, string s) => h.Prefixes.Add(s); }"""));
        Assert.DoesNotContain(XiansiSecurityAnalyzer.NonLoopbackId, Run("""class C { void M(HttpListener h) => h.Prefixes.Add("http://127.0.0.1:8080/"); }"""));
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, Run("class C { void M(HttpListener h) => h.Start(); }"));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { object M() => new UdpClient(5000); }"));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { object M() => new UdpClient(new IPEndPoint(IPAddress.Any, 0)); }"));
        Assert.Empty(Run("class C { object M() => new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)); object N() => new UdpClient(); }"));
    }

    [Fact]
    public void Kestrel_and_urls_are_covered()
    {
        var any = Run("class C { void M(Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions o) => o.ListenAnyIP(80); }");
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, any);
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, any);
        var local = Run("class C { void M(Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions o) => o.ListenLocalhost(80); }");
        Assert.DoesNotContain(XiansiSecurityAnalyzer.NonLoopbackId, local);
        Assert.Contains(XiansiSecurityAnalyzer.TcpListenId, local);
        Assert.DoesNotContain(XiansiSecurityAnalyzer.NonLoopbackId, Run("class C { void M(Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions o) => o.Listen(IPAddress.Loopback, 80); }"));
        Assert.Contains(XiansiSecurityAnalyzer.NonLoopbackId, Run("""class C { object M(Microsoft.AspNetCore.Hosting.IWebHostBuilder b) => Microsoft.AspNetCore.Hosting.Ext.UseUrls(b, "http://0.0.0.0:5000"); }"""));
        Assert.DoesNotContain(XiansiSecurityAnalyzer.NonLoopbackId, Run("""class C { object M(Microsoft.AspNetCore.Hosting.IWebHostBuilder b) => Microsoft.AspNetCore.Hosting.Ext.UseUrls(b, "http://localhost:5000"); }"""));
    }

    [Fact]
    public void Named_pipes_and_outbound_clients_are_fine()
    {
        Assert.Empty(Run("""class C { object M() => new System.IO.Pipes.NamedPipeServerStream("x"); object N() => new TcpClient(); }"""));
    }

    /// <summary>运行时复核：Guard 程序集里没有任何被禁的 P/Invoke 导入，无 HttpListener，且 TCP 监听白名单仅限 GuardOutboundProxy。</summary>
    [Fact]
    public void Guard_assembly_imports_no_forbidden_natives_and_no_listeners()
    {
        var path = typeof(Xiansi.Guard.Engine.GuardEngine).Assembly.Location;
        using var pe = new PEReader(File.OpenRead(path));
        var md = pe.GetMetadataReader();
        var imports = new List<string>();
        foreach (var h in md.MethodDefinitions)
        {
            var m = md.GetMethodDefinition(h);
            var imp = m.GetImport();
            if (!imp.Name.IsNil)
            {
                imports.Add(md.GetString(imp.Name));
            }
        }

        Assert.NotEmpty(imports);
        Assert.DoesNotContain(imports, XiansiSecurityAnalyzer.ForbiddenNatives.Contains);
        var typeRefs = md.TypeReferences.Select(t => md.GetTypeReference(t)).Select(t => md.GetString(t.Namespace) + "." + md.GetString(t.Name)).ToImmutableHashSet();
        Assert.DoesNotContain("System.Net.HttpListener", typeRefs);

        // M6-1（第 58 条）：唯一允许监听 TCP 的类型是 Xiansi.Guard.Proxy.GuardOutboundProxy（由 XS0002/XS0003 强制只绑 127.0.0.1）
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? globalConfig = null;
        while (dir != null)
        {
            var candidate = Path.Combine(dir.FullName, "xiansi.globalconfig");
            if (File.Exists(candidate))
            {
                globalConfig = File.ReadAllText(candidate);
                break;
            }

            dir = dir.Parent;
        }

        Assert.NotNull(globalConfig);
        var allowLine = globalConfig!.Split('\n').Select(l => l.Trim()).Single(l => l.StartsWith(XiansiSecurityAnalyzer.AllowlistKey, StringComparison.Ordinal));
        var allowedTypes = allowLine.Split('=', 2)[1].Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(["Xiansi.Guard.Proxy.GuardOutboundProxy"], allowedTypes);
    }
}
