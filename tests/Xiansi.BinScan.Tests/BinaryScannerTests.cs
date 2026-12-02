using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Xiansi.Analyzers;

namespace Xiansi.BinScan.Tests;

/// <summary>RT-16 二进制扫描器对抗测试：托管夹具、最小自造原生 PE、放行清单与失败即关闭校验。</summary>
public sealed class BinaryScannerTests : IDisposable
{
    private static readonly MetadataReference[] Refs =
        ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
            .Where(p => Path.GetFileName(p).StartsWith("System", StringComparison.Ordinal)
                     || Path.GetFileName(p) is "netstandard.dll" or "mscorlib.dll")
            .Select(p => (MetadataReference)MetadataReference.CreateFromFile(p))
            .ToArray();

    private readonly string _tempDir;

    public BinaryScannerTests()
    {
        _tempDir = Path.Combine(@"D:\Xiansi\_spike\rt16-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // 临时目录清理尽力而为
        }
    }

    private string CompileManagedFixture(string fileName, string source)
    {
        var path = Path.Combine(_tempDir, fileName);
        var tree = CSharpSyntaxTree.ParseText(
            "using System; using System.Reflection; using System.Reflection.Emit; using System.Runtime.InteropServices;\n" + source);
        var comp = CSharpCompilation.Create(
            Path.GetFileNameWithoutExtension(fileName),
            [tree],
            Refs,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));

        var result = comp.Emit(path);
        Assert.True(result.Success, string.Join("\n", result.Diagnostics));
        return path;
    }

    private string WriteNativeFixture(string fileName, byte[] bytes)
    {
        var path = Path.Combine(_tempDir, fileName);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    [Fact]
    public void Forbidden_api_catalog_matches_analyzer_exactly()
    {
        Assert.True(ForbiddenApiCatalog.ForbiddenNatives.SetEquals(XiansiSecurityAnalyzer.ForbiddenNatives));
    }

    [Fact]
    public void Managed_fixture_with_forbidden_pinvoke_is_detected()
    {
        var dll = CompileManagedFixture("BadPInvoke.dll", """
            public static class Native {
                [DllImport("user32.dll")]
                public static extern uint SendInput(uint n, nint p, int s);

                [DllImport("user32.dll", EntryPoint = "ClipCursor")]
                public static extern bool HarmlessName(nint rect);
            }
            """);

        var findings = new BinaryScanner().ScanFile(dll);
        Assert.Contains(findings, f => f.Kind == FindingKinds.ManagedPInvoke && f.Api == "SendInput");
        Assert.Contains(findings, f => f.Kind == FindingKinds.ManagedPInvoke && f.Api == "ClipCursor");
    }

    [Fact]
    public void Managed_fixture_with_ordinal_pinvoke_is_detected()
    {
        var dll = CompileManagedFixture("BadOrdinal.dll", """
            public static class Native {
                [DllImport("user32.dll", EntryPoint = "#1754")]
                public static extern uint Innocent(uint n, nint p, int s);
            }
            """);

        var findings = new BinaryScanner().ScanFile(dll);
        Assert.Contains(findings, f => f.Kind == FindingKinds.ManagedPInvokeOrdinal && f.Api == "#1754");
    }

    [Fact]
    public void Managed_fixture_with_DefinePInvokeMethod_and_SendKeys_refs_is_detected()
    {
        var dll = CompileManagedFixture("BadEmitAndSendKeys.dll", """
            namespace System.Windows.Forms { public static class SendKeys { public static void SendWait(string k) { } } }
            public static class Sneaky {
                public static void Build() {
                    var ab = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("x"), AssemblyBuilderAccess.Run);
                    var tb = ab.DefineDynamicModule("x").DefineType("T");
                    tb.DefinePInvokeMethod("Foo", "user32.dll", MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
                        CallingConventions.Standard, typeof(bool), new[] { typeof(nint) }, CallingConvention.Winapi, CharSet.Auto);
                }
                public static string GetDynName() => "SetForegroundWindow";
            }
            """);

        var findings = new BinaryScanner().ScanFile(dll);
        Assert.Contains(findings, f => f.Kind == FindingKinds.ManagedMemberRef && f.Api == "DefinePInvokeMethod");
        Assert.Contains(findings, f => f.Kind == FindingKinds.ManagedUserString && f.Api == "SetForegroundWindow");

        // 再建一个跨程序集引用 SendKeys 的夹具（确保生成 TypeRef + MemberRef）
        var stubPath = CompileManagedFixture("FakeWinForms.dll", """
            namespace System.Windows.Forms { public static class SendKeys { public static void SendWait(string k) { } } }
            """);
        var callerPath = Path.Combine(_tempDir, "CallsSendKeys.dll");
        var ct = TestContext.Current.CancellationToken;
        var tree = CSharpSyntaxTree.ParseText(
            "public static class C { public static void M() => System.Windows.Forms.SendKeys.SendWait(\"a\"); }",
            cancellationToken: ct);
        var comp = CSharpCompilation.Create(
            "CallsSendKeys",
            [tree],
            [.. Refs, MetadataReference.CreateFromFile(stubPath)],
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        var emit = comp.Emit(callerPath, cancellationToken: ct);
        Assert.True(emit.Success, string.Join("\n", emit.Diagnostics));

        var callerFindings = new BinaryScanner().ScanFile(callerPath);
        Assert.Contains(callerFindings, f => f.Kind == FindingKinds.ManagedMemberRef && f.Api == "SendKeys");
        Assert.Contains(callerFindings, f => f.Kind == FindingKinds.ManagedTypeRef && f.Api == "SendKeys");
    }

    [Fact]
    public void Clean_managed_fixture_has_no_false_positives()
    {
        var dll = CompileManagedFixture("CleanManaged.dll", """
            public static class Safe {
                [DllImport("kernel32.dll")]
                public static extern uint GetCurrentProcessId();
                public static string Note() => "UnregisterHotKey and ResetFocus are distinct identifiers";
            }
            """);

        var findings = new BinaryScanner().ScanFile(dll);
        Assert.Empty(findings);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Native_pe_standard_import_and_user32_ordinal_are_detected(bool isPe64)
    {
        var peBytes = MinimalPeBuilder.Build(
            isPe64: isPe64,
            imports:
            [
                new("user32.dll", [
                    MinimalPeBuilder.ImportEntry.ByName("SendInput"),
                    MinimalPeBuilder.ImportEntry.ByName("RegisterHotKey"),
                    MinimalPeBuilder.ImportEntry.ByOrdinal(1754),
                ]),
                new("kernel32.dll", [
                    MinimalPeBuilder.ImportEntry.ByName("GetCurrentProcessId"),
                    MinimalPeBuilder.ImportEntry.ByOrdinal(42), // 非 user32 的按序号导入不应误报
                ]),
            ]);

        var dll = WriteNativeFixture(isPe64 ? "bad_x64.dll" : "bad_x86.dll", peBytes);
        var findings = new BinaryScanner().ScanFile(dll);

        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeImport && f.Api == "SendInput");
        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeImport && f.Api == "RegisterHotKey");
        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeImportOrdinal && f.Api == "#1754");
        Assert.DoesNotContain(findings, f => f.Api == "#42");
        Assert.DoesNotContain(findings, f => f.Api == "GetCurrentProcessId");
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(false, false)] // 32 位旧式 VA 格式延迟导入表
    public void Native_pe_delay_import_and_user32_ordinal_are_detected(bool isPe64, bool useRva)
    {
        var peBytes = MinimalPeBuilder.Build(
            isPe64: isPe64,
            delayImports:
            [
                new("USER32.DLL", [
                    MinimalPeBuilder.ImportEntry.ByName("SetForegroundWindow"),
                    MinimalPeBuilder.ImportEntry.ByOrdinal(2001),
                ]),
            ],
            delayUseRva: useRva);

        var dll = WriteNativeFixture($"delay_{(isPe64 ? "64" : "32")}_{(useRva ? "rva" : "va")}.dll", peBytes);
        var findings = new BinaryScanner().ScanFile(dll);

        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeDelayImport && f.Api == "SetForegroundWindow");
        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeDelayImportOrdinal && f.Api == "#2001");
    }

    [Fact]
    public void Native_pe_ascii_and_utf16_strings_are_detected_without_substring_false_positives()
    {
        using var payload = new MemoryStream();
        payload.Write(Encoding.ASCII.GetBytes("prefix\0SwitchToThisWindow\0UnregisterHotKey\0ResetFocus\0"));
        payload.Write(Encoding.Unicode.GetBytes("wide\0ClipCursor\0MySetFocusHelper\0"));

        var peBytes = MinimalPeBuilder.Build(
            isPe64: true,
            imports: [new("kernel32.dll", [MinimalPeBuilder.ImportEntry.ByName("GetCurrentProcessId")])],
            extraRawPayload: payload.ToArray());

        var dll = WriteNativeFixture("native_strings.dll", peBytes);
        var findings = new BinaryScanner().ScanFile(dll);

        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeStringAscii && f.Api == "SwitchToThisWindow");
        Assert.Contains(findings, f => f.Kind == FindingKinds.NativeStringUtf16 && f.Api == "ClipCursor");
        Assert.DoesNotContain(findings, f => f.Api == "RegisterHotKey");
        Assert.DoesNotContain(findings, f => f.Api == "SetFocus");
    }

    [Fact]
    public void Unallowed_finding_causes_cli_scan_to_fail_and_allowlisted_third_party_passes()
    {
        var scanDir = Path.Combine(_tempDir, "out");
        Directory.CreateDirectory(scanDir);

        var dllPath = Path.Combine(scanDir, "ThirdParty.Tray.dll");
        File.Copy(CompileManagedFixture("ThirdParty.Tray.dll", """
            public static class Tray {
                [DllImport("user32.dll")]
                public static extern bool SetForegroundWindow(nint hwnd);
            }
            """), dllPath);

        // 1. 空放行清单：必须失败
        var emptyAllow = Path.Combine(_tempDir, "empty.json");
        File.WriteAllText(emptyAllow, """{ "schema_version": 1, "entries": [] }""");

        using var out1 = new StringWriter();
        using var err1 = new StringWriter();
        var rc1 = Program.Run(["--dir", scanDir, "--allowlist", emptyAllow], out1, err1);
        Assert.NotEqual(0, rc1);
        Assert.Contains("SetForegroundWindow", err1.ToString());

        // 2. 精准放行该第三方 DLL：必须通过
        var validAllow = Path.Combine(_tempDir, "valid.json");
        File.WriteAllText(validAllow, """
            {
              "schema_version": 1,
              "entries": [
                {
                  "file": "ThirdParty.Tray.dll",
                  "api": "SetForegroundWindow",
                  "kind": "managed_pinvoke",
                  "reason": "托盘右键菜单弹出前按 Windows 规范对自身隐藏窗口调用 SetForegroundWindow"
                }
              ]
            }
            """);

        using var out2 = new StringWriter();
        using var err2 = new StringWriter();
        var rc2 = Program.Run(["--dir", scanDir, "--allowlist", validAllow, "--verbose"], out2, err2);
        Assert.Equal(0, rc2);
        Assert.Contains("[BinScan OK]", out2.ToString());
    }

    [Fact]
    public void Allowlist_entry_missing_reason_fails_scan()
    {
        var scanDir = Path.Combine(_tempDir, "out_noreason");
        Directory.CreateDirectory(scanDir);
        File.WriteAllBytes(Path.Combine(scanDir, "clean.dll"), MinimalPeBuilder.Build(
            imports: [new("kernel32.dll", [MinimalPeBuilder.ImportEntry.ByName("GetCurrentProcessId")])]));

        var badAllow = Path.Combine(_tempDir, "missing_reason.json");
        File.WriteAllText(badAllow, """
            {
              "schema_version": 1,
              "entries": [
                {
                  "file": "ThirdParty.dll",
                  "api": "SetForegroundWindow",
                  "kind": "managed_pinvoke",
                  "reason": "   "
                }
              ]
            }
            """);

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var rc = Program.Run(["--dir", scanDir, "--allowlist", badAllow], stdout, stderr);
        Assert.NotEqual(0, rc);
        Assert.Contains("缺少具体理由", stderr.ToString());
    }

    [Fact]
    public void Allowlist_for_xiansi_first_party_assembly_is_always_rejected()
    {
        var badAllow = Path.Combine(_tempDir, "first_party.json");
        File.WriteAllText(badAllow, """
            {
              "schema_version": 1,
              "entries": [
                {
                  "file": "Xiansi.Shell.dll",
                  "api": "SetForegroundWindow",
                  "kind": "managed_pinvoke",
                  "reason": "试图给闲思自身程序集加放行"
                }
              ]
            }
            """);

        var ex = Assert.Throws<InvalidDataException>(() => AllowlistValidator.LoadFromFile(badAllow));
        Assert.Contains("禁止给闲思自身程序集加放行", ex.Message);
    }

    [Fact]
    public void Allowlist_rejects_wildcards_and_unknown_kinds()
    {
        Assert.Throws<InvalidDataException>(() => AllowlistValidator.LoadFromJson("""
            { "entries": [{ "file": "*.dll", "api": "SendInput", "kind": "managed_pinvoke", "reason": "wildcard" }] }
            """));

        Assert.Throws<InvalidDataException>(() => AllowlistValidator.LoadFromJson("""
            { "entries": [{ "file": "ThirdParty.dll", "api": "SendInput", "kind": "bogus_kind", "reason": "bad kind" }] }
            """));
    }

    [Fact]
    public void Corrupted_non_pe_dll_fails_closed()
    {
        var scanDir = Path.Combine(_tempDir, "out_corrupt");
        Directory.CreateDirectory(scanDir);
        File.WriteAllBytes(Path.Combine(scanDir, "broken.dll"), Encoding.ASCII.GetBytes("not a pe file at all"));

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var rc = Program.Run(["--dir", scanDir], stdout, stderr);
        Assert.NotEqual(0, rc);
        Assert.Contains("scan_error", stderr.ToString());
    }

    [Fact]
    public void Repository_allowlist_is_valid_and_contains_no_first_party_entries()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? repoRoot = null;
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Xiansi.sln")))
            {
                repoRoot = dir.FullName;
                break;
            }

            dir = dir.Parent;
        }

        Assert.NotNull(repoRoot);
        var allowPath = Path.Combine(repoRoot, "security", "native-api-allowlist.json");
        var validator = AllowlistValidator.LoadFromFile(allowPath);
        Assert.NotEmpty(validator.Entries);
        Assert.All(validator.Entries, e =>
        {
            Assert.False(ForbiddenApiCatalog.IsFirstPartyFile(e.File));
            Assert.False(string.IsNullOrWhiteSpace(e.Reason));
        });
    }
}
