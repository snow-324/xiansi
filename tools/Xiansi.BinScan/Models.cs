using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Xiansi.BinScan;

/// <summary>被禁原生 API 清单与扫描数据模型（与 Xiansi.Analyzers.XiansiSecurityAnalyzer.ForbiddenNatives 保持一致）。</summary>
public static class ForbiddenApiCatalog
{
    public static readonly ImmutableHashSet<string> ForbiddenNatives = ImmutableHashSet.Create(StringComparer.Ordinal,
        "SendInput", "keybd_event", "mouse_event", "SetCursorPos", "SetPhysicalCursorPos",
        "SwitchDesktop", "SetThreadDesktop", "SetForegroundWindow", "LockSetForegroundWindow", "AllowSetForegroundWindow",
        "BringWindowToTop", "SetActiveWindow", "SetFocus", "AttachThreadInput", "BlockInput",
        "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW",
        "InjectTouchInput", "InjectSyntheticPointerInput", "InitializeTouchInjection", "CreateSyntheticPointerDevice",
        "SwitchToThisWindow", "ClipCursor", "RegisterHotKey");

    public static readonly ImmutableArray<string> ForbiddenNativeList =
        ForbiddenNatives.OrderBy(s => s, StringComparer.Ordinal).ToImmutableArray();

    public static bool IsFirstPartyFile(string filePathOrName)
    {
        var name = Path.GetFileName(filePathOrName);
        return name.StartsWith("Xiansi.", StringComparison.OrdinalIgnoreCase);
    }
}

public static class FindingKinds
{
    public const string ManagedPInvoke = "managed_pinvoke";
    public const string ManagedPInvokeOrdinal = "managed_pinvoke_ordinal";
    public const string ManagedMemberRef = "managed_member_ref";
    public const string ManagedTypeRef = "managed_type_ref";
    public const string ManagedUserString = "managed_user_string";
    public const string NativeImport = "native_import";
    public const string NativeImportOrdinal = "native_import_ordinal";
    public const string NativeDelayImport = "native_delay_import";
    public const string NativeDelayImportOrdinal = "native_delay_import_ordinal";
    public const string NativeStringAscii = "native_string_ascii";
    public const string NativeStringUtf16 = "native_string_utf16";
    public const string ScanError = "scan_error";

    public static readonly ImmutableHashSet<string> AllAllowableKinds = ImmutableHashSet.Create(StringComparer.Ordinal,
        ManagedPInvoke,
        ManagedPInvokeOrdinal,
        ManagedMemberRef,
        ManagedTypeRef,
        ManagedUserString,
        NativeImport,
        NativeImportOrdinal,
        NativeDelayImport,
        NativeDelayImportOrdinal,
        NativeStringAscii,
        NativeStringUtf16);
}

public sealed record ScanFinding(
    string RootLabel,
    string RelativePath,
    string FileName,
    string Kind,
    string Api,
    string Detail,
    bool IsFirstParty);

public sealed class AllowlistFile
{
    [JsonPropertyName("schema_version")]
    public int SchemaVersion { get; set; } = 1;

    [JsonPropertyName("description")]
    public string? Description { get; set; }

    [JsonPropertyName("entries")]
    public List<AllowlistEntry> Entries { get; set; } = [];
}

public sealed class AllowlistEntry
{
    [JsonPropertyName("file")]
    public string File { get; set; } = "";

    [JsonPropertyName("api")]
    public string Api { get; set; } = "";

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "";

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "";
}

public sealed record EvaluatedFinding(
    ScanFinding Finding,
    bool Allowed,
    AllowlistEntry? MatchedRule);

public sealed record ScanSummary(
    int FilesScanned,
    IReadOnlyList<EvaluatedFinding> Findings,
    IReadOnlyList<string> Errors)
{
    public IReadOnlyList<EvaluatedFinding> UnallowedFindings =>
        Findings.Where(f => !f.Allowed).ToList();

    public IReadOnlyList<EvaluatedFinding> AllowedFindings =>
        Findings.Where(f => f.Allowed).ToList();

    public bool Passed => Errors.Count == 0 && Findings.All(f => f.Allowed);
}
