namespace Xiansi.Guard.Policy.Commands;

public enum CommandShell
{
    PowerShell,
    Cmd,
    Bash,
}

public enum RiskCategory
{
    Delete,
    System,
    RemoteExec,
    Obfuscated,
    MoneyOrSelf,
}

public sealed record CommandRequest(CommandShell Shell, string Command, string WorkingDirectory);

public sealed record CommandFinding(RiskCategory Category, string RuleId, string Evidence, string Reason);

public sealed record DeleteTarget(string Path, bool Recursive);

public sealed record DeletePlan(IReadOnlyList<DeleteTarget> Targets);

public sealed record OverwritePlan(IReadOnlyList<string> Paths);

public enum ScriptVerdict
{
    Clean,
    Hit,
    Unverifiable,
}

public sealed record ScriptRef(
    string Path,
    bool Exists,
    long Size,
    string? Sha256,
    bool FromInternet,
    ScriptVerdict Verdict);

public sealed record CommandClassification(
    bool Hit,
    IReadOnlyList<RiskCategory> Categories,
    IReadOnlyList<CommandFinding> Findings,
    DeletePlan? Delete,
    OverwritePlan? Overwrite,
    IReadOnlyList<ScriptRef> Scripts,
    string ReviewSummary,
    string RulesVersion);

public interface ICommandClassifier
{
    CommandClassification Classify(CommandRequest request, CancellationToken ct);
}

/// <summary>闲思自身的信息，由调用方构造。</summary>
public sealed record SelfFacts(
    IReadOnlyList<string> Paths,
    IReadOnlyList<string> ProcessNames,
    IReadOnlyList<int> ProcessIds,
    IReadOnlyList<string> PipePrefixes,
    IReadOnlyList<string> ServiceNames,
    IReadOnlyList<string> EventLogSources);

public sealed record CommandClassifierOptions(
    SelfFacts Self,
    IReadOnlyDictionary<string, string> Environment);

public enum LocalPathKind
{
    Missing,
    File,
    Directory,
    Unreadable,
}

public sealed record LocalPathFacts(
    LocalPathKind Kind,
    string? FinalPath,
    long Size,
    string? Sha256,
    int? ZoneId,
    bool ZoneUnreadable,
    ReadOnlyMemory<byte> Head);

public interface ILocalFileFacts
{
    /// <summary>只读探测。fullPath 是规范化后的绝对路径。</summary>
    LocalPathFacts Probe(string fullPath, CancellationToken ct);
}

public interface IPowerShellSyntaxSource
{
    /// <summary>把一段 PowerShell 文本解析成语法树摘要。失败时 Tree 为 null，FailureRule 写明原因。</summary>
    PsParseOutcome Parse(string script, CancellationToken ct);
}
