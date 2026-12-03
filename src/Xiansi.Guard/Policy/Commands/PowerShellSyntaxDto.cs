namespace Xiansi.Guard.Policy.Commands;

public enum PsCallOperator
{
    None,
    Ampersand,
    Dot,
}

public enum PsArgKind
{
    Parameter,
    Literal,
    ExpandableString,
    Variable,
    Splatting,
    ScriptBlock,
    Array,
    Dynamic,
}

public sealed record PsCommandArg(
    PsArgKind Kind,
    string? Name,
    string? Value,
    string RawText,
    bool HasAttachedArg,
    PsArgKind AttachedArgKind,
    bool HasSubExpressions,
    bool HasBacktick,
    IReadOnlyList<string> NestedVariables,
    IReadOnlyList<string> ArrayElements);

public sealed record PsRedirection(
    bool IsMerging,
    string FromStream,
    string? ToStream,
    bool Append,
    string? Target,
    bool TargetIsDynamic,
    string RawText);

public sealed record PsPipelineElement(
    bool IsCommand,
    string? CommandName,
    string RawText,
    bool IsDynamicCommand,
    bool CommandHasBacktick,
    bool CommandHasSmartQuotes,
    PsCallOperator CallOperator,
    IReadOnlyList<PsCommandArg> Args,
    IReadOnlyList<PsRedirection> Redirections);

public sealed record PsPipeline(
    string RawText,
    IReadOnlyList<PsPipelineElement> Elements,
    bool InControlFlow = false);

public sealed record PsMemberCall(
    bool IsStatic,
    string? TypeName,
    string TargetText,
    string? MethodName,
    bool MethodIsDynamic,
    IReadOnlyList<PsCommandArg> Arguments,
    string RawText);

public sealed record PsMemberAccess(
    string TargetText,
    string? MemberName,
    bool MemberIsDynamic,
    string RawText);

public sealed record PsTypeRef(
    string FullName,
    string RawText);

public sealed record PsVariableRef(
    string Name,
    bool Splatted,
    string RawText);

public sealed record PsStringOp(
    string Operator,
    string RawText,
    bool InvolvesCharOrInt);

public sealed record PsStringLiteral(
    string Value,
    string RawText,
    bool IsExpandable,
    bool IsHereString,
    bool HasSmartQuotes);

public sealed record PsAssignment(
    string TargetVar,
    string? RightLiteral,
    string RightText);

public sealed record PsSyntaxTree(
    IReadOnlyList<PsPipeline> Pipelines,
    IReadOnlyList<PsMemberCall> MemberCalls,
    IReadOnlyList<PsMemberAccess> MemberAccesses,
    IReadOnlyList<PsTypeRef> TypeRefs,
    IReadOnlyList<PsVariableRef> Variables,
    IReadOnlyList<PsStringOp> StringOps,
    IReadOnlyList<PsStringLiteral> StringLiterals,
    IReadOnlyList<PsAssignment> Assignments);

public sealed record PsParseOutcome(
    PsSyntaxTree? Tree,
    string? FailureRule,
    string? FailureDetail)
{
    public static PsParseOutcome Success(PsSyntaxTree tree) => new(tree, null, null);

    public static PsParseOutcome Fail(string ruleId, string detail) => new(null, ruleId, detail);
}
