using System.Text;

namespace Xiansi.Guard.Policy.Commands;

internal static class ReviewSummaryBuilder
{
    public const int MaxUtf8Bytes = 4096;
    private const string TruncationSuffix = "…(截断)";

    public static string Build(
        CommandShell shell,
        IReadOnlyList<string> summaryLines,
        IReadOnlyList<CommandFinding> findings,
        IReadOnlyList<ScriptRef> scripts)
    {
        var sb = new StringBuilder();
        sb.Append("shell=").Append(FormatShell(shell));
        sb.Append(" findings=").Append(findings.Count);

        foreach (var line in summaryLines)
        {
            sb.Append('\n').Append(line);
        }

        foreach (var f in findings)
        {
            sb.Append("\nhit[")
                .Append(f.Category)
                .Append(':')
                .Append(f.RuleId)
                .Append("] ")
                .Append(f.Reason);
        }

        foreach (var s in scripts)
        {
            sb.Append("\nscript[")
                .Append(s.Verdict)
                .Append("] ")
                .Append(s.Path)
                .Append(" exists=")
                .Append(s.Exists)
                .Append(" motw=")
                .Append(s.FromInternet);
        }

        return TruncateUtf8(sb.ToString(), MaxUtf8Bytes);
    }

    public static string BuildFailure(CommandShell shell, string ruleId, string detail)
    {
        var text = $"shell={FormatShell(shell)} fail_closed={ruleId}\ndetail={detail}";
        return TruncateUtf8(text, MaxUtf8Bytes);
    }

    public static string TruncateEvidence(string text)
    {
        const int maxChars = 200;
        var clean = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return clean.Length <= maxChars ? clean : clean[..maxChars];
    }

    public static string TruncateUtf8(string text, int maxBytes)
    {
        var byteCount = Encoding.UTF8.GetByteCount(text);
        if (byteCount <= maxBytes)
        {
            return text;
        }

        var suffixBytes = Encoding.UTF8.GetByteCount(TruncationSuffix);
        var budget = maxBytes - suffixBytes;
        var used = 0;
        var charEnd = 0;
        while (charEnd < text.Length)
        {
            var isSurrogatePair = char.IsHighSurrogate(text[charEnd])
                && charEnd + 1 < text.Length
                && char.IsLowSurrogate(text[charEnd + 1]);
            var step = isSurrogatePair ? 2 : 1;
            var stepBytes = Encoding.UTF8.GetByteCount(text.AsSpan(charEnd, step));
            if (used + stepBytes > budget)
            {
                break;
            }

            used += stepBytes;
            charEnd += step;
        }

        return text[..charEnd] + TruncationSuffix;
    }

    private static string FormatShell(CommandShell shell)
    {
        if (shell == CommandShell.PowerShell)
        {
            return "powershell";
        }

        if (shell == CommandShell.Cmd)
        {
            return "cmd";
        }

        if (shell == CommandShell.Bash)
        {
            return "bash";
        }

        return "unknown";
    }
}
