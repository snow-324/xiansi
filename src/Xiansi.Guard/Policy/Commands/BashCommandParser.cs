using System.Globalization;
using System.Text;

namespace Xiansi.Guard.Policy.Commands;

internal sealed record BashRedirection(
    string Operator,
    bool Append,
    bool IsMerging,
    string Target,
    string RawText);

internal sealed record BashToken(
    string Value,
    string RawText,
    bool IsDynamic,
    bool HasAnsiCEscape,
    bool IsProcessSubstitution,
    IReadOnlyList<string> CommandSubstitutions,
    IReadOnlyList<string> ProcessSubstitutions);

internal sealed record BashSimpleCommand(
    IReadOnlyList<BashToken> Tokens,
    IReadOnlyList<BashRedirection> Redirections,
    string? HereDocBody,
    int PipelineIndex,
    int PositionInPipeline,
    string RawText);

internal sealed record BashParseResult(
    IReadOnlyList<BashSimpleCommand> Commands,
    IReadOnlyList<CommandFinding> ParseFindings);

internal static class BashCommandParser
{
    public static BashParseResult Parse(string command, IReadOnlyDictionary<string, string> env)
    {
        var findings = new List<CommandFinding>();
        var commands = new List<BashSimpleCommand>();
        var localEnv = new Dictionary<string, string>(env, StringComparer.OrdinalIgnoreCase);
        var currentTokens = new List<BashToken>();
        var currentRedirs = new List<BashRedirection>();
        var pipeIdx = 0;
        var posInPipe = 0;
        string? pendingHereDocDelimiter = null;
        var pendingHereDocStripTabs = false;
        int? pendingHereDocCommandIndex = null;
        string? capturedHereDoc = null;
        var stmtStart = 0;
        var i = 0;

        while (i < command.Length)
        {
            var ch = command[i];
            if (ch == ' ' || ch == '\t' || ch == '\r')
            {
                i++;
                continue;
            }

            if (ch == '\n')
            {
                var lineEnd = i;
                i++;
                if (pendingHereDocDelimiter is not null)
                {
                    var body = ReadHereDocBody(command, ref i, pendingHereDocDelimiter, pendingHereDocStripTabs);
                    pendingHereDocDelimiter = null;
                    pendingHereDocStripTabs = false;
                    if (pendingHereDocCommandIndex is { } hdIdx)
                    {
                        commands[hdIdx] = commands[hdIdx] with { HereDocBody = body };
                        pendingHereDocCommandIndex = null;
                    }
                    else
                    {
                        capturedHereDoc = body;
                    }
                }

                FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..lineEnd], commands, localEnv);
                capturedHereDoc = null;
                pipeIdx++;
                posInPipe = 0;
                stmtStart = i;
                continue;
            }

            if (ch == '#')
            {
                while (i < command.Length && command[i] != '\n')
                {
                    i++;
                }

                continue;
            }

            if (ch == ';')
            {
                var countBefore = commands.Count;
                FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..i], commands, localEnv);
                if (pendingHereDocDelimiter is not null && pendingHereDocCommandIndex is null && commands.Count > countBefore)
                {
                    pendingHereDocCommandIndex = commands.Count - 1;
                }

                capturedHereDoc = null;
                pipeIdx++;
                posInPipe = 0;
                i++;
                stmtStart = i;
                continue;
            }

            if (ch == '(')
            {
                if (i + 1 < command.Length && command[i + 1] == ')')
                {
                    // 函数定义 f() 头部
                    currentTokens.Clear();
                    currentRedirs.Clear();
                    i += 2;
                    stmtStart = i;
                    continue;
                }

                FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..i], commands, localEnv);
                capturedHereDoc = null;
                pipeIdx++;
                posInPipe = 0;
                i++;
                stmtStart = i;
                continue;
            }

            if (ch == ')')
            {
                FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..i], commands, localEnv);
                capturedHereDoc = null;
                pipeIdx++;
                posInPipe = 0;
                i++;
                stmtStart = i;
                continue;
            }

            if ((ch == '{' || ch == '}') && currentTokens.Count == 0 && currentRedirs.Count == 0)
            {
                i++;
                stmtStart = i;
                continue;
            }

            if (ch == '|')
            {
                if (i + 1 < command.Length && command[i + 1] == '|')
                {
                    FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..i], commands, localEnv);
                    capturedHereDoc = null;
                    pipeIdx++;
                    posInPipe = 0;
                    i += 2;
                    stmtStart = i;
                }
                else
                {
                    FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..i], commands, localEnv);
                    capturedHereDoc = null;
                    posInPipe++;
                    i += (i + 1 < command.Length && command[i + 1] == '&') ? 2 : 1;
                    stmtStart = i;
                }

                continue;
            }

            if (ch == '&')
            {
                if (i + 1 < command.Length && command[i + 1] == '>')
                {
                    var redir = ReadRedirection(command, ref i, localEnv, findings, ref pendingHereDocDelimiter, ref pendingHereDocStripTabs);
                    currentRedirs.Add(redir);
                    continue;
                }

                FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..i], commands, localEnv);
                capturedHereDoc = null;
                pipeIdx++;
                posInPipe = 0;
                i += (i + 1 < command.Length && command[i + 1] == '&') ? 2 : 1;
                stmtStart = i;
                continue;
            }

            if (IsRedirectionStart(command, i))
            {
                var redir = ReadRedirection(command, ref i, localEnv, findings, ref pendingHereDocDelimiter, ref pendingHereDocStripTabs);
                currentRedirs.Add(redir);
                continue;
            }

            var token = ReadWord(command, ref i, localEnv, findings);
            currentTokens.Add(token);
        }

        FlushCommand(currentTokens, currentRedirs, capturedHereDoc, pipeIdx, posInPipe, command[stmtStart..], commands, localEnv);
        return new BashParseResult(commands, findings);
    }

    private static bool IsRedirectionStart(string s, int index)
    {
        var pos = index;
        if (char.IsAsciiDigit(s[pos]) && pos + 1 < s.Length && (s[pos + 1] == '>' || s[pos + 1] == '<'))
        {
            pos++;
        }

        if (s[pos] == '<' || s[pos] == '>')
        {
            // <(cmd) / >(cmd) 是进程替换，不是重定向
            if (pos + 1 < s.Length && s[pos + 1] == '(' && pos == index)
            {
                return false;
            }

            return true;
        }

        return false;
    }

    private static BashRedirection ReadRedirection(
        string s,
        ref int index,
        IReadOnlyDictionary<string, string> env,
        List<CommandFinding> findings,
        ref string? pendingHereDocDelimiter,
        ref bool pendingHereDocStripTabs)
    {
        var start = index;
        if (s[index] == '&')
        {
            index++;
        }
        else if (char.IsAsciiDigit(s[index]))
        {
            index++;
        }

        var opChar = s[index];
        index++;
        var append = false;
        var isHereDoc = false;
        var stripTabs = false;

        if (opChar == '>' && index < s.Length && s[index] == '>')
        {
            append = true;
            index++;
        }
        else if (opChar == '>' && index < s.Length && s[index] == '|')
        {
            index++;
        }
        else if (opChar == '>' && index < s.Length && s[index] == '&')
        {
            index++;
            while (index < s.Length && (char.IsAsciiDigit(s[index]) || s[index] == '-'))
            {
                index++;
            }

            var mergeOp = s[start..index];
            return new BashRedirection(mergeOp, false, true, "", mergeOp);
        }
        else if (opChar == '<' && index < s.Length && s[index] == '>')
        {
            index++;
        }
        else if (opChar == '<' && index < s.Length && s[index] == '<')
        {
            index++;
            if (index < s.Length && s[index] == '<')
            {
                index++;
            }
            else
            {
                isHereDoc = true;
                if (index < s.Length && s[index] == '-')
                {
                    stripTabs = true;
                    index++;
                }
            }
        }

        var op = s[start..index];
        while (index < s.Length && (s[index] == ' ' || s[index] == '\t'))
        {
            index++;
        }

        var target = index < s.Length && !IsControlChar(s[index])
            ? ReadWord(s, ref index, env, findings).Value
            : "";

        if (isHereDoc && target.Length > 0)
        {
            pendingHereDocDelimiter = target;
            pendingHereDocStripTabs = stripTabs;
        }

        return new BashRedirection(op, append, false, target, s[start..index]);
    }

    private static string ReadHereDocBody(string s, ref int index, string delimiter, bool stripTabs)
    {
        var body = new StringBuilder();
        while (index < s.Length)
        {
            var nl = s.IndexOf('\n', index);
            var lineEnd = nl < 0 ? s.Length : nl;
            var line = s[index..lineEnd].TrimEnd('\r');
            index = nl < 0 ? s.Length : nl + 1;

            var checkLine = stripTabs ? line.TrimStart('\t') : line;
            if (string.Equals(checkLine, delimiter, StringComparison.Ordinal))
            {
                break;
            }

            if (body.Length > 0)
            {
                body.Append('\n');
            }

            body.Append(line);
        }

        return body.ToString();
    }

    private static bool IsControlChar(char ch) => ";|&\n<>()".Contains(ch);

    private static BashToken ReadWord(
        string s,
        ref int index,
        IReadOnlyDictionary<string, string> env,
        List<CommandFinding> findings)
    {
        var start = index;
        var sb = new StringBuilder();
        var isDynamic = false;
        var hasAnsiCEscape = false;
        var isProcSub = false;
        var cmdSubs = new List<string>();
        var procSubs = new List<string>();

        while (index < s.Length)
        {
            var ch = s[index];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')')
            {
                break;
            }

            if ((ch == '<' || ch == '>') && index + 1 < s.Length && s[index + 1] == '(')
            {
                index += 2;
                var inner = ReadBalancedParen(s, ref index, findings);
                isProcSub = true;
                isDynamic = true;
                procSubs.Add(inner);
                sb.Append(ch).Append('(').Append(inner).Append(')');
                continue;
            }

            if (ch == '<' || ch == '>')
            {
                break;
            }

            if (ch == '\'')
            {
                ReadSingleQuoted(s, ref index, sb, findings);
                continue;
            }

            if (ch == '"')
            {
                ReadDoubleQuoted(s, ref index, sb, env, ref isDynamic, cmdSubs, findings);
                continue;
            }

            if (ch == '\\')
            {
                index++;
                if (index < s.Length)
                {
                    if (s[index] != '\n')
                    {
                        sb.Append(s[index]);
                    }

                    index++;
                }

                continue;
            }

            if (ch == '`')
            {
                var inner = ReadBacktick(s, ref index, findings);
                isDynamic = true;
                cmdSubs.Add(inner);
                sb.Append('`').Append(inner).Append('`');
                continue;
            }

            if (ch == '$')
            {
                if (index + 1 < s.Length && s[index + 1] == '\'')
                {
                    ReadAnsiCQuoted(s, ref index, sb, ref hasAnsiCEscape, findings);
                    continue;
                }

                if (index + 1 < s.Length && s[index + 1] == '(')
                {
                    index += 2;
                    var inner = ReadBalancedParen(s, ref index, findings);
                    isDynamic = true;
                    cmdSubs.Add(inner);
                    sb.Append("$(").Append(inner).Append(')');
                    continue;
                }

                ReadDollarVar(s, ref index, sb, env, ref isDynamic, findings);
                continue;
            }

            sb.Append(ch);
            index++;
        }

        return new BashToken(sb.ToString(), s[start..index], isDynamic, hasAnsiCEscape, isProcSub, cmdSubs, procSubs);
    }

    private static void ReadSingleQuoted(string s, ref int index, StringBuilder sb, List<CommandFinding> findings)
    {
        index++;
        var close = s.IndexOf('\'', index);
        if (close < 0)
        {
            findings.Add(new CommandFinding(
                RiskCategory.Obfuscated,
                "obf_bash_parse_error",
                ReviewSummaryBuilder.TruncateEvidence(s[index..]),
                "bash 存在未闭合的单引号，按失败即关闭处理"));
            sb.Append(s[index..]);
            index = s.Length;
            return;
        }

        sb.Append(s.AsSpan(index, close - index));
        index = close + 1;
    }

    private static void ReadDoubleQuoted(
        string s,
        ref int index,
        StringBuilder sb,
        IReadOnlyDictionary<string, string> env,
        ref bool isDynamic,
        List<string> cmdSubs,
        List<CommandFinding> findings)
    {
        index++;
        while (index < s.Length)
        {
            var ch = s[index];
            if (ch == '"')
            {
                index++;
                return;
            }

            if (ch == '\\' && index + 1 < s.Length)
            {
                var next = s[index + 1];
                if ("\"\\$`".Contains(next))
                {
                    sb.Append(next);
                    index += 2;
                    continue;
                }

                sb.Append(ch);
                index++;
                continue;
            }

            if (ch == '`')
            {
                var inner = ReadBacktick(s, ref index, findings);
                isDynamic = true;
                cmdSubs.Add(inner);
                sb.Append('`').Append(inner).Append('`');
                continue;
            }

            if (ch == '$')
            {
                if (index + 1 < s.Length && s[index + 1] == '(')
                {
                    index += 2;
                    var inner = ReadBalancedParen(s, ref index, findings);
                    isDynamic = true;
                    cmdSubs.Add(inner);
                    sb.Append("$(").Append(inner).Append(')');
                    continue;
                }

                ReadDollarVar(s, ref index, sb, env, ref isDynamic, findings);
                continue;
            }

            sb.Append(ch);
            index++;
        }

        findings.Add(new CommandFinding(
            RiskCategory.Obfuscated,
            "obf_bash_parse_error",
            ReviewSummaryBuilder.TruncateEvidence(sb.ToString()),
            "bash 存在未闭合的双引号，按失败即关闭处理"));
    }

    private static void ReadAnsiCQuoted(
        string s,
        ref int index,
        StringBuilder sb,
        ref bool hasAnsiCEscape,
        List<CommandFinding> findings)
    {
        index += 2; // skip $'
        while (index < s.Length)
        {
            var ch = s[index];
            if (ch == '\'')
            {
                index++;
                return;
            }

            if (ch == '\\' && index + 1 < s.Length)
            {
                index++;
                var esc = s[index];
                if (esc == 'x' && index + 2 < s.Length
                    && int.TryParse(s.AsSpan(index + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hexVal))
                {
                    hasAnsiCEscape = true;
                    sb.Append((char)hexVal);
                    index += 3;
                    continue;
                }

                if (esc >= '0' && esc <= '7')
                {
                    hasAnsiCEscape = true;
                    var octEnd = index;
                    while (octEnd < s.Length && octEnd - index < 3 && s[octEnd] >= '0' && s[octEnd] <= '7')
                    {
                        octEnd++;
                    }

                    var octVal = Convert.ToInt32(s[index..octEnd], 8);
                    sb.Append((char)octVal);
                    index = octEnd;
                    continue;
                }

                sb.Append(DecodeSimpleAnsiEscape(esc));
                index++;
                continue;
            }

            sb.Append(ch);
            index++;
        }

        findings.Add(new CommandFinding(
            RiskCategory.Obfuscated,
            "obf_bash_parse_error",
            ReviewSummaryBuilder.TruncateEvidence(sb.ToString()),
            "bash 存在未闭合的 ANSI-C 字符串，按失败即关闭处理"));
    }

    private static readonly Dictionary<char, char> SimpleAnsiEscapes = new()
    {
        ['n'] = '\n',
        ['r'] = '\r',
        ['t'] = '\t',
    };

    private static char DecodeSimpleAnsiEscape(char esc)
    {
        return SimpleAnsiEscapes.TryGetValue(esc, out var mapped) ? mapped : esc;
    }

    private static string ReadBalancedParen(string s, ref int index, List<CommandFinding> findings)
    {
        var start = index;
        var depth = 1;
        var inSingle = false;
        var inDouble = false;
        while (index < s.Length && depth > 0)
        {
            var ch = s[index];
            if (ch == '\'' && !inDouble)
            {
                inSingle = !inSingle;
            }
            else if (ch == '"' && !inSingle)
            {
                inDouble = !inDouble;
            }
            else if (!inSingle && !inDouble)
            {
                if (ch == '(')
                {
                    depth++;
                }
                else if (ch == ')')
                {
                    depth--;
                    if (depth == 0)
                    {
                        var inner = s[start..index];
                        index++;
                        return inner;
                    }
                }
            }

            index++;
        }

        findings.Add(new CommandFinding(
            RiskCategory.Obfuscated,
            "obf_bash_parse_error",
            ReviewSummaryBuilder.TruncateEvidence(s[start..]),
            "bash 存在未闭合的命令替换或进程替换括号，按失败即关闭处理"));
        return s[start..];
    }

    private static string ReadBacktick(string s, ref int index, List<CommandFinding> findings)
    {
        index++; // skip opening `
        var start = index;
        var close = s.IndexOf('`', index);
        if (close < 0)
        {
            findings.Add(new CommandFinding(
                RiskCategory.Obfuscated,
                "obf_bash_parse_error",
                ReviewSummaryBuilder.TruncateEvidence(s[start..]),
                "bash 存在未闭合的反引号命令替换，按失败即关闭处理"));
            index = s.Length;
            return s[start..];
        }

        var inner = s[start..close];
        index = close + 1;
        return inner;
    }

    private static void ReadDollarVar(
        string s,
        ref int index,
        StringBuilder sb,
        IReadOnlyDictionary<string, string> env,
        ref bool isDynamic,
        List<CommandFinding> findings)
    {
        if (index + 1 < s.Length && s[index + 1] == '{')
        {
            var close = s.IndexOf('}', index + 2);
            if (close < 0)
            {
                findings.Add(new CommandFinding(
                    RiskCategory.Obfuscated,
                    "obf_bash_parse_error",
                    ReviewSummaryBuilder.TruncateEvidence(s[index..]),
                    "bash 存在未闭合的 ${...} 变量展开，按失败即关闭处理"));
                sb.Append(s[index..]);
                index = s.Length;
                return;
            }

            isDynamic = true;
            var name = s[(index + 2)..close];
            var expanded = CommandPathNormalizer.LookupEnv(env, name);
            sb.Append(expanded ?? s[index..(close + 1)]);
            index = close + 1;
            return;
        }

        if (index + 1 < s.Length && (char.IsAsciiLetter(s[index + 1]) || s[index + 1] == '_'))
        {
            var start = index + 1;
            var end = start;
            while (end < s.Length && (char.IsAsciiLetterOrDigit(s[end]) || s[end] == '_'))
            {
                end++;
            }

            isDynamic = true;
            var name = s[start..end];
            if (string.Equals(name, "IFS", StringComparison.Ordinal))
            {
                findings.Add(new CommandFinding(
                    RiskCategory.Obfuscated,
                    "obf_bash_ifs_split",
                    ReviewSummaryBuilder.TruncateEvidence(s[index..end]),
                    "bash 使用 $IFS 动态拆词绕过参数边界"));
            }

            var expanded = CommandPathNormalizer.LookupEnv(env, name);
            sb.Append(expanded ?? s[index..end]);
            index = end;
            return;
        }

        sb.Append('$');
        index++;
    }

    private static void FlushCommand(
        List<BashToken> tokens,
        List<BashRedirection> redirs,
        string? hereDocBody,
        int pipeIdx,
        int posInPipe,
        string rawText,
        List<BashSimpleCommand> commands,
        Dictionary<string, string> localEnv)
    {
        if (tokens.Count == 0 && redirs.Count == 0)
        {
            return;
        }

        if (tokens.Count > 0)
        {
            RecordStandaloneBashAssignments(tokens, localEnv);
        }

        commands.Add(new BashSimpleCommand(
            tokens.ToArray(),
            redirs.ToArray(),
            hereDocBody,
            pipeIdx,
            posInPipe,
            rawText.Trim()));
        tokens.Clear();
        redirs.Clear();
    }

    private static void RecordStandaloneBashAssignments(List<BashToken> tokens, Dictionary<string, string> localEnv)
    {
        var start = string.Equals(tokens[0].Value, "export", StringComparison.Ordinal) ? 1 : 0;
        if (start >= tokens.Count)
        {
            return;
        }

        var pairs = new List<(string Key, string Val)>(tokens.Count - start);
        for (var i = start; i < tokens.Count; i++)
        {
            if (!TrySplitBashAssignment(tokens[i], out var key, out var val))
            {
                return;
            }

            pairs.Add((key, val));
        }

        foreach (var (key, val) in pairs)
        {
            localEnv[key] = val;
        }
    }

    private static bool TrySplitBashAssignment(BashToken token, out string key, out string val)
    {
        var raw = token.RawText;
        var eq = raw.IndexOf('=');
        if (eq > 0 && (char.IsAsciiLetter(raw[0]) || raw[0] == '_'))
        {
            for (var i = 1; i < eq; i++)
            {
                if (!char.IsAsciiLetterOrDigit(raw[i]) && raw[i] != '_')
                {
                    key = "";
                    val = "";
                    return false;
                }
            }

            key = token.Value[..eq];
            val = token.Value[(eq + 1)..];
            return true;
        }

        key = "";
        val = "";
        return false;
    }
}
