using System.Text;

namespace Xiansi.Guard.Policy.Commands;

internal sealed record CmdRedirection(
    string Operator,
    bool Append,
    bool IsMerging,
    string Target,
    string RawText);

internal sealed record CmdToken(
    string Value,
    string RawText,
    bool WasQuoted,
    bool HadEnvExpansion,
    bool HasGratuitousCaret);

internal sealed record CmdSimpleCommand(
    IReadOnlyList<CmdToken> Tokens,
    IReadOnlyList<CmdRedirection> Redirections,
    int PipelineIndex,
    int PositionInPipeline,
    string RawText,
    bool InControlFlow = false);

internal sealed record CmdParseResult(
    IReadOnlyList<CmdSimpleCommand> Commands,
    IReadOnlyList<CommandFinding> ParseFindings,
    IReadOnlyList<string> HeaderPaths);

internal static class CmdCommandParser
{
    private static readonly HashSet<string> SlashSplittableBuiltIns = new(StringComparer.OrdinalIgnoreCase)
    {
        "del", "erase", "rd", "rmdir", "copy", "move", "xcopy", "ren", "rename",
        "cd", "chdir", "pushd", "dir", "type", "set", "start", "call", "if", "for", "cmd",
    };

    public static CmdParseResult Parse(string command, IReadOnlyDictionary<string, string> env)
    {
        var findings = new List<CommandFinding>();
        var commands = new List<CmdSimpleCommand>();
        var headerPaths = new List<string>();
        var localEnv = new Dictionary<string, string>(env, StringComparer.OrdinalIgnoreCase);

        var unwrapped = StripOuterQuotes(command.Trim());
        var segments = SplitSegments(unwrapped);

        foreach (var seg in segments)
        {
            var beforeCount = commands.Count;
            ParseSegment(seg.Text, seg.PipelineIndex, seg.PositionInPipeline, localEnv, commands, findings, headerPaths);
            for (var c = beforeCount; c < commands.Count; c++)
            {
                TryRecordSetAssignment(commands[c].Tokens, localEnv);
            }
        }

        return new CmdParseResult(commands, findings, headerPaths);
    }

    private static void TryRecordSetAssignment(IReadOnlyList<CmdToken> tokens, Dictionary<string, string> localEnv)
    {
        if (tokens.Count < 2 || !string.Equals(tokens[0].Value, "set", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var first = tokens[1].Value;
        if (string.Equals(first, "/a", StringComparison.OrdinalIgnoreCase)
            || string.Equals(first, "/p", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var eq = first.IndexOf('=');
        if (eq > 0)
        {
            localEnv[first[..eq].Trim()] = first[(eq + 1)..];
        }
        else if (tokens.Count >= 3)
        {
            localEnv[first] = tokens[2].Value;
        }
    }

    private static string StripOuterQuotes(string s)
    {
        if (s.Length < 2 || s[0] != '"')
        {
            return s;
        }

        var lastQuote = s.LastIndexOf('"');
        if (lastQuote <= 0)
        {
            return s;
        }

        for (var i = 1; i < lastQuote; i++)
        {
            if (s[i] == '"')
            {
                return s;
            }
        }

        if (lastQuote == s.Length - 1)
        {
            return s[1..^1];
        }

        var inner = s[1..lastQuote];
        if (inner.Contains('&', StringComparison.Ordinal) || inner.Contains('|', StringComparison.Ordinal))
        {
            return inner + s[(lastQuote + 1)..];
        }

        return s;
    }

    private sealed record Segment(string Text, int PipelineIndex, int PositionInPipeline);

    private static List<Segment> SplitSegments(string input)
    {
        var result = new List<Segment>();
        var sb = new StringBuilder();
        var inQuotes = false;
        var pipeIdx = 0;
        var posInPipe = 0;
        var i = 0;

        while (i < input.Length)
        {
            var ch = input[i];
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                sb.Append(ch);
                i++;
                continue;
            }

            if (!inQuotes && ch == '^' && i + 1 < input.Length)
            {
                sb.Append(ch);
                sb.Append(input[i + 1]);
                i += 2;
                continue;
            }

            if (!inQuotes && (ch == '\r' || ch == '\n'))
            {
                FlushSegment(sb, pipeIdx, posInPipe, result);
                pipeIdx++;
                posInPipe = 0;
                i++;
                continue;
            }

            if (!inQuotes && ch == '&')
            {
                if (IsRedirectionMergeAmpersand(input, i))
                {
                    sb.Append(ch);
                    i++;
                    continue;
                }

                FlushSegment(sb, pipeIdx, posInPipe, result);
                pipeIdx++;
                posInPipe = 0;
                i += (i + 1 < input.Length && input[i + 1] == '&') ? 2 : 1;
                continue;
            }

            if (!inQuotes && ch == '|')
            {
                FlushSegment(sb, pipeIdx, posInPipe, result);
                if (i + 1 < input.Length && input[i + 1] == '|')
                {
                    pipeIdx++;
                    posInPipe = 0;
                    i += 2;
                }
                else
                {
                    posInPipe++;
                    i++;
                }

                continue;
            }

            sb.Append(ch);
            i++;
        }

        FlushSegment(sb, pipeIdx, posInPipe, result);
        return result;
    }

    private static bool IsRedirectionMergeAmpersand(string input, int ampIndex)
    {
        return ampIndex > 0
            && input[ampIndex - 1] == '>'
            && ampIndex + 1 < input.Length
            && char.IsAsciiDigit(input[ampIndex + 1]);
    }

    private static void FlushSegment(StringBuilder sb, int pipeIdx, int posInPipe, List<Segment> result)
    {
        var text = sb.ToString().Trim();
        sb.Clear();
        if (text.Length > 0)
        {
            result.Add(new Segment(text, pipeIdx, posInPipe));
        }
    }

    private static void ParseSegment(
        string segment,
        int pipeIdx,
        int posInPipe,
        IReadOnlyDictionary<string, string> env,
        List<CmdSimpleCommand> commands,
        List<CommandFinding> findings,
        List<string> headerPaths)
    {
        var cleaned = TrimUnmatchedParens(segment).TrimStart();
        while (cleaned.StartsWith('@'))
        {
            cleaned = cleaned[1..].TrimStart();
        }

        if (cleaned.Length == 0 || IsComment(cleaned))
        {
            return;
        }

        CheckDelayedExpansion(cleaned, findings);
        var (tokens, redirections) = Tokenize(cleaned, env, findings);
        UnwrapControlConstructs(tokens, redirections, pipeIdx, posInPipe, cleaned, inControlFlow: false, commands, findings, headerPaths);
    }

    private static string TrimUnmatchedParens(string s)
    {
        var text = s.Trim();
        while (text.StartsWith('('))
        {
            text = text[1..].TrimStart();
        }

        var depth = 0;
        var inQuotes = false;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '"')
            {
                inQuotes = !inQuotes;
            }
            else if (!inQuotes && text[i] == '(')
            {
                depth++;
            }
            else if (!inQuotes && text[i] == ')')
            {
                depth--;
            }
        }

        while (depth < 0 && text.EndsWith(')'))
        {
            text = text[..^1].TrimEnd();
            depth++;
        }

        return text;
    }

    private static bool IsComment(string s)
    {
        if (s.StartsWith("::", StringComparison.Ordinal))
        {
            return true;
        }

        if (s.StartsWith("rem", StringComparison.OrdinalIgnoreCase))
        {
            return s.Length == 3 || char.IsWhiteSpace(s[3]);
        }

        return false;
    }

    private static void CheckDelayedExpansion(string text, List<CommandFinding> findings)
    {
        var i = 0;
        while (i < text.Length)
        {
            if (text[i] == '!')
            {
                var close = text.IndexOf('!', i + 1);
                if (close > i + 1)
                {
                    var inner = text[(i + 1)..close];
                    if (IsValidVarNameChars(inner))
                    {
                        findings.Add(new CommandFinding(
                            RiskCategory.Obfuscated,
                            "obf_cmd_delayed_expansion",
                            ReviewSummaryBuilder.TruncateEvidence(text[i..(close + 1)]),
                            "cmd 使用 !VAR! 延迟变量展开，静态规则无法安全判定"));
                        return;
                    }
                }
            }

            i++;
        }
    }

    private static bool IsValidVarNameChars(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            var ch = s[i];
            if (!char.IsAsciiLetterOrDigit(ch) && !"_:~=,-".Contains(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static (List<CmdToken> Tokens, List<CmdRedirection> Redirections) Tokenize(
        string text,
        IReadOnlyDictionary<string, string> env,
        List<CommandFinding> findings)
    {
        var tokens = new List<CmdToken>();
        var redirections = new List<CmdRedirection>();
        var i = 0;

        while (i < text.Length)
        {
            while (i < text.Length && IsCmdDelimiter(text, i))
            {
                i++;
            }

            if (i >= text.Length)
            {
                break;
            }

            if (TryReadRedirection(text, ref i, env, findings, out var redir))
            {
                redirections.Add(redir);
                continue;
            }

            var tok = ReadToken(text, ref i, env, findings);
            tokens.Add(tok);
        }

        return (tokens, redirections);
    }

    private static bool IsCmdDelimiter(string text, int index)
    {
        var ch = text[index];
        if (char.IsWhiteSpace(ch) || ch == ',' || ch == ';')
        {
            return true;
        }

        if (ch == '=')
        {
            return !(index + 1 < text.Length && text[index + 1] == '=');
        }

        return false;
    }

    private static bool TryReadRedirection(
        string text,
        ref int index,
        IReadOnlyDictionary<string, string> env,
        List<CommandFinding> findings,
        out CmdRedirection redirection)
    {
        var start = index;
        var pos = index;
        if (pos < text.Length && char.IsAsciiDigit(text[pos]) && pos + 1 < text.Length && (text[pos + 1] == '>' || text[pos + 1] == '<'))
        {
            pos++;
        }

        if (text[pos] != '>' && text[pos] != '<')
        {
            redirection = default!;
            return false;
        }

        var opChar = text[pos];
        pos++;
        var append = false;
        var isMerging = false;
        if (opChar == '>' && pos < text.Length && text[pos] == '>')
        {
            append = true;
            pos++;
        }
        else if (opChar == '>' && pos + 1 < text.Length && text[pos] == '&' && char.IsAsciiDigit(text[pos + 1]))
        {
            isMerging = true;
            pos += 2;
            var mergeOp = text[start..pos];
            index = pos;
            redirection = new CmdRedirection(mergeOp, false, true, "", mergeOp);
            return true;
        }

        var op = text[start..pos];
        while (pos < text.Length && char.IsWhiteSpace(text[pos]))
        {
            pos++;
        }

        var target = pos < text.Length ? ReadToken(text, ref pos, env, findings).Value : "";
        var raw = text[start..pos];
        index = pos;
        redirection = new CmdRedirection(op, append, isMerging, target, raw);
        return true;
    }

    private static CmdToken ReadToken(
        string text,
        ref int index,
        IReadOnlyDictionary<string, string> env,
        List<CommandFinding> findings)
    {
        var start = index;
        var sb = new StringBuilder();
        var inQuotes = false;
        var wasQuoted = false;
        var hadEnv = false;
        var hasGratuitousCaret = false;

        while (index < text.Length)
        {
            var ch = text[index];
            if (!inQuotes)
            {
                if (char.IsWhiteSpace(ch) || ch == '>' || ch == '<')
                {
                    break;
                }

                if (ch == '=' && !LooksLikeUrlInProgress(sb) && index + 1 < text.Length && text[index + 1] == '=')
                {
                    sb.Append("==");
                    index += 2;
                    continue;
                }

                if ((ch == ',' || ch == ';' || ch == '=') && !LooksLikeUrlInProgress(sb))
                {
                    break;
                }
            }

            if (ch == '"')
            {
                inQuotes = !inQuotes;
                wasQuoted = true;
                index++;
                continue;
            }

            if (!inQuotes && ch == '^' && index + 1 < text.Length)
            {
                var next = text[index + 1];
                if (IsGratuitousCaretTarget(next))
                {
                    hasGratuitousCaret = true;
                }

                sb.Append(next);
                index += 2;
                continue;
            }

            if (ch == '%')
            {
                if (index + 1 < text.Length && text[index + 1] == '%')
                {
                    sb.Append("%%");
                    index += 2;
                    continue;
                }

                var close = FindClosingPercentInToken(text, index + 1);
                if (close > index + 1)
                {
                    var expr = text[(index + 1)..close];
                    var rawExpr = text[index..(close + 1)];
                    hadEnv = true;
                    if (expr.Contains(":~", StringComparison.Ordinal))
                    {
                        findings.Add(new CommandFinding(
                            RiskCategory.Obfuscated,
                            "obf_cmd_var_slice",
                            ReviewSummaryBuilder.TruncateEvidence(rawExpr),
                            "cmd 使用环境变量截取语法 %VAR:~a,b%"));
                        sb.Append(rawExpr);
                    }
                    else if (expr.Contains(':', StringComparison.Ordinal) && expr.Contains('=', StringComparison.Ordinal))
                    {
                        findings.Add(new CommandFinding(
                            RiskCategory.Obfuscated,
                            "obf_cmd_var_replace",
                            ReviewSummaryBuilder.TruncateEvidence(rawExpr),
                            "cmd 使用环境变量替换语法 %VAR:x=y%"));
                        sb.Append(rawExpr);
                    }
                    else
                    {
                        var expanded = CommandPathNormalizer.LookupEnv(env, expr);
                        sb.Append(expanded ?? rawExpr);
                    }

                    index = close + 1;
                    continue;
                }
            }

            sb.Append(ch);
            index++;
        }

        var rawText = text[start..index];
        return new CmdToken(sb.ToString(), rawText, wasQuoted, hadEnv, hasGratuitousCaret);
    }

    private static bool LooksLikeUrlInProgress(StringBuilder sb)
    {
        if (sb.Length < 4)
        {
            return false;
        }

        var s = sb.ToString();
        return s.Contains("://", StringComparison.Ordinal);
    }

    private static int FindClosingPercentInToken(string text, int start)
    {
        for (var i = start; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '%')
            {
                return i;
            }

            if (char.IsWhiteSpace(c) || c == '"' || c == '(' || c == ')')
            {
                return -1;
            }
        }

        return -1;
    }

    private static bool IsGratuitousCaretTarget(char ch)
    {
        return char.IsAsciiLetterOrDigit(ch) || "_-.\\/".Contains(ch);
    }

    private static void UnwrapControlConstructs(
        List<CmdToken> tokens,
        List<CmdRedirection> redirections,
        int pipeIdx,
        int posInPipe,
        string rawText,
        bool inControlFlow,
        List<CmdSimpleCommand> commands,
        List<CommandFinding> findings,
        List<string> headerPaths)
    {
        var current = tokens;
        while (current.Count > 0)
        {
            current = SplitGluedSlashSwitches(current);

            if (string.Equals(current[0].Value, "call", StringComparison.OrdinalIgnoreCase) && current.Count > 1)
            {
                var tail = current.GetRange(1, current.Count - 1);
                if (TrySplitUnquotedSeparators(tail, out var parts))
                {
                    foreach (var part in parts)
                    {
                        UnwrapControlConstructs(part, redirections, pipeIdx, posInPipe, rawText, inControlFlow, commands, findings, headerPaths);
                    }

                    return;
                }
            }

            if (!TryUnwrapOnce(ref current, ref inControlFlow, findings, headerPaths))
            {
                break;
            }
        }

        if (TrySplitElseBranch(current, out var leftBranch, out var rightBranch))
        {
            UnwrapControlConstructs(leftBranch, redirections, pipeIdx, posInPipe, rawText, true, commands, findings, headerPaths);
            UnwrapControlConstructs(rightBranch, [], pipeIdx, posInPipe, rawText, true, commands, findings, headerPaths);
            return;
        }

        // 检查剩余参数中的无意义 ^ 混淆
        for (var i = 1; i < current.Count; i++)
        {
            if (current[i].HasGratuitousCaret)
            {
                findings.Add(new CommandFinding(
                    RiskCategory.Obfuscated,
                    "obf_cmd_caret_obfuscation",
                    ReviewSummaryBuilder.TruncateEvidence(current[i].RawText),
                    "cmd 参数使用插入符 ^ 进行字符混淆"));
                break;
            }
        }

        // 如果剩余首词被环境变量展开过且位于命令名位置 -> 混淆命中
        if (current.Count > 0 && current[0].HadEnvExpansion)
        {
            findings.Add(new CommandFinding(
                RiskCategory.Obfuscated,
                "obf_cmd_dynamic_command",
                ReviewSummaryBuilder.TruncateEvidence(current[0].RawText),
                "cmd 命令名位置包含环境变量，静态规则按混淆处理"));
        }

        commands.Add(new CmdSimpleCommand(current, redirections, pipeIdx, posInPipe, rawText, inControlFlow));
    }

    private static bool TrySplitElseBranch(List<CmdToken> tokens, out List<CmdToken> left, out List<CmdToken> right)
    {
        for (var i = 1; i < tokens.Count; i++)
        {
            if (!tokens[i].WasQuoted
                && string.Equals(tokens[i].Value, "else", StringComparison.OrdinalIgnoreCase)
                && tokens[i - 1].Value.EndsWith(')')
                && i + 1 < tokens.Count)
            {
                left = tokens.GetRange(0, i);
                var last = left[^1];
                var trimmedVal = last.Value.TrimEnd(')');
                if (trimmedVal.Length == 0)
                {
                    left.RemoveAt(left.Count - 1);
                }
                else
                {
                    left[^1] = last with { Value = trimmedVal, RawText = last.RawText.TrimEnd(')') };
                }

                right = StripOuterParenTokens(tokens.GetRange(i + 1, tokens.Count - i - 1));
                return true;
            }
        }

        left = [];
        right = [];
        return false;
    }

    private static List<CmdToken> StripOuterParenTokens(List<CmdToken> tokens)
    {
        var copy = StripLeadingParenToken(tokens);
        if (copy.Count > 0)
        {
            var last = copy[^1];
            if (last.Value == ")")
            {
                copy = copy.GetRange(0, copy.Count - 1);
            }
            else if (last.Value.EndsWith(')') && !last.WasQuoted)
            {
                copy = new List<CmdToken>(copy);
                copy[^1] = last with { Value = last.Value[..^1], RawText = last.RawText.TrimEnd(')') };
            }
        }

        return copy;
    }

    private static bool TrySplitUnquotedSeparators(List<CmdToken> tokens, out List<List<CmdToken>> parts)
    {
        parts = [];
        var current = new List<CmdToken>();
        var foundSep = false;
        foreach (var tok in tokens)
        {
            if (!tok.WasQuoted && (tok.Value is "&" or "&&" or "|" or "||"))
            {
                foundSep = true;
                if (current.Count > 0)
                {
                    parts.Add(current);
                    current = [];
                }

                continue;
            }

            current.Add(tok);
        }

        if (!foundSep)
        {
            return false;
        }

        if (current.Count > 0)
        {
            parts.Add(current);
        }

        return parts.Count > 0;
    }

    private static List<CmdToken> SplitGluedSlashSwitches(List<CmdToken> tokens)
    {
        var head = tokens[0].Value;
        var slash = head.IndexOf('/');
        if (slash <= 0 || head.Contains('\\', StringComparison.Ordinal) || head.Contains(':', StringComparison.Ordinal))
        {
            return tokens;
        }

        var cmdPart = head[..slash];
        if (!SlashSplittableBuiltIns.Contains(cmdPart))
        {
            return tokens;
        }

        var parts = head.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var expanded = new List<CmdToken>(tokens.Count + parts.Length - 1)
        {
            tokens[0] with { Value = parts[0], RawText = parts[0] },
        };
        for (var i = 1; i < parts.Length; i++)
        {
            var sw = "/" + parts[i];
            expanded.Add(new CmdToken(sw, sw, false, false, false));
        }

        for (var i = 1; i < tokens.Count; i++)
        {
            expanded.Add(tokens[i]);
        }

        return expanded;
    }

    private static bool TryUnwrapOnce(
        ref List<CmdToken> current,
        ref bool inControlFlow,
        List<CommandFinding> findings,
        List<string> headerPaths)
    {
        var head = current[0].Value;
        if (current[0].HasGratuitousCaret)
        {
            findings.Add(new CommandFinding(
                RiskCategory.Obfuscated,
                "obf_cmd_caret_obfuscation",
                ReviewSummaryBuilder.TruncateEvidence(current[0].RawText),
                "cmd 命令名使用插入符 ^ 进行字符混淆"));
        }

        if (string.Equals(head, "call", StringComparison.OrdinalIgnoreCase) && current.Count > 1)
        {
            current = current.GetRange(1, current.Count - 1);
            return true;
        }

        if (string.Equals(head, "else", StringComparison.OrdinalIgnoreCase) && current.Count > 1)
        {
            inControlFlow = true;
            current = StripLeadingParenToken(current.GetRange(1, current.Count - 1));
            return true;
        }

        if (string.Equals(head, "if", StringComparison.OrdinalIgnoreCase))
        {
            inControlFlow = true;
            var body = ExtractIfBody(current, headerPaths);
            if (body.Count > 0)
            {
                current = StripLeadingParenToken(body);
                return true;
            }

            return false;
        }

        if (string.Equals(head, "for", StringComparison.OrdinalIgnoreCase))
        {
            inControlFlow = true;
            var body = ExtractForBody(current, findings, headerPaths);
            if (body.Count > 0)
            {
                current = StripLeadingParenToken(body);
                return true;
            }

            return false;
        }

        if (string.Equals(head, "start", StringComparison.OrdinalIgnoreCase))
        {
            var target = ExtractStartTarget(current, headerPaths);
            if (target.Count > 0)
            {
                current = target;
                return true;
            }

            return false;
        }

        return false;
    }

    private static List<CmdToken> StripLeadingParenToken(List<CmdToken> tokens)
    {
        var first = tokens[0];
        if (first.Value == "(")
        {
            return tokens.GetRange(1, tokens.Count - 1);
        }

        if (first.Value.StartsWith('(') && !first.WasQuoted)
        {
            var copy = new List<CmdToken>(tokens);
            copy[0] = first with { Value = first.Value[1..], RawText = first.RawText.TrimStart('(') };
            return copy;
        }

        return tokens;
    }

    private static List<CmdToken> ExtractIfBody(List<CmdToken> tokens, List<string> headerPaths)
    {
        var idx = 1;
        if (idx < tokens.Count && string.Equals(tokens[idx].Value, "/i", StringComparison.OrdinalIgnoreCase))
        {
            idx++;
        }

        if (idx < tokens.Count && string.Equals(tokens[idx].Value, "not", StringComparison.OrdinalIgnoreCase))
        {
            idx++;
        }

        if (idx >= tokens.Count)
        {
            return [];
        }

        var cond = tokens[idx].Value;
        if (string.Equals(cond, "exist", StringComparison.OrdinalIgnoreCase))
        {
            if (idx + 1 < tokens.Count)
            {
                headerPaths.Add(tokens[idx + 1].Value);
            }

            idx += 2;
        }
        else if (string.Equals(cond, "defined", StringComparison.OrdinalIgnoreCase)
            || string.Equals(cond, "errorlevel", StringComparison.OrdinalIgnoreCase)
            || string.Equals(cond, "cmdextversion", StringComparison.OrdinalIgnoreCase))
        {
            idx += 2;
        }
        else if (cond.Contains("==", StringComparison.Ordinal))
        {
            idx += 1;
        }
        else
        {
            // A == B or A equ B
            idx += 3;
        }

        return idx < tokens.Count ? tokens.GetRange(idx, tokens.Count - idx) : [];
    }

    private static List<CmdToken> ExtractForBody(List<CmdToken> tokens, List<CommandFinding> findings, List<string> headerPaths)
    {
        string? loopVar = null;
        var doIdx = -1;
        for (var i = 1; i < tokens.Count; i++)
        {
            var v = tokens[i].Value;
            if (string.Equals(v, "/f", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new CommandFinding(
                    RiskCategory.Obfuscated,
                    "obf_cmd_for_f",
                    ReviewSummaryBuilder.TruncateEvidence(v),
                    "cmd 使用 for /f 执行或解析动态命令输出"));
            }
            else if (string.Equals(v, "/r", StringComparison.OrdinalIgnoreCase)
                && i + 1 < tokens.Count
                && !IsLoopVariable(tokens[i + 1].Value)
                && !tokens[i + 1].Value.StartsWith('/'))
            {
                headerPaths.Add(tokens[i + 1].Value);
            }

            if (loopVar is null && IsLoopVariable(v))
            {
                loopVar = v;
            }

            if (string.Equals(v, "do", StringComparison.OrdinalIgnoreCase))
            {
                doIdx = i;
                break;
            }
        }

        if (doIdx < 0 || doIdx + 1 >= tokens.Count)
        {
            return [];
        }

        var body = StripLeadingParenToken(tokens.GetRange(doIdx + 1, tokens.Count - doIdx - 1));
        if (body.Count > 0 && loopVar is not null && body[0].Value.Contains(loopVar, StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new CommandFinding(
                RiskCategory.Obfuscated,
                "obf_cmd_for_dynamic",
                ReviewSummaryBuilder.TruncateEvidence(body[0].RawText),
                "cmd for 循环体以循环变量作为命令名"));
        }

        return body;
    }

    private static bool IsLoopVariable(string token)
    {
        if (token.Length == 2 && token[0] == '%' && char.IsAsciiLetter(token[1]))
        {
            return true;
        }

        return token.Length == 3 && token[0] == '%' && token[1] == '%' && char.IsAsciiLetter(token[2]);
    }

    private static List<CmdToken> ExtractStartTarget(List<CmdToken> tokens, List<string> headerPaths)
    {
        var idx = 1;
        var skippedTitle = false;
        while (idx < tokens.Count)
        {
            var v = tokens[idx].Value;
            if (!tokens[idx].WasQuoted && v.StartsWith('/'))
            {
                if (string.Equals(v, "/d", StringComparison.OrdinalIgnoreCase))
                {
                    if (idx + 1 < tokens.Count)
                    {
                        headerPaths.Add(tokens[idx + 1].Value);
                    }

                    idx += 2;
                    continue;
                }

                if (string.Equals(v, "/node", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(v, "/affinity", StringComparison.OrdinalIgnoreCase))
                {
                    idx += 2;
                    continue;
                }

                idx++;
                continue;
            }

            // start ["title"] program [args...]: 最多跳过一个带引号窗口标题，后续引号参数属于可执行文件
            if (!skippedTitle && tokens[idx].WasQuoted && idx + 1 < tokens.Count)
            {
                skippedTitle = true;
                idx++;
                continue;
            }

            return tokens.GetRange(idx, tokens.Count - idx);
        }

        return [];
    }
}
