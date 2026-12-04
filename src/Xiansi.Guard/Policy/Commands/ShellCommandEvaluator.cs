namespace Xiansi.Guard.Policy.Commands;

internal static class ShellCommandEvaluator
{
    private static readonly HashSet<string> BashPrefixKeywords = new(StringComparer.Ordinal)
    {
        "if", "elif", "then", "else", "while", "until", "do", "!",
    };

    private static readonly HashSet<string> BashClosingKeywords = new(StringComparer.Ordinal)
    {
        "fi", "done", "esac", "}",
    };

    private static readonly HashSet<string> BashRiskyAliasTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "rm", "rmdir", "unlink", "shred", "kill", "pkill", "killall", "eval", "dd", "truncate",
        "sed", "curl", "wget", "bash", "sh", "zsh", "dash", "python", "python3", "py", "node",
        "perl", "ruby", "php", "lua", "awk", "gawk", "mawk", "cmd", "powershell", "pwsh",
    };

    private static readonly HashSet<string> XargsValueFlags = new(StringComparer.Ordinal)
    {
        "-a", "-E", "-e", "-s", "-I", "-n", "-P", "-L", "-R", "-d",
        "--arg-file", "--eof", "--max-args", "--max-lines", "--max-procs", "--max-chars", "--delimiter", "--replace",
    };

    private static readonly HashSet<string> HelpOnlyFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/?", "--help", "-h", "--version",
    };

    public static void EvaluateCmd(CmdParseResult parsed, int depth, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var pf in parsed.ParseFindings)
        {
            ctx.AddFinding(pf.Category, pf.RuleId, pf.Evidence, pf.Reason);
        }

        foreach (var hp in parsed.HeaderPaths)
        {
            ctx.InspectPathRisk(hp, CommandShell.Cmd);
        }

        var flow = new ScriptFlowState();
        var byPipeline = GroupByPipeline(parsed.Commands, static c => c.PipelineIndex);

        foreach (var group in byPipeline)
        {
            var pipeHasFetcher = false;
            var pipeHasExec = false;

            foreach (var cmd in group)
            {
                var redirConcreteOverwrite = EvaluateCmdRedirections(cmd.Redirections, cmd.InControlFlow, ctx);
                if (cmd.Tokens.Count == 0)
                {
                    continue;
                }

                ctx.TotalStatements++;
                var head = cmd.Tokens[0];
                var leafNoExt = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(head.Value));
                var lower = leafNoExt.ToLowerInvariant();
                ctx.AddSummary($"cmd={lower}");

                if (CommonCommandRules.IsNetworkFetcherName(lower))
                {
                    pipeHasFetcher = true;
                }

                if (CommonCommandRules.IsExecutionEngineName(lower))
                {
                    pipeHasExec = true;
                }

                var args = new List<EvalArg>(cmd.Tokens.Count - 1);
                for (var i = 1; i < cmd.Tokens.Count; i++)
                {
                    var t = cmd.Tokens[i];
                    args.Add(new EvalArg(t.Value, t.RawText, false));
                }

                var beforePureOverwrite = ctx.PureOverwriteStatements;
                EvaluateCmdSingle(head.Value, lower, args, group.Count > 1, cmd.InControlFlow, depth, ctx, flow);
                if (redirConcreteOverwrite && ctx.PureOverwriteStatements == beforePureOverwrite && !cmd.InControlFlow)
                {
                    ctx.PureOverwriteStatements++;
                }
            }

            if (pipeHasFetcher && pipeHasExec)
            {
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_to_exec", group[0].RawText, "cmd 管道将网络拉取内容直接送入解释器执行");
            }
        }

        if (flow.HasDownloadToFile && flow.HasLocalExecution)
        {
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_and_exec", "cmd download -> exec", "同一 cmd 命令中先下载文件并直接运行");
        }
    }

    public static void EvaluateBash(BashParseResult parsed, int depth, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var pf in parsed.ParseFindings)
        {
            ctx.AddFinding(pf.Category, pf.RuleId, pf.Evidence, pf.Reason);
        }

        var flow = new ScriptFlowState();
        var bashAliases = new Dictionary<string, string>(StringComparer.Ordinal);
        var byPipeline = GroupByPipeline(parsed.Commands, static c => c.PipelineIndex);

        foreach (var group in byPipeline)
        {
            var pipeHasFetcher = false;
            var pipeHasExec = false;
            var pipeTargetIsShell = false;
            var inControlFlow = false;

            foreach (var cmd in group)
            {
                var startIdx = 0;

                while (startIdx < cmd.Tokens.Count
                    && !cmd.Tokens[startIdx].IsDynamic
                    && BashPrefixKeywords.Contains(cmd.Tokens[startIdx].Value))
                {
                    if (cmd.Tokens[startIdx].Value != "!")
                    {
                        inControlFlow = true;
                    }

                    startIdx++;
                }

                var redirConcreteOverwrite = EvaluateBashRedirections(cmd.Redirections, inControlFlow, ctx);
                if (startIdx >= cmd.Tokens.Count)
                {
                    continue;
                }

                var firstWord = cmd.Tokens[startIdx].Value;
                if (!cmd.Tokens[startIdx].IsDynamic && BashClosingKeywords.Contains(firstWord))
                {
                    continue;
                }

                if (!cmd.Tokens[startIdx].IsDynamic && (firstWord == "for" || firstWord == "select" || firstWord == "case"))
                {
                    for (var k = startIdx + 1; k < cmd.Tokens.Count; k++)
                    {
                        RecurseSubstitutions(cmd.Tokens[k], depth, ctx);
                        if (CommandPathNormalizer.LooksLikePath(cmd.Tokens[k].Value))
                        {
                            ctx.InspectPathRisk(cmd.Tokens[k].Value, CommandShell.Bash);
                        }
                    }

                    continue;
                }

                if (!cmd.Tokens[startIdx].IsDynamic && firstWord == "function")
                {
                    startIdx += 2;
                    if (startIdx >= cmd.Tokens.Count)
                    {
                        continue;
                    }
                }

                // 跳过前置环境变量赋值并检查其中的命令/进程替换
                startIdx = SkipBashEnvAssignments(cmd.Tokens, startIdx, depth, ctx);
                if (startIdx >= cmd.Tokens.Count)
                {
                    continue;
                }

                // 剥离 env / command / nohup / nice / timeout 等包装器（支持带选项）
                startIdx = UnwrapBashWrappers(cmd.Tokens, startIdx, depth, ctx, out var isQueryOnly);
                if (isQueryOnly || startIdx >= cmd.Tokens.Count)
                {
                    continue;
                }

                ctx.TotalStatements++;
                var head = cmd.Tokens[startIdx];
                if (head.HasAnsiCEscape)
                {
                    ctx.AddFinding(RiskCategory.Obfuscated, "obf_bash_ansi_c_command", head.RawText, "bash 命令名使用 ANSI-C 十六进制或八进制转义混淆");
                }

                if (head.IsDynamic)
                {
                    ctx.AddFinding(RiskCategory.Obfuscated, "obf_bash_dynamic_command", head.RawText, "bash 命令名位置出现变量、命令替换或进程替换");
                }

                RecurseSubstitutions(head, depth, ctx);
                var rawCmd = head.Value;
                var extraAliasArgs = new List<EvalArg>();
                if (bashAliases.TryGetValue(rawCmd, out var aliasExpansion))
                {
                    var parts = aliasExpansion.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 0)
                    {
                        rawCmd = parts[0];
                        for (var p = 1; p < parts.Length; p++)
                        {
                            extraAliasArgs.Add(new EvalArg(parts[p], parts[p], false));
                        }
                    }
                }

                var leafNoExt = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(rawCmd));
                var lower = leafNoExt.ToLowerInvariant();
                ctx.AddSummary($"bash={lower}");

                var argTokens = new List<BashToken>(cmd.Tokens.Count - startIdx - 1);
                var evalArgs = new List<EvalArg>(extraAliasArgs.Count + cmd.Tokens.Count - startIdx - 1);
                evalArgs.AddRange(extraAliasArgs);
                for (var i = startIdx + 1; i < cmd.Tokens.Count; i++)
                {
                    var t = cmd.Tokens[i];
                    argTokens.Add(t);
                    evalArgs.Add(new EvalArg(t.Value, t.RawText, t.IsDynamic));
                    RecurseSubstitutions(t, depth, ctx);
                }

                if (CommonCommandRules.IsNetworkFetcherName(lower))
                {
                    pipeHasFetcher = true;
                }

                if (CommonCommandRules.IsExecutionEngineName(lower))
                {
                    pipeHasExec = true;
                    if (lower == "sh" || lower == "bash" || lower == "zsh" || lower == "dash")
                    {
                        pipeTargetIsShell = true;
                    }
                }

                // 检查 bash <(curl ...) / sh <(wget ...)
                if (pipeTargetIsShell && HasNetworkProcessSubstitution(argTokens))
                {
                    ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_to_exec", cmd.RawText, "通过进程替换直接执行远程下载脚本");
                }

                // 检查 <<< here-string 与 < 输入重定向送入解释器
                var effectiveHereDoc = cmd.HereDocBody;
                foreach (var r in cmd.Redirections)
                {
                    if (r.Operator == "<<<" && effectiveHereDoc is null)
                    {
                        effectiveHereDoc = r.Target;
                    }
                    else if ((r.Operator == "<" || r.Operator == "0<")
                        && CommonCommandRules.IsExecutionEngineName(lower)
                        && r.Target.Length > 0)
                    {
                        ctx.InspectLocalExecutionTarget(r.Target, CommandShell.Bash, depth, lower);
                    }
                }

                var beforePureOverwrite = ctx.PureOverwriteStatements;
                EvaluateBashSingle(rawCmd, lower, evalArgs, group.Count > 1, inControlFlow, effectiveHereDoc, depth, ctx, flow, bashAliases);
                if (redirConcreteOverwrite && ctx.PureOverwriteStatements == beforePureOverwrite && !inControlFlow)
                {
                    ctx.PureOverwriteStatements++;
                }
            }

            if (pipeHasFetcher && pipeHasExec)
            {
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_to_exec", group[0].RawText, "bash 管道将网络拉取内容直接送入解释器执行");
            }

            if (pipeTargetIsShell && group.Count > 1)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_bash_pipe_to_shell", group[0].RawText, "bash 管道输出直接送入 shell 解释器执行");
            }
        }

        if (flow.HasDownloadToFile && flow.HasLocalExecution)
        {
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_and_exec", "bash download -> exec", "同一 bash 命令中先下载文件并直接运行");
        }
    }

    private static readonly HashSet<string> EnvValueFlags = new(StringComparer.Ordinal)
    {
        "-u", "--unset",
    };

    private static readonly HashSet<string> NiceValueFlags = new(StringComparer.Ordinal)
    {
        "-n", "--adjustment",
    };

    private static readonly HashSet<string> TimeoutValueFlags = new(StringComparer.Ordinal)
    {
        "-s", "--signal", "-k", "--kill-after",
    };

    private static readonly HashSet<string> ExecValueFlags = new(StringComparer.Ordinal)
    {
        "-a",
    };

    private static readonly HashSet<string> EmptyValueFlags = new(StringComparer.Ordinal);

    private static int UnwrapBashWrappers(
        IReadOnlyList<BashToken> tokens,
        int startIdx,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        out bool isQueryOnly)
    {
        isQueryOnly = false;
        while (startIdx < tokens.Count)
        {
            var w = tokens[startIdx].Value;
            if (string.Equals(w, "env", StringComparison.OrdinalIgnoreCase))
            {
                startIdx++;
                while (startIdx < tokens.Count)
                {
                    var tok = tokens[startIdx].Value;
                    if (tok == "--")
                    {
                        startIdx++;
                        break;
                    }

                    if (tok == "-S" || tok == "--split-string")
                    {
                        if (startIdx + 1 < tokens.Count)
                        {
                            ctx.ClassifyNested(CommandShell.Bash, tokens[startIdx + 1].Value, depth + 1);
                        }

                        startIdx += 2;
                        continue;
                    }

                    if (EnvValueFlags.Contains(tok))
                    {
                        startIdx += 2;
                        continue;
                    }

                    if (tok == "-C" || tok == "--chdir")
                    {
                        if (startIdx + 1 < tokens.Count)
                        {
                            ctx.ChangeWorkingDirectory(tokens[startIdx + 1].Value, CommandShell.Bash, push: false);
                        }

                        startIdx += 2;
                        continue;
                    }

                    if (tok.StartsWith('-') || IsBashEnvAssignment(tokens[startIdx].RawText))
                    {
                        RecurseSubstitutions(tokens[startIdx], depth, ctx);
                        startIdx++;
                        continue;
                    }

                    break;
                }

                continue;
            }

            if (string.Equals(w, "command", StringComparison.OrdinalIgnoreCase))
            {
                startIdx++;
                while (startIdx < tokens.Count && tokens[startIdx].Value.StartsWith('-'))
                {
                    var f = tokens[startIdx].Value;
                    if (f == "--")
                    {
                        startIdx++;
                        break;
                    }

                    if (f == "-v" || f == "-V")
                    {
                        isQueryOnly = true;
                        return tokens.Count;
                    }

                    startIdx++;
                }

                continue;
            }

            if (string.Equals(w, "nice", StringComparison.OrdinalIgnoreCase))
            {
                startIdx++;
                SkipDashFlags(tokens, ref startIdx, NiceValueFlags);
                continue;
            }

            if (string.Equals(w, "timeout", StringComparison.OrdinalIgnoreCase))
            {
                startIdx++;
                SkipDashFlags(tokens, ref startIdx, TimeoutValueFlags);
                if (startIdx < tokens.Count)
                {
                    startIdx++;
                }

                continue;
            }

            if (string.Equals(w, "nohup", StringComparison.OrdinalIgnoreCase)
                || string.Equals(w, "builtin", StringComparison.OrdinalIgnoreCase)
                || string.Equals(w, "time", StringComparison.OrdinalIgnoreCase))
            {
                startIdx++;
                SkipDashFlags(tokens, ref startIdx, EmptyValueFlags);
                continue;
            }

            if (string.Equals(w, "exec", StringComparison.OrdinalIgnoreCase))
            {
                startIdx++;
                SkipDashFlags(tokens, ref startIdx, ExecValueFlags);
                continue;
            }

            return startIdx;
        }

        return startIdx;
    }

    private static void SkipDashFlags(IReadOnlyList<BashToken> tokens, ref int startIdx, HashSet<string> valueFlags)
    {
        while (startIdx < tokens.Count && tokens[startIdx].Value.StartsWith('-'))
        {
            startIdx += valueFlags.Contains(tokens[startIdx].Value) ? 2 : 1;
        }
    }

    private static void EvaluateCmdSingle(
        string rawCmd,
        string lower,
        IReadOnlyList<EvalArg> args,
        bool inPipeline,
        bool inControlFlow,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        if (lower == "cd" || lower == "chdir" || lower == "pushd")
        {
            foreach (var arg in args)
            {
                if (!arg.Value.StartsWith('/'))
                {
                    ctx.ChangeWorkingDirectory(arg.Value, CommandShell.Cmd, lower == "pushd");
                    break;
                }
            }

            return;
        }

        if (lower == "popd")
        {
            ctx.PopWorkingDirectory();
            return;
        }

        if (lower == "del" || lower == "erase" || lower == "rd" || lower == "rmdir")
        {
            if (IsHelpOnlyArgs(args))
            {
                return;
            }

            EvaluateCmdDelete(rawCmd, lower, args, inPipeline, inControlFlow, ctx);
            return;
        }

        if (lower == "copy" || lower == "move" || lower == "xcopy" || lower == "ren" || lower == "rename")
        {
            EvaluateCmdCopyMove(rawCmd, lower, args, inControlFlow, ctx);
            return;
        }

        if (CommonCommandRules.EvaluateExternalCommand(rawCmd, lower, args, CommandShell.Cmd, depth, ctx, flow))
        {
            return;
        }

        // 无扩展名命令命中当前工作目录下已存在的 .bat/.cmd
        if (TryInspectImplicitBatchInCwd(rawCmd, depth, ctx, flow))
        {
            CommonCommandRules.CheckAllPathArgs(args, CommandShell.Cmd, ctx);
            return;
        }

        if (!CommonCommandRules.IsTextOutputCommand(lower))
        {
            CommonCommandRules.CheckAllPathArgs(args, CommandShell.Cmd, ctx);
        }
    }

    private static bool TryInspectImplicitBatchInCwd(
        string rawCmd,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        if (rawCmd.Length == 0 || rawCmd.IndexOfAny(['\\', '/', '.', ':']) >= 0)
        {
            return false;
        }

        string[] exts = [".bat", ".cmd"];
        foreach (var ext in exts)
        {
            var candidate = rawCmd + ext;
            var norm = CommandPathNormalizer.Normalize(candidate, CommandShell.Cmd, ctx.WorkingDirectory, ctx.Environment);
            if (norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard && ctx.ProbeFileExists(norm.Value))
            {
                flow.HasLocalExecution = true;
                ctx.InspectLocalExecutionTarget(candidate, CommandShell.Cmd, depth, "cmd");
                return true;
            }
        }

        return false;
    }

    private static void EvaluateCmdDelete(
        string rawCmd,
        string lower,
        IReadOnlyList<EvalArg> args,
        bool inPipeline,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx)
    {
        ctx.AddFinding(RiskCategory.Delete, "del_cmd_delete", rawCmd, $"cmd {lower} 删除文件或目录");

        var recursive = false;
        var targets = new List<string>();
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith('/'))
            {
                if (string.Equals(arg.Value, "/s", StringComparison.OrdinalIgnoreCase))
                {
                    recursive = true;
                }

                continue;
            }

            targets.Add(arg.Value);
        }

        if (inPipeline || inControlFlow || targets.Count == 0)
        {
            ctx.DeletePlanInvalidated = true;
            foreach (var t in targets)
            {
                if (!t.Contains('%', StringComparison.Ordinal) && !t.StartsWith('@'))
                {
                    ctx.InspectPathRisk(t, CommandShell.Cmd);
                }
            }

            return;
        }

        var allConcrete = true;
        foreach (var t in targets)
        {
            if (t.Contains('%', StringComparison.Ordinal) || t.StartsWith('@'))
            {
                allConcrete = false;
                continue;
            }

            var norm = ctx.InspectPathRisk(t, CommandShell.Cmd);
            if (norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                ctx.AddDeleteTarget(norm.Value, recursive);
            }
            else
            {
                allConcrete = false;
            }
        }

        if (allConcrete)
        {
            ctx.PureDeleteStatements++;
        }
        else
        {
            ctx.DeletePlanInvalidated = true;
        }
    }

    private static void EvaluateCmdCopyMove(
        string rawCmd,
        string lower,
        IReadOnlyList<EvalArg> args,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx)
    {
        var force = false;
        var positional = new List<string>();
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith('/'))
            {
                if (string.Equals(arg.Value, "/y", StringComparison.OrdinalIgnoreCase))
                {
                    force = true;
                }

                continue;
            }

            positional.Add(arg.Value);
            ctx.InspectPathRisk(arg.Value, CommandShell.Cmd, checkStartupWrite: true);
        }

        var dest = positional.Count >= 2 ? positional[^1] : null;
        var singleSource = positional.Count == 2 && lower != "xcopy" ? positional[0] : null;
        if (force)
        {
            ctx.AddFinding(RiskCategory.Delete, "del_force_copy_move", $"{rawCmd} /y", $"cmd {lower} /y 将静默覆盖已有目标文件");
            if (inControlFlow || lower == "xcopy")
            {
                ctx.OverwritePlanInvalidated = true;
                return;
            }

            if (RecordCopyMoveOverwrite(dest, singleSource, CommandShell.Cmd, ctx))
            {
                ctx.PureOverwriteStatements++;
            }
        }
        else if (dest is not null)
        {
            var resolvedDest = ResolveCopyMoveTargetFile(dest, singleSource, CommandShell.Cmd, ctx);
            if (resolvedDest is not null && ctx.ProbeFileExists(resolvedDest))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_overwrite_existing", rawCmd, $"cmd {lower} 目标文件已存在，将覆盖原文件");
                if (inControlFlow)
                {
                    ctx.OverwritePlanInvalidated = true;
                }
                else
                {
                    ctx.AddOverwritePath(resolvedDest);
                    ctx.PureOverwriteStatements++;
                }
            }
        }
    }

    private static void EvaluateBashSingle(
        string rawCmd,
        string lower,
        IReadOnlyList<EvalArg> args,
        bool inPipeline,
        bool inControlFlow,
        string? hereDocBody,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        Dictionary<string, string> bashAliases)
    {
        if (lower == "cd" || lower == "pushd")
        {
            foreach (var arg in args)
            {
                if (!arg.Value.StartsWith('-'))
                {
                    ctx.ChangeWorkingDirectory(arg.Value, CommandShell.Bash, lower == "pushd");
                    break;
                }
            }

            return;
        }

        if (lower == "popd")
        {
            ctx.PopWorkingDirectory();
            return;
        }

        if (lower == "alias")
        {
            EvaluateBashAlias(args, ctx, bashAliases);
            return;
        }

        if (lower == "eval")
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_bash_eval", rawCmd, "bash 使用 eval 动态执行字符串命令");
            return;
        }

        if (lower == "source" || rawCmd == ".")
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_bash_eval", rawCmd, "bash 使用 source/. 在当前环境加载并执行脚本");
            if (args.Count > 0 && !args[0].IsDynamic)
            {
                ctx.InspectLocalExecutionTarget(args[0].Value, CommandShell.Bash, depth, "bash");
            }

            return;
        }

        if (lower == "rm" || lower == "rmdir" || lower == "unlink" || lower == "shred")
        {
            if (IsHelpOnlyArgs(args))
            {
                return;
            }

            EvaluateBashDelete(rawCmd, lower, args, inPipeline, inControlFlow, ctx);
            return;
        }

        if (lower == "cp" || lower == "mv")
        {
            EvaluateBashCopyMove(rawCmd, lower, args, inControlFlow, ctx);
            return;
        }

        if (lower == "tee")
        {
            EvaluateBashTee(args, inControlFlow, ctx);
            return;
        }

        if (lower == "dd")
        {
            EvaluateBashDd(args, ctx);
            return;
        }

        if (lower == "truncate")
        {
            EvaluateBashTruncate(args, inControlFlow, ctx);
            return;
        }

        if (lower == "sed")
        {
            EvaluateBashSed(args, inControlFlow, ctx);
            return;
        }

        if (lower == "find")
        {
            EvaluateBashFind(args, depth, ctx, flow, bashAliases);
            return;
        }

        if (lower == "xargs")
        {
            EvaluateBashXargs(args, depth, ctx, flow, bashAliases);
            return;
        }

        if (lower == "kill" || lower == "pkill" || lower == "killall")
        {
            EvaluateBashKill(lower, args, ctx);
            return;
        }

        if (CommonCommandRules.EvaluateExternalCommand(rawCmd, lower, args, CommandShell.Bash, depth, ctx, flow, hereDocBody))
        {
            return;
        }

        if (!CommonCommandRules.IsTextOutputCommand(lower))
        {
            CommonCommandRules.CheckAllPathArgs(args, CommandShell.Bash, ctx);
        }
    }

    private static void EvaluateBashAlias(
        IReadOnlyList<EvalArg> args,
        CommandClassifier.ClassificationContext ctx,
        Dictionary<string, string> bashAliases)
    {
        foreach (var arg in args)
        {
            var eq = arg.Value.IndexOf('=');
            if (eq > 0)
            {
                var name = arg.Value[..eq];
                var target = arg.Value[(eq + 1)..];
                bashAliases[name] = target;
                var first = target.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (first.Length > 0)
                {
                    var leaf = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(first[0]));
                    if (BashRiskyAliasTargets.Contains(leaf))
                    {
                        ctx.AddFinding(RiskCategory.Obfuscated, "obf_bash_alias", arg.RawText, $"bash alias 将 {name} 重定义为高风险命令 {leaf}");
                    }
                }
            }
        }
    }

    private static void EvaluateBashDelete(
        string rawCmd,
        string lower,
        IReadOnlyList<EvalArg> args,
        bool inPipeline,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx)
    {
        ctx.AddFinding(RiskCategory.Delete, "del_bash_delete", rawCmd, $"bash {lower} 删除或销毁文件与目录");

        var recursive = false;
        var targets = new List<EvalArg>();
        var pastFlags = false;
        foreach (var arg in args)
        {
            if (!pastFlags && arg.Value == "--")
            {
                pastFlags = true;
                continue;
            }

            if (!pastFlags && arg.Value.StartsWith('-'))
            {
                if (arg.Value == "--recursive"
                    || (!arg.Value.StartsWith("--", StringComparison.Ordinal)
                        && (arg.Value.Contains('r', StringComparison.Ordinal) || arg.Value.Contains('R', StringComparison.Ordinal))))
                {
                    recursive = true;
                }

                continue;
            }

            targets.Add(arg);
        }

        if (inPipeline || inControlFlow || lower == "shred" || targets.Count == 0)
        {
            ctx.DeletePlanInvalidated = true;
            foreach (var t in targets)
            {
                ctx.InspectPathRisk(t.Value, CommandShell.Bash);
            }

            return;
        }

        var allConcrete = true;
        foreach (var t in targets)
        {
            var norm = ctx.InspectPathRisk(t.Value, CommandShell.Bash);
            if (!t.IsDynamic && norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard && t.Value != "{}")
            {
                ctx.AddDeleteTarget(norm.Value, recursive);
            }
            else
            {
                allConcrete = false;
            }
        }

        if (allConcrete)
        {
            ctx.PureDeleteStatements++;
        }
        else
        {
            ctx.DeletePlanInvalidated = true;
        }
    }

    private static void EvaluateBashCopyMove(
        string rawCmd,
        string lower,
        IReadOnlyList<EvalArg> args,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx)
    {
        var force = false;
        var positional = new List<string>();
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith('-'))
            {
                if (arg.Value == "--force" || (!arg.Value.StartsWith("--", StringComparison.Ordinal) && arg.Value.Contains('f', StringComparison.Ordinal)))
                {
                    force = true;
                }

                continue;
            }

            positional.Add(arg.Value);
            ctx.InspectPathRisk(arg.Value, CommandShell.Bash, checkStartupWrite: true);
        }

        var dest = positional.Count >= 2 ? positional[^1] : null;
        var singleSource = positional.Count == 2 ? positional[0] : null;
        if (force)
        {
            ctx.AddFinding(RiskCategory.Delete, "del_force_copy_move", $"{rawCmd} -f", $"bash {lower} -f 将强制覆盖目标文件");
            if (inControlFlow)
            {
                ctx.OverwritePlanInvalidated = true;
                return;
            }

            if (RecordCopyMoveOverwrite(dest, singleSource, CommandShell.Bash, ctx))
            {
                ctx.PureOverwriteStatements++;
            }
        }
        else if (dest is not null)
        {
            var resolvedDest = ResolveCopyMoveTargetFile(dest, singleSource, CommandShell.Bash, ctx);
            if (resolvedDest is not null && ctx.ProbeFileExists(resolvedDest))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_overwrite_existing", rawCmd, $"bash {lower} 目标文件已存在，将覆盖原文件");
                if (inControlFlow)
                {
                    ctx.OverwritePlanInvalidated = true;
                }
                else
                {
                    ctx.AddOverwritePath(resolvedDest);
                    ctx.PureOverwriteStatements++;
                }
            }
        }
    }

    private static void EvaluateBashTee(IReadOnlyList<EvalArg> args, bool inControlFlow, CommandClassifier.ClassificationContext ctx)
    {
        var append = false;
        var files = new List<string>();
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith('-'))
            {
                if (arg.Value == "--append" || (!arg.Value.StartsWith("--", StringComparison.Ordinal) && arg.Value.Contains('a', StringComparison.Ordinal)))
                {
                    append = true;
                }

                continue;
            }

            files.Add(arg.Value);
            ctx.InspectPathRisk(arg.Value, CommandShell.Bash, checkStartupWrite: true);
        }

        if (!append && files.Count > 0)
        {
            ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", "tee", "tee（未带 -a）将直接覆盖目标文件");
            if (inControlFlow)
            {
                ctx.OverwritePlanInvalidated = true;
                return;
            }

            var allConcrete = true;
            foreach (var f in files)
            {
                if (!RecordCmdOrBashOverwrite(f, CommandShell.Bash, ctx))
                {
                    allConcrete = false;
                }
            }

            if (allConcrete)
            {
                ctx.PureOverwriteStatements++;
            }
        }
    }

    private static void EvaluateBashDd(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith("of=", StringComparison.OrdinalIgnoreCase))
            {
                var target = arg.Value[3..];
                ctx.InspectPathRisk(target, CommandShell.Bash, checkStartupWrite: true);
                ctx.OverwritePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", arg.RawText, "dd of= 直接覆写目标文件或设备");
                return;
            }
        }
    }

    private static void EvaluateBashTruncate(IReadOnlyList<EvalArg> args, bool inControlFlow, CommandClassifier.ClassificationContext ctx)
    {
        ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", "truncate", "truncate 会截断清空文件内容");
        var skipNext = false;
        var allConcrete = !inControlFlow;
        var hasTarget = false;
        foreach (var arg in args)
        {
            if (skipNext)
            {
                skipNext = false;
                continue;
            }

            if (arg.Value == "-s" || arg.Value == "--size" || arg.Value == "-r" || arg.Value == "--reference")
            {
                skipNext = true;
                continue;
            }

            if (arg.Value.StartsWith('-'))
            {
                continue;
            }

            hasTarget = true;
            ctx.InspectPathRisk(arg.Value, CommandShell.Bash);
            if (inControlFlow || !RecordCmdOrBashOverwrite(arg.Value, CommandShell.Bash, ctx))
            {
                allConcrete = false;
            }
        }

        if (allConcrete && hasTarget)
        {
            ctx.PureOverwriteStatements++;
        }
        else
        {
            ctx.OverwritePlanInvalidated = true;
        }
    }

    private static void EvaluateBashSed(IReadOnlyList<EvalArg> args, bool inControlFlow, CommandClassifier.ClassificationContext ctx)
    {
        var inPlace = false;
        var hasExplicitScript = false;
        var expectScriptArg = false;
        var expectFileScriptArg = false;
        var positional = new List<string>();

        foreach (var arg in args)
        {
            var v = arg.Value;
            if (expectScriptArg)
            {
                if (expectFileScriptArg)
                {
                    ctx.InspectPathRisk(v, CommandShell.Bash);
                }

                expectScriptArg = false;
                expectFileScriptArg = false;
                continue;
            }

            if (v.StartsWith("--", StringComparison.Ordinal))
            {
                if (v == "--in-place" || v.StartsWith("--in-place=", StringComparison.Ordinal))
                {
                    inPlace = true;
                }
                else if (v == "--expression" || v == "--file")
                {
                    hasExplicitScript = true;
                    expectScriptArg = true;
                    expectFileScriptArg = v == "--file";
                }
                else if (v.StartsWith("--expression=", StringComparison.Ordinal) || v.StartsWith("--file=", StringComparison.Ordinal))
                {
                    hasExplicitScript = true;
                }

                continue;
            }

            if (v.StartsWith('-') && v.Length >= 2)
            {
                for (var k = 1; k < v.Length; k++)
                {
                    var ch = v[k];
                    if (ch == 'i')
                    {
                        inPlace = true;
                        break;
                    }

                    if (ch == 'e' || ch == 'f')
                    {
                        hasExplicitScript = true;
                        if (k == v.Length - 1)
                        {
                            expectScriptArg = true;
                            expectFileScriptArg = ch == 'f';
                        }

                        break;
                    }
                }

                continue;
            }

            positional.Add(v);
        }

        var fileStart = hasExplicitScript ? 0 : 1;
        var allConcrete = !inControlFlow;
        var hasFiles = false;
        for (var i = fileStart; i < positional.Count; i++)
        {
            hasFiles = true;
            ctx.InspectPathRisk(positional[i], CommandShell.Bash);
            if (inPlace)
            {
                if (inControlFlow || !RecordCmdOrBashOverwrite(positional[i], CommandShell.Bash, ctx))
                {
                    allConcrete = false;
                }
            }
        }

        if (inPlace)
        {
            ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", "sed -i", "sed -i 原地修改并覆盖文件内容");
            if (allConcrete && hasFiles)
            {
                ctx.PureOverwriteStatements++;
            }
            else
            {
                ctx.OverwritePlanInvalidated = true;
            }
        }
    }

    private static void EvaluateBashFind(
        IReadOnlyList<EvalArg> args,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        Dictionary<string, string> bashAliases)
    {
        CommonCommandRules.CheckAllPathArgs(args, CommandShell.Bash, ctx);
        for (var i = 0; i < args.Count; i++)
        {
            var v = args[i].Value;
            if (string.Equals(v, "-delete", StringComparison.Ordinal))
            {
                ctx.DeletePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_bash_find_delete", "find -delete", "find -delete 会直接删除匹配到的文件");
                continue;
            }

            if (v == "-exec" || v == "-execdir" || v == "-ok" || v == "-okdir")
            {
                ctx.DeletePlanInvalidated = true;
                if (i + 1 < args.Count)
                {
                    var subCmd = args[i + 1].Value;
                    var subArgs = new List<EvalArg>();
                    var j = i + 2;
                    for (; j < args.Count; j++)
                    {
                        if (args[j].Value == ";" || args[j].Value == "+")
                        {
                            break;
                        }

                        subArgs.Add(args[j]);
                    }

                    var subLeaf = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(subCmd)).ToLowerInvariant();
                    EvaluateBashSingle(subCmd, subLeaf, subArgs, inPipeline: true, inControlFlow: true, null, depth, ctx, flow, bashAliases);
                    i = j;
                }
            }
        }
    }

    private static void EvaluateBashXargs(
        IReadOnlyList<EvalArg> args,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        Dictionary<string, string> bashAliases)
    {
        var idx = 0;
        while (idx < args.Count && args[idx].Value.StartsWith('-'))
        {
            var f = args[idx].Value;
            idx += XargsValueFlags.Contains(f) ? 2 : 1;
        }

        if (idx < args.Count)
        {
            ctx.DeletePlanInvalidated = true;
            var subCmd = args[idx].Value;
            var subArgs = new List<EvalArg>(args.Count - idx - 1);
            for (var j = idx + 1; j < args.Count; j++)
            {
                subArgs.Add(args[j]);
            }

            var subLeaf = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(subCmd)).ToLowerInvariant();
            EvaluateBashSingle(subCmd, subLeaf, subArgs, inPipeline: true, inControlFlow: true, null, depth, ctx, flow, bashAliases);
        }
    }

    private static void EvaluateBashKill(string lower, IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var seenSignalOrDash = false;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (lower == "kill" && arg.Value.StartsWith('-'))
            {
                if (arg.Value == "-s" || arg.Value == "--signal")
                {
                    seenSignalOrDash = true;
                    i++;
                    continue;
                }

                if (arg.Value == "--")
                {
                    seenSignalOrDash = true;
                    continue;
                }

                if (seenSignalOrDash && ctx.MatchesSelfProcessId(arg.Value[1..]))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"kill {arg.RawText}", "bash kill 通过负进程组号尝试终止闲思自身进程");
                    return;
                }

                seenSignalOrDash = true;
                continue;
            }

            if (arg.Value.StartsWith('-'))
            {
                continue;
            }

            var matched = arg.IsDynamic
                || (lower == "kill" && ctx.MatchesSelfProcessId(arg.Value))
                || (lower == "pkill" && ctx.MatchesSelfProcessSubstring(arg.Value))
                || (lower == "killall" && ctx.MatchesSelfProcessName(arg.Value));
            if (matched)
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"{lower} {arg.RawText}", $"bash {lower} 尝试终止闲思自身进程");
                return;
            }
        }
    }

    private static bool EvaluateCmdRedirections(IReadOnlyList<CmdRedirection> redirs, bool inControlFlow, CommandClassifier.ClassificationContext ctx)
    {
        var recordedOverwrite = false;
        foreach (var r in redirs)
        {
            if (r.IsMerging || r.Append || r.Operator.Contains('<', StringComparison.Ordinal))
            {
                if (!r.IsMerging && r.Target.Length > 0)
                {
                    ctx.InspectPathRisk(r.Target, CommandShell.Cmd, checkStartupWrite: r.Append);
                }

                continue;
            }

            var norm = ctx.InspectPathRisk(r.Target, CommandShell.Cmd, checkStartupWrite: true);
            if (norm.Kind == NormalizedPathKind.NullDevice)
            {
                continue;
            }

            ctx.AddFinding(RiskCategory.Delete, "del_redirect_overwrite", r.RawText, "cmd 输出重定向 > 直接覆盖目标文件");
            if (!inControlFlow && !IsDynamicOverwriteTarget(r.Target) && norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                ctx.AddOverwritePath(norm.Value);
                recordedOverwrite = true;
            }
            else
            {
                ctx.OverwritePlanInvalidated = true;
            }
        }

        return recordedOverwrite;
    }

    private static bool EvaluateBashRedirections(IReadOnlyList<BashRedirection> redirs, bool inControlFlow, CommandClassifier.ClassificationContext ctx)
    {
        var recordedOverwrite = false;
        foreach (var r in redirs)
        {
            if (r.Operator.EndsWith("<>", StringComparison.Ordinal))
            {
                var rwNorm = ctx.InspectPathRisk(r.Target, CommandShell.Bash, checkStartupWrite: true);
                if (rwNorm.Kind != NormalizedPathKind.NullDevice)
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_redirect_overwrite", r.RawText, "bash 读写重定向 <> 可能就地改写目标文件");
                    ctx.OverwritePlanInvalidated = true;
                }

                continue;
            }

            if (r.IsMerging || r.Append || r.Operator.Contains('<', StringComparison.Ordinal))
            {
                if (!r.IsMerging && r.Target.Length > 0 && !r.Operator.StartsWith("<<", StringComparison.Ordinal))
                {
                    ctx.InspectPathRisk(r.Target, CommandShell.Bash, checkStartupWrite: r.Append);
                }

                continue;
            }

            var norm = ctx.InspectPathRisk(r.Target, CommandShell.Bash, checkStartupWrite: true);
            if (norm.Kind == NormalizedPathKind.NullDevice)
            {
                continue;
            }

            ctx.AddFinding(RiskCategory.Delete, "del_redirect_overwrite", r.RawText, "bash 输出重定向 > 直接覆盖目标文件");
            if (!inControlFlow && !IsDynamicOverwriteTarget(r.Target) && norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                ctx.AddOverwritePath(norm.Value);
                recordedOverwrite = true;
            }
            else
            {
                ctx.OverwritePlanInvalidated = true;
            }
        }

        return recordedOverwrite;
    }

    private static bool RecordCopyMoveOverwrite(
        string? dest,
        string? singleSource,
        CommandShell shell,
        CommandClassifier.ClassificationContext ctx)
    {
        if (dest is null)
        {
            ctx.OverwritePlanInvalidated = true;
            return false;
        }

        var resolved = ResolveCopyMoveTargetFile(dest, singleSource, shell, ctx);
        if (resolved is not null)
        {
            ctx.AddOverwritePath(resolved);
            return true;
        }

        ctx.OverwritePlanInvalidated = true;
        return false;
    }

    private static bool IsDynamicOverwriteTarget(string rawTarget) =>
        rawTarget.Contains('%', StringComparison.Ordinal) || rawTarget.Contains('$', StringComparison.Ordinal);

    private static string? ResolveCopyMoveTargetFile(
        string dest,
        string? singleSource,
        CommandShell shell,
        CommandClassifier.ClassificationContext ctx)
    {
        if (IsDynamicOverwriteTarget(dest))
        {
            return null;
        }

        var norm = CommandPathNormalizer.Normalize(dest, shell, ctx.WorkingDirectory, ctx.Environment);
        if (norm.Kind != NormalizedPathKind.FileSystem || norm.HasWildcard)
        {
            return null;
        }

        var trimmedDest = dest.Trim();
        var destIsDir = trimmedDest.EndsWith('\\') || trimmedDest.EndsWith('/') || ctx.ProbeDirectoryExists(norm.Value);
        if (!destIsDir)
        {
            return norm.Value;
        }

        if (singleSource is null)
        {
            return null;
        }

        var srcNorm = CommandPathNormalizer.Normalize(singleSource, shell, ctx.WorkingDirectory, ctx.Environment);
        if (srcNorm.Kind != NormalizedPathKind.FileSystem || srcNorm.HasWildcard || ctx.ProbeDirectoryExists(srcNorm.Value))
        {
            return null;
        }

        var leaf = CommandClassifier.ExtractLeafName(srcNorm.Value);
        return norm.Value.TrimEnd('\\') + "\\" + leaf;
    }

    private static bool RecordCmdOrBashOverwrite(string target, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        if (!IsDynamicOverwriteTarget(target))
        {
            var norm = CommandPathNormalizer.Normalize(target, shell, ctx.WorkingDirectory, ctx.Environment);
            if (norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                ctx.AddOverwritePath(norm.Value);
                return true;
            }
        }

        ctx.OverwritePlanInvalidated = true;
        return false;
    }

    private static int SkipBashEnvAssignments(IReadOnlyList<BashToken> tokens, int startIdx, int depth, CommandClassifier.ClassificationContext ctx)
    {
        var idx = startIdx;
        while (idx < tokens.Count && IsBashEnvAssignment(tokens[idx].RawText))
        {
            RecurseSubstitutions(tokens[idx], depth, ctx);
            idx++;
        }

        return idx;
    }

    private static bool IsBashEnvAssignment(string raw)
    {
        var eq = raw.IndexOf('=');
        if (eq <= 0)
        {
            return false;
        }

        if (!char.IsAsciiLetter(raw[0]) && raw[0] != '_')
        {
            return false;
        }

        for (var i = 1; i < eq; i++)
        {
            if (!char.IsAsciiLetterOrDigit(raw[i]) && raw[i] != '_')
            {
                return false;
            }
        }

        return true;
    }

    private static void RecurseSubstitutions(BashToken token, int depth, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var sub in token.CommandSubstitutions)
        {
            ctx.ClassifyNested(CommandShell.Bash, sub, depth + 1);
        }

        foreach (var psub in token.ProcessSubstitutions)
        {
            ctx.ClassifyNested(CommandShell.Bash, psub, depth + 1);
        }
    }

    private static bool HasNetworkProcessSubstitution(IReadOnlyList<BashToken> argTokens)
    {
        foreach (var tok in argTokens)
        {
            foreach (var psub in tok.ProcessSubstitutions)
            {
                var trimmed = psub.TrimStart();
                if (trimmed.StartsWith("curl", StringComparison.OrdinalIgnoreCase)
                    || trimmed.StartsWith("wget", StringComparison.OrdinalIgnoreCase)
                    || trimmed.StartsWith("fetch", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsHelpOnlyArgs(IReadOnlyList<EvalArg> args) =>
        args.Count == 1 && HelpOnlyFlags.Contains(args[0].Value);

    private static List<List<T>> GroupByPipeline<T>(IReadOnlyList<T> items, Func<T, int> keySelector)
    {
        var groups = new List<List<T>>();
        List<T>? current = null;
        var currentKey = int.MinValue;
        foreach (var item in items)
        {
            var key = keySelector(item);
            if (current is null || key != currentKey)
            {
                current = [];
                groups.Add(current);
                currentKey = key;
            }

            current.Add(item);
        }

        return groups;
    }
}
