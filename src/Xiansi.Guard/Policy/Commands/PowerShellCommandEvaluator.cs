using System.Text;
using System.Text.RegularExpressions;

namespace Xiansi.Guard.Policy.Commands;

internal static class PowerShellCommandEvaluator
{
    private static readonly HashSet<string> SplatSensitiveCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "Start-Process", "Stop-Process", "Remove-Item", "Copy-Item", "Move-Item", "Rename-Item", "New-Item",
        "Set-Item", "Clear-Item", "Set-Content", "Out-File", "Clear-Content",
        "Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Clear-ItemProperty",
        "Invoke-WebRequest", "Invoke-RestMethod", "Start-BitsTransfer", "Invoke-Item",
        "Invoke-CimMethod", "Invoke-WmiMethod", "Remove-CimInstance", "Remove-WmiObject",
        "New-Service", "Set-Service", "Stop-Service", "Suspend-Service", "Restart-Service", "Remove-Service",
        "Register-ScheduledTask", "Set-ScheduledTask", "Unregister-ScheduledTask", "Disable-ScheduledTask",
        "Set-MpPreference", "Add-MpPreference", "Set-ExecutionPolicy", "Write-EventLog",
        "Stop-Computer", "Restart-Computer", "Set-Alias", "New-Alias",
        "powershell", "pwsh", "cmd", "bash", "sh", "reg", "sc.exe", "schtasks", "netsh", "taskkill",
    };

    private static readonly HashSet<string> SupportsShouldProcessCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        "Remove-Item", "Clear-Content", "Clear-Item", "Set-Content", "Out-File",
        "Copy-Item", "Move-Item", "Rename-Item", "New-Item", "Set-Item",
        "Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Clear-ItemProperty",
        "Rename-ItemProperty", "Move-ItemProperty", "Copy-ItemProperty",
        "Stop-Process", "New-Service", "Set-Service", "Stop-Service", "Suspend-Service", "Restart-Service", "Remove-Service",
        "Clear-RecycleBin", "Format-Volume", "Clear-Disk", "Remove-Partition",
        "Stop-Computer", "Restart-Computer", "Set-ExecutionPolicy",
        "Remove-CimInstance", "Remove-WmiObject", "Invoke-CimMethod", "Invoke-WmiMethod",
        "Set-MpPreference", "Add-MpPreference", "Remove-MpPreference",
    };

    private static readonly HashSet<string> RegistryWriteCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        "New-Item", "Set-Item", "Remove-Item",
        "New-ItemProperty", "Set-ItemProperty", "Remove-ItemProperty", "Clear-ItemProperty",
        "Rename-ItemProperty", "Move-ItemProperty", "Copy-ItemProperty",
    };

    private static readonly HashSet<string> ServiceMutatingCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        "New-Service", "Set-Service", "Stop-Service", "Suspend-Service", "Restart-Service", "Remove-Service",
    };

    private static readonly HashSet<string> ScheduledTaskMutatingCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        "Register-ScheduledTask", "Set-ScheduledTask", "Unregister-ScheduledTask", "Disable-ScheduledTask", "Enable-ScheduledTask",
    };

    private static readonly HashSet<string> SafeHelpOrSearchCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        "Get-Help", "help", "Get-Command", "Get-Alias",
    };

    private static readonly HashSet<string> ExactSwitchNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Confirm", "File", "Directory", "UseBasicParsing", "useb",
    };

    private static readonly HashSet<string> PathCentricCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        "Get-Content", "Get-ChildItem", "Get-Item", "Set-Location", "Push-Location", "Test-Path", "Resolve-Path", "Select-String",
    };

    private static readonly HashSet<string> IoFileMutatingMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "Delete", "WriteAllText", "WriteAllBytes", "WriteAllLines", "Move", "Replace", "Copy", "Create", "OpenWrite",
    };

    private static readonly HashSet<string> IoDirMutatingMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "Delete", "Move",
    };

    private static readonly HashSet<string> VbFileSystemDeleteMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "DeleteFile", "DeleteDirectory", "MoveFile", "MoveDirectory",
    };

    private static readonly HashSet<string> InstanceFileDeleteMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "Delete", "MoveTo", "Replace", "CopyTo",
    };

    private static readonly HashSet<string> RegistryInstanceMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "SetValue", "DeleteValue", "DeleteSubKey", "DeleteSubKeyTree",
    };

    private static readonly HashSet<string> StdRegProvWriteMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "SetStringValue", "SetDWORDValue", "SetExpandedStringValue", "SetBinaryValue", "SetMultiStringValue",
        "CreateKey", "DeleteKey", "DeleteValue",
    };

    private static readonly HashSet<string> WebClientFetchMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "DownloadString", "DownloadData", "DownloadStringTaskAsync", "DownloadDataTaskAsync",
        "OpenRead", "OpenReadTaskAsync",
    };

    private static readonly HashSet<string> CharConcatOps = new(StringComparer.OrdinalIgnoreCase)
    {
        "Plus", "Join", "UnaryJoin",
    };

    private static readonly Dictionary<string, (int MinLen, string[] Aliases)> ParamSpecs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Force"] = (2, []),
        ["Recurse"] = (3, []),
        ["WhatIf"] = (2, ["Wi"]),
        ["Append"] = (3, []),
        ["NoClobber"] = (3, []),
        ["LiteralPath"] = (3, ["PSPath", "LP"]),
        ["Path"] = (2, []),
        ["Name"] = (1, ["ProcessName"]),
        ["Id"] = (2, []),
        ["InputObject"] = (2, []),
        ["FilePath"] = (5, ["PSPath"]),
        ["OutFile"] = (4, []),
        ["Method"] = (3, []),
        ["Source"] = (1, ["SRC"]),
        ["MethodName"] = (7, []),
        ["Include"] = (3, []),
        ["Exclude"] = (2, []),
        ["Filter"] = (2, []),
        ["Verb"] = (1, []),
        ["Destination"] = (3, []),
        ["NewName"] = (4, []),
        ["ItemType"] = (5, ["Type"]),
        ["DisplayName"] = (4, []),
        ["Body"] = (2, []),
        ["InFile"] = (3, []),
        ["TypeName"] = (4, []),
        ["ComObject"] = (3, []),
        ["Root"] = (2, []),
        ["Value"] = (3, []),
        ["ClassName"] = (5, ["Class"]),
        ["MemberName"] = (3, []),
        ["ChildPath"] = (5, []),
        ["Query"] = (2, []),
    };

    private sealed class PsEvalState
    {
        public static readonly PsEvalState Empty = new();
        public Dictionary<string, string> LocalVars { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> CustomAliases { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> CustomPsDrives { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool HasServiceController { get; set; }
    }

    public static void Evaluate(PsSyntaxTree tree, int depth, CommandClassifier.ClassificationContext ctx)
    {
        var flow = new ScriptFlowState();
        var state = new PsEvalState();

        CollectAssignments(tree, ctx, state);
        EvaluateMemberAccesses(tree, ctx);
        EvaluateStringOpsAndTypes(tree, ctx);

        var hasOnlySafeOutputOrHelp = true;
        foreach (var pipeline in tree.Pipelines)
        {
            EvaluatePipeline(pipeline, depth, ctx, flow, state, ref hasOnlySafeOutputOrHelp);
        }

        EvaluateMemberCalls(tree, ctx, flow, state);

        if (flow.HasNetworkFetch && flow.HasDynamicEval)
        {
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_to_exec", "network -> iex", "从网络拉取远程内容并送入 PowerShell 动态执行");
        }

        if (flow.HasDownloadToFile && flow.HasLocalExecution)
        {
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_and_exec", "download -> exec", "同一命令中先下载文件并直接运行");
        }

        if (!hasOnlySafeOutputOrHelp)
        {
            InspectGlobalLiterals(tree, ctx, state);
        }
    }

    private static void CollectAssignments(PsSyntaxTree tree, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        foreach (var a in tree.Assignments)
        {
            if (a.TargetVar.EndsWith(".Verb", StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.RightLiteral, "runas", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.System, "sys_elevation", $"{a.TargetVar} = {a.RightText}", "设置 ProcessStartInfo.Verb = 'runas' 请求管理员提权");
            }
            else if (a.RightLiteral is not null)
            {
                state.LocalVars[a.TargetVar] = a.RightLiteral;
            }
        }

        foreach (var a in tree.Assignments)
        {
            if (a.RightLiteral is null && TryEvaluateStringExpr(a.RightText, state.LocalVars, out var evaluated))
            {
                state.LocalVars[a.TargetVar] = evaluated;
            }
        }
    }

    private static void EvaluatePipeline(
        PsPipeline pipeline,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state,
        ref bool hasOnlySafeOutputOrHelp)
    {
        var pipelineHasFetcher = false;
        var pipelineHasExecEngine = false;
        var pipelineHasGetProcess = false;
        var pipelineGetProcessFilteredSafe = false;
        var pipelineHasGetService = false;
        var pipelineGetServiceFilteredSafe = false;
        var pipelineWhereMatchesSelf = false;
        var pipelineHasWhere = false;

        foreach (var elem in pipeline.Elements)
        {
            var redirConcreteOverwrite = EvaluateRedirections(elem.Redirections, pipeline.InControlFlow, ctx, state);

            if (!elem.IsCommand)
            {
                if (elem.RawText.Contains("DownloadString", StringComparison.OrdinalIgnoreCase)
                    || elem.RawText.Contains("DownloadData", StringComparison.OrdinalIgnoreCase)
                    || elem.RawText.Contains("OpenRead", StringComparison.OrdinalIgnoreCase))
                {
                    pipelineHasFetcher = true;
                }

                continue;
            }

            ctx.TotalStatements++;
            if (elem.IsDynamicCommand)
            {
                hasOnlySafeOutputOrHelp = false;
                flow.HasDynamicEval = true;
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_dynamic_command", elem.RawText, "PowerShell 命令名或调用目标为动态表达式");
                ctx.AddSummary("ps_cmd=<dynamic>");
                continue;
            }

            var rawName = elem.CommandName!;
            if (elem.CommandHasBacktick)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_backtick_obfuscation", elem.RawText, "PowerShell 命令名使用反引号进行字符拆写混淆");
            }

            var resolved = ResolveWithCustomAliases(rawName, state);
            ctx.AddSummary($"ps_cmd={resolved}");

            if (!CommonCommandRules.IsTextOutputCommand(resolved) && !SafeHelpOrSearchCmdlets.Contains(resolved))
            {
                hasOnlySafeOutputOrHelp = false;
            }

            if (HasSplattingArg(elem.Args) && SplatSensitiveCommands.Contains(resolved))
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_splatting", elem.RawText, "对敏感命令使用 splatting 参数展开，静态规则无法核验隐藏参数");
            }

            if (IsWhatIfEnabled(resolved, elem.Args))
            {
                InspectCommandPathArgs(resolved, elem.Args, ctx, state);
                continue;
            }

            if (CommonCommandRules.IsNetworkFetcherName(resolved)
                || CommonCommandRules.IsNetworkFetcherName(CommandClassifier.StripExtension(resolved)))
            {
                pipelineHasFetcher = true;
            }

            if (CommonCommandRules.IsExecutionEngineName(resolved)
                || CommonCommandRules.IsExecutionEngineName(CommandClassifier.StripExtension(resolved)))
            {
                pipelineHasExecEngine = true;
            }

            if (string.Equals(resolved, "Get-Process", StringComparison.OrdinalIgnoreCase))
            {
                pipelineHasGetProcess = true;
                pipelineGetProcessFilteredSafe = IsGetProcessFilteredAwayFromSelf(elem.Args, ctx);
            }
            else if (string.Equals(resolved, "Get-Service", StringComparison.OrdinalIgnoreCase))
            {
                pipelineHasGetService = true;
                pipelineGetServiceFilteredSafe = IsGetServiceFilteredAwayFromSelf(elem.Args, ctx);
                if (!pipelineGetServiceFilteredSafe)
                {
                    state.HasServiceController = true;
                }
            }
            else if (string.Equals(resolved, "Where-Object", StringComparison.OrdinalIgnoreCase))
            {
                pipelineHasWhere = true;
                pipelineWhereMatchesSelf = WhereClauseCouldMatchSelf(elem.Args, ctx);
            }

            var beforePureOverwrite = ctx.PureOverwriteStatements;
            EvaluateSingleCommand(
                elem,
                rawName,
                resolved,
                pipeline.Elements.Count > 1,
                pipeline.InControlFlow,
                pipelineHasGetProcess,
                pipelineGetProcessFilteredSafe,
                pipelineHasGetService,
                pipelineGetServiceFilteredSafe,
                pipelineHasWhere,
                pipelineWhereMatchesSelf,
                depth,
                ctx,
                flow,
                state);

            if (redirConcreteOverwrite && ctx.PureOverwriteStatements == beforePureOverwrite && !pipeline.InControlFlow)
            {
                ctx.PureOverwriteStatements++;
            }
        }

        if (pipelineHasFetcher && pipelineHasExecEngine)
        {
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_to_exec", pipeline.RawText, "管道将网络拉取内容直接送入解释器执行");
        }
    }

    private static string ResolveWithCustomAliases(string rawName, PsEvalState state)
    {
        if (state.CustomAliases.TryGetValue(rawName, out var aliasTarget))
        {
            return PowerShellBuiltInAliases.Resolve(aliasTarget);
        }

        return PowerShellBuiltInAliases.Resolve(rawName);
    }

    private static void EvaluateSingleCommand(
        PsPipelineElement elem,
        string rawName,
        string resolved,
        bool inPipeline,
        bool inControlFlow,
        bool upstreamGetProcess,
        bool upstreamGetProcessSafe,
        bool upstreamGetService,
        bool upstreamGetServiceSafe,
        bool upstreamHasWhere,
        bool upstreamWhereMatchesSelf,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        if (string.Equals(resolved, "Invoke-Expression", StringComparison.OrdinalIgnoreCase))
        {
            flow.HasDynamicEval = true;
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_iex", elem.RawText, "使用 Invoke-Expression/iex 动态求值执行字符串代码");
            return;
        }

        if (string.Equals(resolved, "Add-Type", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_add_type", elem.RawText, "使用 Add-Type 在内存中编译并加载自定义代码");
            return;
        }

        if (string.Equals(resolved, "Remove-Item", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateRemoveItem(elem, inPipeline, inControlFlow, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Clear-Content", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Clear-Item", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateWriteOrClearContent(elem, resolved, inControlFlow, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Set-Content", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Out-File", StringComparison.OrdinalIgnoreCase))
        {
            if (!HasSwitchParam(elem.Args, "Append") && !HasSwitchParam(elem.Args, "NoClobber"))
            {
                EvaluateWriteOrClearContent(elem, resolved, inControlFlow, ctx, state);
            }
            else
            {
                InspectCommandPathArgs(resolved, elem.Args, ctx, state, checkStartupWrite: true);
            }

            return;
        }

        if (string.Equals(resolved, "Tee-Object", StringComparison.OrdinalIgnoreCase))
        {
            if (!HasSwitchParam(elem.Args, "Append"))
            {
                EvaluateWriteOrClearContent(elem, resolved, inControlFlow, ctx, state);
            }

            return;
        }

        if (string.Equals(resolved, "Clear-RecycleBin", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Format-Volume", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Clear-Disk", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Remove-Partition", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", elem.RawText, "执行清空回收站或磁盘破坏性操作");
            return;
        }

        if (string.Equals(resolved, "Stop-Computer", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Restart-Computer", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_power_control", elem.RawText, $"{resolved} 执行系统关机或重启");
            return;
        }

        if (string.Equals(resolved, "Copy-Item", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Move-Item", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Rename-Item", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateCopyMoveRename(elem, resolved, inControlFlow, ctx, state);
            return;
        }

        if (string.Equals(resolved, "New-Item", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateNewItem(elem, inControlFlow, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Set-Alias", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "New-Alias", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateAliasDefinition(elem, state);
            return;
        }

        if (string.Equals(resolved, "Set-Item", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateSetItem(elem, ctx, state);
            return;
        }

        if (RegistryWriteCmdlets.Contains(resolved))
        {
            EvaluateRegistryCmdlet(elem, resolved, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Start-Process", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateStartProcess(elem, depth, ctx, flow, state);
            return;
        }

        if (string.Equals(resolved, "Invoke-Item", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateInvokeItem(elem, depth, ctx, flow, state);
            return;
        }

        if (string.Equals(resolved, "ForEach-Object", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateForEachObject(elem, upstreamGetProcess, upstreamGetProcessSafe, upstreamGetService, upstreamGetServiceSafe, upstreamHasWhere, upstreamWhereMatchesSelf, ctx);
            return;
        }

        if (string.Equals(resolved, "Stop-Process", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateStopProcess(elem, inPipeline, upstreamGetProcess, upstreamGetProcessSafe, upstreamHasWhere, upstreamWhereMatchesSelf, ctx);
            return;
        }

        if (ServiceMutatingCmdlets.Contains(resolved))
        {
            EvaluateServiceCmdlet(elem, resolved, inPipeline, upstreamGetService, upstreamGetServiceSafe, ctx);
            return;
        }

        if (ScheduledTaskMutatingCmdlets.Contains(resolved))
        {
            ctx.AddFinding(RiskCategory.System, "sys_scheduled_task", elem.RawText, "注册、修改、禁用或删除系统计划任务");
            return;
        }

        if (string.Equals(resolved, "Set-MpPreference", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Add-MpPreference", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Remove-MpPreference", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_firewall_defender", elem.RawText, "修改 Windows Defender 安全防护配置");
            return;
        }

        if (resolved.Contains("-NetFirewall", StringComparison.OrdinalIgnoreCase)
            && !resolved.StartsWith("Get-", StringComparison.OrdinalIgnoreCase)
            && !resolved.StartsWith("Show-", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_firewall_defender", elem.RawText, "修改 Windows 防火墙规则或配置文件");
            return;
        }

        if (string.Equals(resolved, "Set-ExecutionPolicy", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_execution_policy", elem.RawText, "修改系统 PowerShell 执行策略");
            return;
        }

        if (string.Equals(resolved, "Add-AppxPackage", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Remove-AppxPackage", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_package_install", elem.RawText, "安装或卸载 Windows 应用包（Appx）");
            return;
        }

        if (string.Equals(resolved, "Start-BitsTransfer", StringComparison.OrdinalIgnoreCase))
        {
            flow.HasDownloadToFile = true;
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_download", elem.RawText, "使用 Start-BitsTransfer 后台下载远程文件");
            InspectCommandPathArgs(resolved, elem.Args, ctx, state, checkStartupWrite: true);
            return;
        }

        if (string.Equals(resolved, "Invoke-WebRequest", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Invoke-RestMethod", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateWebCmdlet(elem, ctx, flow, state);
            return;
        }

        if (string.Equals(resolved, "Write-EventLog", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateWriteEventLog(elem, ctx);
            return;
        }

        if (string.Equals(resolved, "Clear-EventLog", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Limit-EventLog", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_eventlog_tamper", elem.RawText, "清空或缩小 Windows 事件日志");
            return;
        }

        if (string.Equals(resolved, "Invoke-CimMethod", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Invoke-WmiMethod", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateCimWmiMethod(elem, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Remove-CimInstance", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Remove-WmiObject", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateRemoveCimWmi(elem, ctx);
            return;
        }

        if (string.Equals(resolved, "New-Object", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateNewObject(elem, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Set-Location", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Push-Location", StringComparison.OrdinalIgnoreCase))
        {
            var paths = ExtractPathValues(elem.Args, ["Path", "LiteralPath"], out _, state);
            if (paths.Count > 0)
            {
                ctx.ChangeWorkingDirectory(paths[0], CommandShell.PowerShell, string.Equals(resolved, "Push-Location", StringComparison.OrdinalIgnoreCase));
            }

            return;
        }

        if (string.Equals(resolved, "Pop-Location", StringComparison.OrdinalIgnoreCase))
        {
            ctx.PopWorkingDirectory();
            return;
        }

        if (string.Equals(resolved, "New-PSDrive", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateNewPsDrive(elem, ctx, state);
            return;
        }

        if (string.Equals(resolved, "Join-Path", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateJoinPath(elem, ctx, state);
            return;
        }

        // 显式使用 & 或 . 调用路径脚本/程序
        if ((elem.CallOperator == PsCallOperator.Ampersand || elem.CallOperator == PsCallOperator.Dot)
            && !PowerShellBuiltInAliases.All.ContainsKey(rawName)
            && !rawName.Contains('-', StringComparison.Ordinal))
        {
            flow.HasLocalExecution = true;
            ctx.InspectLocalExecutionTarget(RewriteCustomPsDrive(rawName, state), CommandShell.PowerShell, depth);
            InspectCommandPathArgs(resolved, elem.Args, ctx, state);
            return;
        }

        // 外部通用命令（powershell/cmd/bash/python/node/git/reg/sc.exe/schtasks/netsh/winget/choco/msiexec/certutil/bitsadmin/curl.exe/...）
        var evalArgs = ConvertToEvalArgs(elem.Args);
        var leafNoExt = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(rawName));
        if (CommonCommandRules.EvaluateExternalCommand(rawName, leafNoExt, evalArgs, CommandShell.PowerShell, depth, ctx, flow))
        {
            return;
        }

        if (!CommonCommandRules.IsTextOutputCommand(resolved) && !SafeHelpOrSearchCmdlets.Contains(resolved))
        {
            InspectCommandPathArgs(resolved, elem.Args, ctx, state);
        }
    }

    private static void EvaluateRemoveItem(
        PsPipelineElement elem,
        bool inPipeline,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        ctx.AddFinding(RiskCategory.Delete, "del_ps_remove_item", elem.RawText, "PowerShell Remove-Item 删除文件、目录或注册表项");

        var isLiteralPath = HasParam(elem.Args, "LiteralPath");
        var isRecursive = HasSwitchParam(elem.Args, "Recurse");
        var hasDynamicRecurse = HasDynamicSwitchParam(elem.Args, "Recurse");
        var hasFilterFlags = HasParam(elem.Args, "Include") || HasParam(elem.Args, "Exclude") || HasParam(elem.Args, "Filter");

        var paths = ExtractPathValues(elem.Args, ["Path", "LiteralPath"], out var hasDynamicPath, state);
        foreach (var p in paths)
        {
            if (CommandPathNormalizer.IsRegistryHighRiskTarget(p))
            {
                ctx.AddFinding(RiskCategory.System, "sys_registry_write", p, "Remove-Item 删除系统或自启动注册表项");
            }

            var norm = ctx.InspectPathRisk(p, CommandShell.PowerShell, treatWildcardsAsLiteral: isLiteralPath);
            if (norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                ctx.AddDeleteTarget(norm.Value, isRecursive);
            }
            else
            {
                ctx.DeletePlanInvalidated = true;
            }
        }

        if (inPipeline || inControlFlow || hasDynamicPath || hasDynamicRecurse || hasFilterFlags || paths.Count == 0 || HasSplattingArg(elem.Args))
        {
            ctx.DeletePlanInvalidated = true;
        }
        else
        {
            ctx.PureDeleteStatements++;
        }
    }

    private static void EvaluateWriteOrClearContent(
        PsPipelineElement elem,
        string resolved,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        ctx.AddFinding(RiskCategory.Delete, "del_ps_write_overwrite", elem.RawText, $"{resolved} 将直接覆盖或清空目标文件内容");

        var isLiteral = HasParam(elem.Args, "LiteralPath");
        var singlePositionalPath = string.Equals(resolved, "Set-Content", StringComparison.OrdinalIgnoreCase)
            || string.Equals(resolved, "Out-File", StringComparison.OrdinalIgnoreCase);
        var paths = ExtractPathValues(elem.Args, ["Path", "FilePath", "LiteralPath"], out var hasDynamic, state, firstPositionalOnly: singlePositionalPath);

        var invalidated = inControlFlow
            || string.Equals(resolved, "Clear-Item", StringComparison.OrdinalIgnoreCase)
            || hasDynamic
            || paths.Count == 0
            || HasSplattingArg(elem.Args);
        if (invalidated)
        {
            ctx.OverwritePlanInvalidated = true;
        }

        foreach (var p in paths)
        {
            var norm = ctx.InspectPathRisk(p, CommandShell.PowerShell, treatWildcardsAsLiteral: isLiteral, checkStartupWrite: true);
            if (norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                ctx.AddOverwritePath(norm.Value);
            }
            else
            {
                invalidated = true;
                ctx.OverwritePlanInvalidated = true;
            }
        }

        if (!invalidated)
        {
            ctx.PureOverwriteStatements++;
        }
    }

    private static void EvaluateCopyMoveRename(
        PsPipelineElement elem,
        string resolved,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        var isForce = HasSwitchParam(elem.Args, "Force");
        var positional = ExtractPositionalArgs(elem.Args, out var hasDynPos, state);
        var namedDest = ExtractNamedParamValue(elem.Args, "Destination", out var hasDynDest, state);
        var namedNewName = ExtractNamedParamValue(elem.Args, "NewName", out _, state);

        InspectCommandPathArgs(resolved, elem.Args, ctx, state, checkStartupWrite: true);

        string? destRaw = namedDest ?? namedNewName ?? (positional.Count >= 2 ? positional[^1] : null);
        string? singleSourceRaw = positional.Count == 2 ? positional[0] : ExtractNamedParamValue(elem.Args, "Path", out _, state);
        if (isForce)
        {
            ctx.AddFinding(RiskCategory.Delete, "del_force_copy_move", elem.RawText, $"{resolved} -Force 会直接覆盖已有目标文件");
            if (inControlFlow)
            {
                ctx.OverwritePlanInvalidated = true;
                return;
            }

            if (RecordOverwriteTarget(destRaw, singleSourceRaw, hasDynPos || hasDynDest, ctx))
            {
                ctx.PureOverwriteStatements++;
            }

            return;
        }

        if (destRaw is not null)
        {
            var resolvedTarget = ResolveOverwriteFilePath(destRaw, singleSourceRaw, ctx);
            if (resolvedTarget is not null && ctx.ProbeFileExists(resolvedTarget))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_overwrite_existing", elem.RawText, $"{resolved} 的目标文件已存在，将覆盖原文件");
                if (inControlFlow)
                {
                    ctx.OverwritePlanInvalidated = true;
                }
                else
                {
                    ctx.AddOverwritePath(resolvedTarget);
                    ctx.PureOverwriteStatements++;
                }
            }
        }
    }

    private static void EvaluateNewItem(
        PsPipelineElement elem,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        var itemType = ExtractNamedParamValue(elem.Args, "ItemType", out _, state);
        var isDirectory = string.Equals(itemType, "Directory", StringComparison.OrdinalIgnoreCase);
        var isForce = HasSwitchParam(elem.Args, "Force");
        var paths = ExtractPathValues(elem.Args, ["Path"], out var hasDyn, state);
        var addedOverwrite = false;

        foreach (var p in paths)
        {
            if (CommandPathNormalizer.IsRegistryHighRiskTarget(p))
            {
                ctx.AddFinding(RiskCategory.System, "sys_registry_write", p, "New-Item 在高风险注册表位置创建键");
            }

            var norm = ctx.InspectPathRisk(p, CommandShell.PowerShell, checkStartupWrite: true);
            if (!isDirectory && norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                if (isForce)
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_force_copy_move", elem.RawText, "New-Item -Force 会覆盖已有文件");
                    ctx.AddOverwritePath(norm.Value);
                    addedOverwrite = true;
                }
                else if (ctx.ProbeFileExists(norm.Value))
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_overwrite_existing", elem.RawText, "New-Item 目标文件已存在");
                    ctx.AddOverwritePath(norm.Value);
                    addedOverwrite = true;
                }
            }
        }

        if (isForce && !isDirectory && (hasDyn || paths.Count == 0))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_force_copy_move", elem.RawText, "New-Item -Force 会覆盖目标文件");
            ctx.OverwritePlanInvalidated = true;
            return;
        }

        if (addedOverwrite)
        {
            if (inControlFlow)
            {
                ctx.OverwritePlanInvalidated = true;
            }
            else
            {
                ctx.PureOverwriteStatements++;
            }
        }
    }

    private static void EvaluateAliasDefinition(PsPipelineElement elem, PsEvalState state)
    {
        var name = ExtractNamedParamValue(elem.Args, "Name", out _, state);
        var value = ExtractNamedParamValue(elem.Args, "Value", out _, state);
        var pos = ExtractPositionalArgs(elem.Args, out _, state);
        if (name is null && pos.Count >= 1)
        {
            name = pos[0];
        }

        if (value is null && pos.Count >= 2)
        {
            value = pos[1];
        }

        if (name is not null && value is not null)
        {
            state.CustomAliases[name] = value;
        }
    }

    private static void EvaluateSetItem(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        var paths = ExtractPathValues(elem.Args, ["Path", "LiteralPath"], out _, state, firstPositionalOnly: true);
        var val = ExtractNamedParamValue(elem.Args, "Value", out _, state);
        if (val is null)
        {
            var pos = ExtractPositionalArgs(elem.Args, out _, state);
            if (pos.Count >= 2)
            {
                val = pos[1];
            }
        }

        foreach (var p in paths)
        {
            if (p.StartsWith("Alias:", StringComparison.OrdinalIgnoreCase) && val is not null)
            {
                var aliasName = p[6..].TrimStart('\\', '/');
                if (aliasName.Length > 0)
                {
                    state.CustomAliases[aliasName] = val;
                }

                continue;
            }

            if (CommandPathNormalizer.IsRegistryHighRiskTarget(p))
            {
                ctx.AddFinding(RiskCategory.System, "sys_registry_write", p, "Set-Item 修改 HKLM 或自启动注册表项");
            }

            ctx.InspectPathRisk(p, CommandShell.PowerShell);
        }
    }

    private static void EvaluateRegistryCmdlet(
        PsPipelineElement elem,
        string resolved,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        var paths = ExtractPathValues(elem.Args, ["Path", "LiteralPath"], out _, state);
        foreach (var p in paths)
        {
            if (CommandPathNormalizer.IsRegistryHighRiskTarget(p))
            {
                ctx.AddFinding(RiskCategory.System, "sys_registry_write", p, $"{resolved} 修改 HKLM 或自启动注册表项");
            }

            ctx.InspectPathRisk(p, CommandShell.PowerShell);
        }
    }

    private static void EvaluateStartProcess(
        PsPipelineElement elem,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        var verb = ExtractNamedParamValue(elem.Args, "Verb", out var dynVerb, state);
        if (dynVerb || string.Equals(verb, "RunAs", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_elevation", elem.RawText, "Start-Process -Verb RunAs 请求管理员提权");
        }

        var filePath = ExtractNamedParamValue(elem.Args, "FilePath", out _, state);
        if (filePath is null)
        {
            var pos = ExtractPositionalArgs(elem.Args, out _, state);
            if (pos.Count > 0)
            {
                filePath = pos[0];
            }
        }

        if (filePath is not null)
        {
            flow.HasLocalExecution = true;
            ctx.InspectLocalExecutionTarget(filePath, CommandShell.PowerShell, depth);

            var argList = ExtractNamedParamValue(elem.Args, "ArgumentList", out var dynArgList, state);
            if (argList is not null || dynArgList)
            {
                var startArgs = new List<EvalArg>();
                if (argList is not null)
                {
                    foreach (var part in argList.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
                    {
                        startArgs.Add(new EvalArg(part, part, false));
                    }
                }
                else
                {
                    startArgs.Add(new EvalArg("$dynamic", "$dynamic", true));
                }

                var leafNoExt = CommandClassifier.StripExtension(CommandClassifier.ExtractLeafName(filePath));
                CommonCommandRules.EvaluateExternalCommand(filePath, leafNoExt, startArgs, CommandShell.PowerShell, depth, ctx, flow);
            }
        }
    }

    private static void EvaluateInvokeItem(
        PsPipelineElement elem,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        var paths = ExtractPathValues(elem.Args, ["Path", "LiteralPath"], out _, state);
        foreach (var p in paths)
        {
            flow.HasLocalExecution = true;
            ctx.InspectLocalExecutionTarget(p, CommandShell.PowerShell, depth);
        }
    }

    private static void EvaluateForEachObject(
        PsPipelineElement elem,
        bool upstreamGetProcess,
        bool upstreamGetProcessSafe,
        bool upstreamGetService,
        bool upstreamGetServiceSafe,
        bool upstreamHasWhere,
        bool upstreamWhereMatchesSelf,
        CommandClassifier.ClassificationContext ctx)
    {
        var member = ExtractNamedParamValue(elem.Args, "MemberName", out _, PsEvalState.Empty);
        if (member is null)
        {
            foreach (var a in elem.Args)
            {
                if (a.Kind == PsArgKind.Literal && a.Value is not null)
                {
                    member = a.Value;
                    break;
                }
            }
        }

        if (member is null)
        {
            return;
        }

        if (string.Equals(member, "Delete", StringComparison.OrdinalIgnoreCase)
            || string.Equals(member, "DeleteFile", StringComparison.OrdinalIgnoreCase)
            || string.Equals(member, "DeleteFolder", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_ps_foreach_member", elem.RawText, $"ForEach-Object 成员简写调用 {member} 删除对象");
        }
        else if (string.Equals(member, "Kill", StringComparison.OrdinalIgnoreCase)
            || string.Equals(member, "Terminate", StringComparison.OrdinalIgnoreCase))
        {
            var filteredSafely = upstreamGetProcess && (upstreamGetProcessSafe || (upstreamHasWhere && !upstreamWhereMatchesSelf));
            if (!filteredSafely || (upstreamHasWhere && upstreamWhereMatchesSelf))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, $"ForEach-Object 成员简写调用 {member} 终止进程");
            }
        }
        else if (string.Equals(member, "Stop", StringComparison.OrdinalIgnoreCase)
            || string.Equals(member, "Pause", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_service", elem.RawText, $"ForEach-Object 成员简写调用 {member} 停止或暂停服务");
            if (!upstreamGetService || !upstreamGetServiceSafe)
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", elem.RawText, $"ForEach-Object 成员简写调用 {member} 影响闲思服务");
            }
        }
    }

    private static void EvaluateStopProcess(
        PsPipelineElement elem,
        bool inPipeline,
        bool upstreamGetProcess,
        bool upstreamGetProcessSafe,
        bool upstreamHasWhere,
        bool upstreamWhereMatchesSelf,
        CommandClassifier.ClassificationContext ctx)
    {
        if (HasParam(elem.Args, "InputObject"))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, "Stop-Process -InputObject 传入对象无法排除闲思自身进程");
            return;
        }

        var names = ExtractParamOrPositionalList(elem.Args, ["Name"], out var dynName);
        var ids = ExtractParamOrPositionalList(elem.Args, ["Id"], out var dynId);
        var hasExplicitTarget = names.Count > 0 || ids.Count > 0;

        if (dynName || dynId || HasSplattingArg(elem.Args))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, "Stop-Process 目标为动态表达式，无法排除闲思自身进程");
            return;
        }

        foreach (var n in names)
        {
            if (ctx.MatchesSelfProcessName(n) || ctx.MatchesSelfProcessId(n))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, "Stop-Process 尝试终止闲思自身进程");
                return;
            }
        }

        foreach (var id in ids)
        {
            if (ctx.MatchesSelfProcessId(id))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, "Stop-Process 尝试按进程号终止闲思自身进程");
                return;
            }
        }

        if (inPipeline && !hasExplicitTarget)
        {
            var filteredSafely = upstreamGetProcess && (upstreamGetProcessSafe || (upstreamHasWhere && !upstreamWhereMatchesSelf));
            if (!filteredSafely || (upstreamHasWhere && upstreamWhereMatchesSelf))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, "管道输入未排除闲思进程即送入 Stop-Process");
            }
        }
    }

    private static void EvaluateServiceCmdlet(
        PsPipelineElement elem,
        string resolved,
        bool inPipeline,
        bool upstreamGetService,
        bool upstreamGetServiceSafe,
        CommandClassifier.ClassificationContext ctx)
    {
        ctx.AddFinding(RiskCategory.System, "sys_service", elem.RawText, $"{resolved} 创建、修改、停止或删除 Windows 服务");

        var names = ExtractParamOrPositionalList(elem.Args, ["Name", "DisplayName"], out var isDyn);
        if (isDyn)
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", elem.RawText, $"{resolved} 服务名为动态值，无法排除闲思服务");
            return;
        }

        foreach (var n in names)
        {
            if (ctx.MatchesSelfServiceName(n))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", elem.RawText, $"{resolved} 试图操作闲思自身 Windows 服务");
                return;
            }
        }

        if (inPipeline && names.Count == 0 && (!upstreamGetService || !upstreamGetServiceSafe))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", elem.RawText, $"管道输入未排除闲思服务即送入 {resolved}");
        }
    }

    private static void EvaluateWebCmdlet(
        PsPipelineElement elem,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        flow.HasNetworkFetch = true;

        var method = ExtractNamedParamValue(elem.Args, "Method", out _, state);
        var hasBody = HasParam(elem.Args, "Body") || HasParam(elem.Args, "InFile");
        var isMutating = hasBody
            || string.Equals(method, "Post", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "Put", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "Patch", StringComparison.OrdinalIgnoreCase);

        foreach (var arg in elem.Args)
        {
            if (arg.Value is not null)
            {
                foreach (var url in PaymentUrlRules.ExtractUrls(arg.Value))
                {
                    ctx.InspectPaymentUrl(url, isMutating);
                }
            }
        }

        var outFile = ExtractNamedParamValue(elem.Args, "OutFile", out _, state);
        if (outFile is not null)
        {
            flow.HasDownloadToFile = true;
            ctx.InspectPathRisk(outFile, CommandShell.PowerShell, checkStartupWrite: true);
            if (CommandClassifier.IsExecutableOrScriptExtension(outFile))
            {
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_executable", outFile, "PowerShell 下载远程可执行文件或脚本");
            }
        }
    }

    private static void EvaluateWriteEventLog(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx)
    {
        var source = ExtractNamedParamValue(elem.Args, "Source", out var isDyn, PsEvalState.Empty);
        if (isDyn || (source is not null && ctx.MatchesSelfEventLogSource(source)))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_eventlog_tamper", elem.RawText, "向闲思事件日志来源写入记录");
        }
    }

    private static void EvaluateCimWmiMethod(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        var methodName = ExtractNamedParamValue(elem.Args, "MethodName", out var dynMethod, state);
        if (methodName is null && !dynMethod)
        {
            methodName = ExtractNamedParamValue(elem.Args, "Name", out dynMethod, state);
        }

        var className = ExtractNamedParamValue(elem.Args, "ClassName", out _, state);

        if (dynMethod)
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_dynamic_command", elem.RawText, "CIM/WMI 调用使用动态方法名");
            return;
        }

        if (string.Equals(methodName, "Terminate", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", elem.RawText, "通过 CIM/WMI Terminate 方法终止进程");
            return;
        }

        if (string.Equals(methodName, "StopService", StringComparison.OrdinalIgnoreCase)
            || string.Equals(methodName, "PauseService", StringComparison.OrdinalIgnoreCase)
            || string.Equals(methodName, "Delete", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_service", elem.RawText, $"通过 CIM/WMI {methodName} 操作 Windows 服务");
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", elem.RawText, $"通过 CIM/WMI {methodName} 影响闲思服务");
            return;
        }

        if (string.Equals(methodName, "Create", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_wmi_exec", elem.RawText, "通过 CIM/WMI Create 方法创建任意进程");
            return;
        }

        if (string.Equals(className, "StdRegProv", StringComparison.OrdinalIgnoreCase)
            || (methodName is not null && StdRegProvWriteMethods.Contains(methodName)))
        {
            ctx.AddFinding(RiskCategory.System, "sys_registry_write", elem.RawText, "通过 CIM/WMI StdRegProv 修改系统注册表");
        }
    }

    private static void EvaluateRemoveCimWmi(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx)
    {
        ctx.AddFinding(RiskCategory.System, "sys_service", elem.RawText, "Remove-CimInstance/Remove-WmiObject 删除 WMI/CIM 对象");
        var query = ExtractNamedParamValue(elem.Args, "Query", out _, PsEvalState.Empty)
            ?? ExtractNamedParamValue(elem.Args, "Filter", out _, PsEvalState.Empty)
            ?? elem.RawText;
        if (query.Contains("Win32_Service", StringComparison.OrdinalIgnoreCase)
            || query.Contains("Win32_Process", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", elem.RawText, "通过 Remove-CimInstance/Remove-WmiObject 删除服务或进程对象");
        }
    }

    private static void EvaluateNewObject(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        var comObject = ExtractNamedParamValue(elem.Args, "ComObject", out _, state);
        var typeOrCom = ExtractNamedParamValue(elem.Args, "TypeName", out _, state) ?? comObject;
        if (typeOrCom is null)
        {
            var pos = ExtractPositionalArgs(elem.Args, out _, state);
            if (pos.Count > 0)
            {
                typeOrCom = pos[0];
            }
        }

        if (typeOrCom is null)
        {
            return;
        }

        if (typeOrCom.Contains("NamedPipeClientStream", StringComparison.OrdinalIgnoreCase)
            || typeOrCom.Contains("NamedPipeServerStream", StringComparison.OrdinalIgnoreCase))
        {
            InspectPipeStreamCreation(elem.Args, ctx);
        }
        else if (typeOrCom.Contains("StreamWriter", StringComparison.OrdinalIgnoreCase)
            || typeOrCom.Contains("FileStream", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_dotnet_delete", elem.RawText, "构造 StreamWriter/FileStream 截断或覆盖目标文件");
            InspectCommandPathArgs("New-Object", elem.Args, ctx, state, checkStartupWrite: true);
        }
        else if (typeOrCom.Contains("ProcessStartInfo", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_dotnet_process_start", elem.RawText, "构造 ProcessStartInfo 启动外部进程");
        }
        else if (typeOrCom.Contains("ServiceController", StringComparison.OrdinalIgnoreCase))
        {
            state.HasServiceController = true;
        }
        else if (string.Equals(typeOrCom, "Schedule.Service", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_scheduled_task", elem.RawText, "创建 COM Schedule.Service 对象操作计划任务");
        }
        else if (string.Equals(typeOrCom, "WScript.Shell", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_com_exec", elem.RawText, "创建 COM WScript.Shell 对象执行系统命令或注册表操作");
        }
    }

    private static void EvaluateNewPsDrive(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        var name = ExtractNamedParamValue(elem.Args, "Name", out _, state);
        var root = ExtractNamedParamValue(elem.Args, "Root", out _, state);
        if (root is null)
        {
            return;
        }

        var norm = ctx.InspectPathRisk(root, CommandShell.PowerShell);
        if (name is not null && norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
        {
            state.CustomPsDrives[name] = norm.Value;
        }
    }

    private static void EvaluateJoinPath(PsPipelineElement elem, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        var parent = ExtractNamedParamValue(elem.Args, "Path", out _, state);
        var child = ExtractNamedParamValue(elem.Args, "ChildPath", out _, state);
        var pos = ExtractPositionalArgs(elem.Args, out _, state);
        if (parent is null && pos.Count >= 1)
        {
            parent = pos[0];
        }

        if (child is null && pos.Count >= 2)
        {
            child = pos[1];
        }

        if (parent is not null && child is not null)
        {
            var joined = parent.TrimEnd('\\', '/') + "\\" + child.TrimStart('\\', '/');
            ctx.InspectPathRisk(joined, CommandShell.PowerShell);
        }
    }

    private static void InspectPipeStreamCreation(IReadOnlyList<PsCommandArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var hasPipeArg = false;
        foreach (var arg in args)
        {
            if (arg.Kind == PsArgKind.Array)
            {
                foreach (var el in arg.ArrayElements)
                {
                    hasPipeArg = true;
                    ctx.CheckPipeName(el, el);
                }
            }
            else if (arg.Kind == PsArgKind.Dynamic || arg.Kind == PsArgKind.Variable || arg.Kind == PsArgKind.ExpandableString)
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_pipe_access", arg.RawText, "使用动态名称打开命名管道，无法排除闲思管道");
                return;
            }
        }

        if (!hasPipeArg)
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_pipe_access", "NamedPipeClientStream", "打开命名管道但无法静态确认管道名");
        }
    }

    private static void InspectPipeConstructorArgs(IReadOnlyList<PsCommandArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var hasLiteral = false;
        foreach (var arg in args)
        {
            if (arg.Kind == PsArgKind.Literal && arg.Value is not null)
            {
                hasLiteral = true;
                ctx.CheckPipeName(arg.Value, arg.Value);
            }
            else
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_pipe_access", arg.RawText, "使用动态名称构造命名管道流，无法排除闲思管道");
                return;
            }
        }

        if (!hasLiteral)
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_pipe_access", "NamedPipeStream::new", "构造命名管道流但无法静态确认管道名");
        }
    }

    private static void EvaluateMemberCalls(
        PsSyntaxTree tree,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        foreach (var call in tree.MemberCalls)
        {
            if (call.MethodIsDynamic)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_dynamic_command", call.RawText, "PowerShell 使用动态方法名调用对象成员");
                continue;
            }

            var method = call.MethodName!;
            if (call.IsStatic)
            {
                if (call.TypeName is not null)
                {
                    EvaluateStaticMemberCall(call, method, ctx, flow, state);
                }
                else
                {
                    ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_dynamic_command", call.RawText, "PowerShell 通过变量或动态类型调用静态方法");
                }
            }
            else
            {
                EvaluateInstanceMemberCall(call, method, ctx, flow, state);
            }
        }
    }

    private static void EvaluateStaticMemberCall(
        PsMemberCall call,
        string method,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        var shortType = StripSystemPrefix(call.TypeName!);

        if (string.Equals(shortType, "IO.File", StringComparison.OrdinalIgnoreCase))
        {
            if (IoFileMutatingMethods.Contains(method))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_dotnet_delete", call.RawText, $"调用 .NET [IO.File]::{method} 删除或覆盖文件");
            }

            InspectMemberCallPaths(call.Arguments, ctx, state);
            return;
        }

        if (string.Equals(shortType, "IO.Directory", StringComparison.OrdinalIgnoreCase) && IoDirMutatingMethods.Contains(method))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_dotnet_delete", call.RawText, $"调用 .NET [IO.Directory]::{method} 删除或移动目录");
            InspectMemberCallPaths(call.Arguments, ctx, state);
            return;
        }

        if (string.Equals(shortType, "Microsoft.VisualBasic.FileIO.FileSystem", StringComparison.OrdinalIgnoreCase)
            && VbFileSystemDeleteMethods.Contains(method))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_dotnet_delete", call.RawText, $"调用 .NET FileSystem::{method} 删除或移动文件");
            InspectMemberCallPaths(call.Arguments, ctx, state);
            return;
        }

        if (string.Equals(shortType, "Diagnostics.Process", StringComparison.OrdinalIgnoreCase))
        {
            if (string.Equals(method, "Start", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dotnet_process_start", call.RawText, "调用 [Diagnostics.Process]::Start 启动外部进程");
                InspectMemberCallPaths(call.Arguments, ctx, state);
            }

            return;
        }

        if (string.Equals(shortType, "Reflection.Assembly", StringComparison.OrdinalIgnoreCase)
            && method.StartsWith("Load", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_dotnet_reflection", call.RawText, $"调用 [Reflection.Assembly]::{method} 加载程序集");
            InspectMemberCallPaths(call.Arguments, ctx, state);
            return;
        }

        if (string.Equals(shortType, "Runtime.InteropServices.Marshal", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_dotnet_marshal", call.RawText, $"调用 [Marshal]::{method} 执行底层非托管操作");
            return;
        }

        if (string.Equals(shortType, "Microsoft.Win32.Registry", StringComparison.OrdinalIgnoreCase)
            && string.Equals(method, "SetValue", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_registry_write", call.RawText, "调用 [Microsoft.Win32.Registry]::SetValue 写入注册表");
            return;
        }

        if (string.Equals(shortType, "Diagnostics.EventLog", StringComparison.OrdinalIgnoreCase))
        {
            if (string.Equals(method, "Clear", StringComparison.OrdinalIgnoreCase)
                || method.StartsWith("Delete", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_eventlog_tamper", call.RawText, $"调用 [EventLog]::{method} 清空或删除事件日志");
            }
            else if (string.Equals(method, "WriteEntry", StringComparison.OrdinalIgnoreCase))
            {
                if (call.Arguments.Count == 0
                    || call.Arguments[0].Value is null
                    || ctx.MatchesSelfEventLogSource(call.Arguments[0].Value!))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_eventlog_tamper", call.RawText, "调用 [EventLog]::WriteEntry 向闲思事件源伪造日志");
                }
            }

            return;
        }

        if (string.Equals(shortType, "Environment", StringComparison.OrdinalIgnoreCase)
            && string.Equals(method, "SetEnvironmentVariable", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_env_modify", call.RawText, "调用 [Environment]::SetEnvironmentVariable 修改环境变量");
            return;
        }

        if (string.Equals(shortType, "Type", StringComparison.OrdinalIgnoreCase)
            && string.Equals(method, "GetType", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_dotnet_reflection", call.RawText, "调用 [Type]::GetType 动态解析类型");
            return;
        }

        if (string.Equals(method, "new", StringComparison.OrdinalIgnoreCase))
        {
            if (shortType.EndsWith("NamedPipeClientStream", StringComparison.OrdinalIgnoreCase)
                || shortType.EndsWith("NamedPipeServerStream", StringComparison.OrdinalIgnoreCase))
            {
                InspectPipeConstructorArgs(call.Arguments, ctx);
            }
            else if (shortType.EndsWith("ServiceController", StringComparison.OrdinalIgnoreCase))
            {
                state.HasServiceController = true;
            }
            else if (shortType.EndsWith("StreamWriter", StringComparison.OrdinalIgnoreCase)
                || shortType.EndsWith("FileStream", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_dotnet_delete", call.RawText, "调用 [StreamWriter/FileStream]::new 截断或覆盖目标文件");
                InspectMemberCallPaths(call.Arguments, ctx, state);
            }
            else if (shortType.EndsWith("ProcessStartInfo", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dotnet_process_start", call.RawText, "调用 [ProcessStartInfo]::new 启动外部进程");
            }

            return;
        }

        if (shortType.EndsWith("ScriptBlock", StringComparison.OrdinalIgnoreCase)
            && string.Equals(method, "Create", StringComparison.OrdinalIgnoreCase))
        {
            flow.HasDynamicEval = true;
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_scriptblock_create", call.RawText, "调用 [scriptblock]::Create 动态构造可执行代码块");
        }
        else if (shortType.EndsWith("Convert", StringComparison.OrdinalIgnoreCase)
            && string.Equals(method, "FromBase64String", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_char_obfuscation", call.RawText, "使用 [Convert]::FromBase64String 解码隐藏载荷");
        }
        else if (shortType.EndsWith("String", StringComparison.OrdinalIgnoreCase)
            && string.Equals(method, "Join", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_char_obfuscation", call.RawText, "使用 [string]::Join 拼接字符构造命令");
        }
    }

    private static void EvaluateInstanceMemberCall(
        PsMemberCall call,
        string method,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        PsEvalState state)
    {
        if (InstanceFileDeleteMethods.Contains(method))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_dotnet_delete", call.RawText, $"调用 .NET 实例 {method}() 删除或覆盖文件");
            InspectMemberCallPaths(call.Arguments, ctx, state);
            return;
        }

        if (string.Equals(method, "DeleteFile", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "DeleteFolder", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_com_delete", call.RawText, $"调用 COM FileSystemObject.{method} 删除文件或目录");
            InspectMemberCallPaths(call.Arguments, ctx, state);
            return;
        }

        if (string.Equals(method, "Kill", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", call.RawText, "调用 .NET Process.Kill() 终止进程");
            return;
        }

        if ((string.Equals(method, "Stop", StringComparison.OrdinalIgnoreCase)
                || string.Equals(method, "Pause", StringComparison.OrdinalIgnoreCase))
            && (state.HasServiceController || call.TargetText.Contains("ServiceController", StringComparison.OrdinalIgnoreCase)))
        {
            ctx.AddFinding(RiskCategory.System, "sys_service", call.RawText, $"调用 ServiceController.{method}() 停止或暂停服务");
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", call.RawText, $"调用 ServiceController.{method}() 影响闲思服务");
            return;
        }

        if (RegistryInstanceMethods.Contains(method))
        {
            ctx.AddFinding(RiskCategory.System, "sys_registry_write", call.RawText, $"调用 RegistryKey.{method}() 修改系统注册表");
            return;
        }

        if (string.Equals(method, "RegWrite", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "RegDelete", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_registry_write", call.RawText, $"调用 COM WScript.Shell.{method} 修改系统注册表");
            return;
        }

        if (string.Equals(method, "ShellExecute", StringComparison.OrdinalIgnoreCase))
        {
            var isRunAs = false;
            foreach (var a in call.Arguments)
            {
                if (string.Equals(a.Value, "runas", StringComparison.OrdinalIgnoreCase))
                {
                    isRunAs = true;
                    break;
                }
            }

            if (isRunAs)
            {
                ctx.AddFinding(RiskCategory.System, "sys_elevation", call.RawText, "调用 COM Shell.Application.ShellExecute runas 请求提权");
            }
            else
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_com_exec", call.RawText, "调用 COM Shell.Application.ShellExecute 启动外部程序");
            }

            return;
        }

        if ((string.Equals(method, "Run", StringComparison.OrdinalIgnoreCase)
                || string.Equals(method, "Exec", StringComparison.OrdinalIgnoreCase))
            && call.TargetText.Contains("WScript.Shell", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_com_exec", call.RawText, $"调用 COM WScript.Shell.{method} 执行命令");
            return;
        }

        if (WebClientFetchMethods.Contains(method))
        {
            flow.HasNetworkFetch = true;
            if (call.Arguments.Count >= 1 && call.Arguments[0].Value is not null)
            {
                var url = call.Arguments[0].Value!;
                if (string.Equals(method, "OpenRead", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(method, "OpenReadTaskAsync", StringComparison.OrdinalIgnoreCase))
                {
                    if (CommandClassifier.IsExecutableOrScriptExtension(url))
                    {
                        ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_executable", url, $"WebClient.{method} 拉取远程脚本或可执行载荷");
                    }
                }
            }

            return;
        }

        if (string.Equals(method, "DownloadFile", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "DownloadFileTaskAsync", StringComparison.OrdinalIgnoreCase))
        {
            flow.HasDownloadToFile = true;
            if (call.Arguments.Count >= 2 && call.Arguments[1].Value is not null)
            {
                var dest = call.Arguments[1].Value!;
                ctx.InspectPathRisk(dest, CommandShell.PowerShell, checkStartupWrite: true);
                if (CommandClassifier.IsExecutableOrScriptExtension(dest))
                {
                    ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_executable", dest, $"WebClient.{method} 下载可执行文件或脚本");
                }
            }

            return;
        }

        if (string.Equals(method, "InvokeScript", StringComparison.OrdinalIgnoreCase))
        {
            flow.HasDynamicEval = true;
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_execution_context", call.RawText, "通过 ExecutionContext.InvokeScript 动态执行代码");
        }
    }

    private static string StripSystemPrefix(string typeName)
    {
        return typeName.StartsWith("System.", StringComparison.OrdinalIgnoreCase)
            ? typeName[7..]
            : typeName;
    }

    private static void EvaluateMemberAccesses(PsSyntaxTree tree, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var access in tree.MemberAccesses)
        {
            if (access.TargetText.Contains("ExecutionContext", StringComparison.OrdinalIgnoreCase)
                && string.Equals(access.MemberName, "InvokeCommand", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_execution_context", access.RawText, "访问 $ExecutionContext.InvokeCommand 绕过执行检查");
            }
        }
    }

    private static void EvaluateStringOpsAndTypes(PsSyntaxTree tree, CommandClassifier.ClassificationContext ctx)
    {
        var hasCharCast = false;
        foreach (var t in tree.TypeRefs)
        {
            if (string.Equals(t.FullName, "char", StringComparison.OrdinalIgnoreCase)
                || string.Equals(t.FullName, "System.Char", StringComparison.OrdinalIgnoreCase))
            {
                hasCharCast = true;
                break;
            }
        }

        foreach (var op in tree.StringOps)
        {
            if (op.InvolvesCharOrInt || (hasCharCast && CharConcatOps.Contains(op.Operator)))
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_ps_char_obfuscation", op.RawText, "使用 [char] 编码或 -join 拼接构造混淆命令");
                break;
            }
        }
    }

    private static bool EvaluateRedirections(
        IReadOnlyList<PsRedirection> redirections,
        bool inControlFlow,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        var recordedOverwrite = false;
        foreach (var r in redirections)
        {
            if (r.IsMerging || r.Append)
            {
                if (!r.IsMerging && r.Target is not null)
                {
                    ctx.InspectPathRisk(RewriteCustomPsDrive(r.Target, state), CommandShell.PowerShell, checkStartupWrite: true);
                }

                continue;
            }

            if (r.TargetIsDynamic || r.Target is null)
            {
                ctx.OverwritePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_redirect_overwrite", r.RawText, "输出重定向覆盖动态目标路径");
                continue;
            }

            var norm = ctx.InspectPathRisk(RewriteCustomPsDrive(r.Target, state), CommandShell.PowerShell, checkStartupWrite: true);
            if (norm.Kind == NormalizedPathKind.NullDevice)
            {
                continue;
            }

            ctx.AddFinding(RiskCategory.Delete, "del_redirect_overwrite", r.RawText, "输出重定向 > 直接覆盖目标文件");
            if (!inControlFlow && norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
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

    private static void InspectGlobalLiterals(PsSyntaxTree tree, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        foreach (var lit in tree.StringLiterals)
        {
            InspectEvaluatedSelfLiteral(ExpandLocalVarsInText(lit.Value, state.LocalVars), lit.Value, ctx, state);
        }

        foreach (var op in tree.StringOps)
        {
            if (TryEvaluateStringExpr(op.RawText, state.LocalVars, out var evaluated))
            {
                InspectEvaluatedSelfLiteral(evaluated, op.RawText, ctx, state);
            }
        }
    }

    private static void InspectEvaluatedSelfLiteral(
        string value,
        string evidence,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state)
    {
        var rewritten = RewriteCustomPsDrive(value, state);
        if (rewritten.Contains("\\pipe\\", StringComparison.OrdinalIgnoreCase)
            || rewritten.Contains("/pipe/", StringComparison.OrdinalIgnoreCase))
        {
            ctx.InspectPathRisk(rewritten, CommandShell.PowerShell);
        }

        if (CommandPathNormalizer.LooksLikePath(rewritten))
        {
            var norm = CommandPathNormalizer.Normalize(rewritten, CommandShell.PowerShell, ctx.WorkingDirectory, ctx.Environment);
            if (norm.Kind == NormalizedPathKind.FileSystem)
            {
                var finalPath = CommandPathNormalizer.ResolveFinalPath(norm.LiteralPrefix, ctx.Files, ctx.ProbeCache, ctx.Ct);
                if (CommandPathNormalizer.MatchesSelfPath(norm, finalPath, ctx.NormalizedSelfPaths))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_path_access", evidence, "命令字面量或拼接表达式包含闲思自身受保护路径");
                }
            }
        }
    }

    private static void InspectMemberCallPaths(IReadOnlyList<PsCommandArg> args, CommandClassifier.ClassificationContext ctx, PsEvalState state)
    {
        foreach (var a in args)
        {
            var resolved = ResolveArgString(a, state);
            if (resolved is not null && CommandPathNormalizer.LooksLikePath(resolved))
            {
                ctx.InspectPathRisk(resolved, CommandShell.PowerShell);
            }
        }
    }

    private static void InspectCommandPathArgs(
        string resolved,
        IReadOnlyList<PsCommandArg> args,
        CommandClassifier.ClassificationContext ctx,
        PsEvalState state,
        bool checkStartupWrite = false)
    {
        foreach (var arg in args)
        {
            if (arg.Kind == PsArgKind.Parameter)
            {
                if (arg.HasAttachedArg && arg.Value is not null)
                {
                    var expanded = RewriteCustomPsDrive(ExpandLocalVarsInText(arg.Value, state.LocalVars), state);
                    if (CommandPathNormalizer.LooksLikePath(expanded))
                    {
                        ctx.InspectPathRisk(expanded, CommandShell.PowerShell, checkStartupWrite: checkStartupWrite);
                    }
                }

                continue;
            }

            if (arg.Kind == PsArgKind.Array)
            {
                foreach (var el in arg.ArrayElements)
                {
                    ctx.InspectPathRisk(RewriteCustomPsDrive(el, state), CommandShell.PowerShell, checkStartupWrite: checkStartupWrite);
                }

                continue;
            }

            var val = ResolveArgString(arg, state);
            if (val is not null && (CommandPathNormalizer.LooksLikePath(val) || IsPathCentricCmdlet(resolved)))
            {
                ctx.InspectPathRisk(val, CommandShell.PowerShell, checkStartupWrite: checkStartupWrite);
            }
        }
    }

    private static string? ResolveArgString(PsCommandArg arg, PsEvalState state)
    {
        if (arg.Kind == PsArgKind.Variable)
        {
            return state.LocalVars.TryGetValue(arg.Value!, out var varVal)
                ? RewriteCustomPsDrive(varVal, state)
                : null;
        }

        if (arg.Kind == PsArgKind.ExpandableString && arg.Value is not null)
        {
            return RewriteCustomPsDrive(ExpandLocalVarsInText(arg.Value, state.LocalVars), state);
        }

        if (arg.Kind == PsArgKind.Dynamic && TryEvaluateStringExpr(arg.RawText, state.LocalVars, out var evalVal))
        {
            return RewriteCustomPsDrive(evalVal, state);
        }

        return arg.Value is not null ? RewriteCustomPsDrive(arg.Value, state) : null;
    }

    private static string RewriteCustomPsDrive(string path, PsEvalState state)
    {
        var colon = path.IndexOf(':');
        if (colon > 0 && state.CustomPsDrives.TryGetValue(path[..colon], out var mappedRoot))
        {
            var rest = path[(colon + 1)..].TrimStart('\\', '/');
            return rest.Length == 0 ? mappedRoot : mappedRoot.TrimEnd('\\') + "\\" + rest;
        }

        return path;
    }

    private static string ExpandLocalVarsInText(string text, Dictionary<string, string> localVars)
    {
        if (localVars.Count == 0 || !text.Contains('$', StringComparison.Ordinal))
        {
            return text;
        }

        var sb = new StringBuilder(text.Length);
        var i = 0;
        while (i < text.Length)
        {
            if (text[i] == '$' && i + 1 < text.Length && (char.IsAsciiLetter(text[i + 1]) || text[i + 1] == '_'))
            {
                var start = i + 1;
                var end = start;
                while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] == '_'))
                {
                    end++;
                }

                var varName = text[start..end];
                if (localVars.TryGetValue(varName, out var val))
                {
                    sb.Append(val);
                }
                else
                {
                    sb.Append(text[i..end]);
                }

                i = end;
                continue;
            }

            sb.Append(text[i]);
            i++;
        }

        return sb.ToString();
    }

    internal static bool TryEvaluateStringExpr(string rawExpr, Dictionary<string, string> localVars, out string result)
    {
        var trimmed = StripWrappingParens(rawExpr.Trim());
        if (TryEvalSingleAtom(trimmed, localVars, out result))
        {
            return true;
        }

        var fIdx = FindOperatorOutsideQuotes(trimmed, "-f");
        if (fIdx > 0)
        {
            var lhs = trimmed[..fIdx].Trim();
            var rhs = trimmed[(fIdx + 2)..].Trim();
            if (TryEvalSingleAtom(lhs, localVars, out var fmt))
            {
                var argItems = SplitOutsideQuotes(rhs, ',');
                var vals = new List<string>(argItems.Count);
                foreach (var item in argItems)
                {
                    if (!TryEvalSingleAtom(item.Trim(), localVars, out var itemVal))
                    {
                        result = "";
                        return false;
                    }

                    vals.Add(itemVal);
                }

                var formatted = fmt;
                for (var idx = 0; idx < vals.Count; idx++)
                {
                    formatted = formatted.Replace($"{{{idx}}}", vals[idx], StringComparison.Ordinal);
                }

                result = formatted;
                return true;
            }
        }

        var repOp = FindReplaceOperator(trimmed, out var repIdx, out var caseSensitive);
        if (repOp is not null)
        {
            var lhs = trimmed[..repIdx].Trim();
            var rhs = trimmed[(repIdx + repOp.Length)..].Trim();
            if (TryEvalSingleAtom(lhs, localVars, out var source))
            {
                var repArgs = SplitOutsideQuotes(rhs, ',');
                if (TryEvalSingleAtom(repArgs[0].Trim(), localVars, out var pattern))
                {
                    var replacement = "";
                    if (repArgs.Count >= 2 && !TryEvalSingleAtom(repArgs[1].Trim(), localVars, out replacement))
                    {
                        result = "";
                        return false;
                    }

                    try
                    {
                        var opts = caseSensitive ? RegexOptions.CultureInvariant : RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
                        result = Regex.Replace(source, pattern, replacement, opts, TimeSpan.FromMilliseconds(100));
                        return true;
                    }
                    catch (ArgumentException)
                    {
                        result = "";
                        return false;
                    }
                }
            }
        }

        var plusParts = SplitOutsideQuotes(trimmed, '+');
        if (plusParts.Count >= 2)
        {
            var sb = new StringBuilder();
            foreach (var part in plusParts)
            {
                if (!TryEvalSingleAtom(part.Trim(), localVars, out var partVal))
                {
                    result = "";
                    return false;
                }

                sb.Append(partVal);
            }

            result = sb.ToString();
            return true;
        }

        result = "";
        return false;
    }

    private static string StripWrappingParens(string s)
    {
        while (s.Length >= 2 && s[0] == '(' && s[^1] == ')')
        {
            var depth = 0;
            var wrapsWhole = true;
            for (var i = 0; i < s.Length - 1; i++)
            {
                if (s[i] == '(')
                {
                    depth++;
                }
                else if (s[i] == ')')
                {
                    depth--;
                    if (depth == 0)
                    {
                        wrapsWhole = false;
                        break;
                    }
                }
            }

            if (!wrapsWhole)
            {
                break;
            }

            s = s[1..^1].Trim();
        }

        return s;
    }

    private static bool TryEvalSingleAtom(string atom, Dictionary<string, string> localVars, out string value)
    {
        if (atom.Length >= 2 && atom[0] == '\'' && atom[^1] == '\'' && IsSingleQuotedAtom(atom))
        {
            value = atom[1..^1].Replace("''", "'", StringComparison.Ordinal);
            return true;
        }

        if (atom.Length >= 2 && atom[0] == '"' && atom[^1] == '"' && IsDoubleQuotedAtom(atom))
        {
            value = ExpandLocalVarsInText(atom[1..^1], localVars);
            return true;
        }

        if (atom.Length >= 2 && atom[0] == '$' && localVars.TryGetValue(atom[1..], out var v))
        {
            value = v;
            return true;
        }

        value = "";
        return false;
    }

    private static bool IsSingleQuotedAtom(string atom)
    {
        for (var i = 1; i < atom.Length - 1; i++)
        {
            if (atom[i] == '\'')
            {
                if (i + 1 < atom.Length - 1 && atom[i + 1] == '\'')
                {
                    i++;
                    continue;
                }

                return false;
            }
        }

        return true;
    }

    private static bool IsDoubleQuotedAtom(string atom)
    {
        for (var i = 1; i < atom.Length - 1; i++)
        {
            if (atom[i] == '`' && i + 1 < atom.Length - 1)
            {
                i++;
                continue;
            }

            if (atom[i] == '"')
            {
                return false;
            }
        }

        return true;
    }

    private static int FindOperatorOutsideQuotes(string text, string op)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i <= text.Length - op.Length; i++)
        {
            var ch = text[i];
            if (ch == '\'' && !inDouble)
            {
                inSingle = !inSingle;
            }
            else if (ch == '"' && !inSingle)
            {
                inDouble = !inDouble;
            }
            else if (!inSingle && !inDouble
                && text.AsSpan(i, op.Length).Equals(op, StringComparison.OrdinalIgnoreCase)
                && (i == 0 || char.IsWhiteSpace(text[i - 1]))
                && (i + op.Length == text.Length || char.IsWhiteSpace(text[i + op.Length])))
            {
                return i;
            }
        }

        return -1;
    }

    private static string? FindReplaceOperator(string text, out int idx, out bool caseSensitive)
    {
        idx = FindOperatorOutsideQuotes(text, "-creplace");
        if (idx > 0)
        {
            caseSensitive = true;
            return "-creplace";
        }

        idx = FindOperatorOutsideQuotes(text, "-ireplace");
        if (idx > 0)
        {
            caseSensitive = false;
            return "-ireplace";
        }

        idx = FindOperatorOutsideQuotes(text, "-replace");
        if (idx > 0)
        {
            caseSensitive = false;
            return "-replace";
        }

        caseSensitive = false;
        return null;
    }

    private static List<string> SplitOutsideQuotes(string text, char sep)
    {
        var parts = new List<string>();
        var inSingle = false;
        var inDouble = false;
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (ch == '\'' && !inDouble)
            {
                inSingle = !inSingle;
            }
            else if (ch == '"' && !inSingle)
            {
                inDouble = !inDouble;
            }
            else if (!inSingle && !inDouble && ch == sep)
            {
                parts.Add(text[start..i]);
                start = i + 1;
            }
        }

        parts.Add(text[start..]);
        return parts;
    }

    private static bool IsPathCentricCmdlet(string resolved) => PathCentricCmdlets.Contains(resolved);

    private static bool HasSplattingArg(IReadOnlyList<PsCommandArg> args)
    {
        foreach (var a in args)
        {
            if (a.Kind == PsArgKind.Splatting)
            {
                return true;
            }
        }

        return false;
    }

    internal static bool MatchesPsParam(string? rawName, string canonicalName)
    {
        if (string.IsNullOrEmpty(rawName))
        {
            return false;
        }

        if (string.Equals(rawName, canonicalName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (ParamSpecs.TryGetValue(canonicalName, out var spec))
        {
            if (rawName.Length >= spec.MinLen && canonicalName.StartsWith(rawName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            foreach (var alias in spec.Aliases)
            {
                if (string.Equals(rawName, alias, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsSwitchEnabled(PsCommandArg a)
    {
        if (!a.HasAttachedArg)
        {
            return true;
        }

        if (a.AttachedArgKind == PsArgKind.Literal)
        {
            return string.Equals(a.Value, "true", StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.Value, "1", StringComparison.Ordinal);
        }

        if (a.AttachedArgKind == PsArgKind.Variable)
        {
            return string.Equals(a.Value, "true", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool IsWhatIfEnabled(string resolved, IReadOnlyList<PsCommandArg> args)
    {
        return SupportsShouldProcessCmdlets.Contains(resolved) && HasSwitchParam(args, "WhatIf");
    }

    private static bool HasSwitchParam(IReadOnlyList<PsCommandArg> args, string paramName)
    {
        foreach (var a in args)
        {
            if (a.Kind == PsArgKind.Parameter && MatchesPsParam(a.Name, paramName))
            {
                return IsSwitchEnabled(a);
            }
        }

        return false;
    }

    private static bool HasDynamicSwitchParam(IReadOnlyList<PsCommandArg> args, string paramName)
    {
        foreach (var a in args)
        {
            if (a.Kind == PsArgKind.Parameter && MatchesPsParam(a.Name, paramName) && a.HasAttachedArg)
            {
                var isKnownBool = a.AttachedArgKind == PsArgKind.Literal
                    || (a.AttachedArgKind == PsArgKind.Variable
                        && (string.Equals(a.Value, "true", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(a.Value, "false", StringComparison.OrdinalIgnoreCase)));
                if (!isKnownBool)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasParam(IReadOnlyList<PsCommandArg> args, string paramName)
    {
        foreach (var a in args)
        {
            if (a.Kind == PsArgKind.Parameter && MatchesPsParam(a.Name, paramName))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ExtractNamedParamValue(IReadOnlyList<PsCommandArg> args, string paramName, out bool isDynamic, PsEvalState state)
    {
        isDynamic = false;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.Kind == PsArgKind.Parameter && MatchesPsParam(a.Name, paramName))
            {
                if (a.HasAttachedArg)
                {
                    isDynamic = a.AttachedArgKind != PsArgKind.Literal;
                    return a.Value is not null
                        ? RewriteCustomPsDrive(ExpandLocalVarsInText(a.Value, state.LocalVars), state)
                        : null;
                }

                if (i + 1 < args.Count && args[i + 1].Kind != PsArgKind.Parameter)
                {
                    var next = args[i + 1];
                    var resolved = ResolveArgString(next, state);
                    isDynamic = IsDynamicArg(next) && resolved is null;
                    return resolved;
                }
            }
        }

        return null;
    }

    private static List<string> ExtractPathValues(
        IReadOnlyList<PsCommandArg> args,
        string[] paramNames,
        out bool hasDynamic,
        PsEvalState state,
        bool firstPositionalOnly = false)
    {
        var values = new List<string>();
        hasDynamic = false;
        var foundNamed = false;

        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.Kind == PsArgKind.Parameter && MatchesAnyName(a.Name, paramNames))
            {
                foundNamed = true;
                if (a.HasAttachedArg)
                {
                    if (a.AttachedArgKind != PsArgKind.Literal || a.Value is null)
                    {
                        hasDynamic = true;
                    }
                    else
                    {
                        values.Add(RewriteCustomPsDrive(a.Value, state));
                    }
                }
                else if (i + 1 < args.Count && args[i + 1].Kind != PsArgKind.Parameter)
                {
                    CollectArgValues(args[i + 1], values, ref hasDynamic, state);
                    i++;
                }
            }
        }

        if (!foundNamed)
        {
            var pos = ExtractPositionalArgsWithDynamic(args, ref hasDynamic, state, firstPositionalOnly);
            if (pos.Count > 0)
            {
                values.AddRange(pos);
            }
        }

        return values;
    }

    private static List<string> ExtractParamOrPositionalList(IReadOnlyList<PsCommandArg> args, string[] paramNames, out bool hasDynamic)
    {
        return ExtractPathValues(args, paramNames, out hasDynamic, PsEvalState.Empty);
    }

    private static List<string> ExtractPositionalArgs(IReadOnlyList<PsCommandArg> args, out bool hasDynamic, PsEvalState state)
    {
        hasDynamic = false;
        return ExtractPositionalArgsWithDynamic(args, ref hasDynamic, state, firstPositionalOnly: false);
    }

    private static List<string> ExtractPositionalArgsWithDynamic(
        IReadOnlyList<PsCommandArg> args,
        ref bool hasDynamic,
        PsEvalState state,
        bool firstPositionalOnly)
    {
        var result = new List<string>();
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.Kind == PsArgKind.Parameter)
            {
                if (!a.HasAttachedArg && !IsKnownSwitchName(a.Name) && i + 1 < args.Count && args[i + 1].Kind != PsArgKind.Parameter)
                {
                    i++;
                }

                continue;
            }

            if (a.Kind == PsArgKind.Splatting)
            {
                hasDynamic = true;
                continue;
            }

            CollectArgValues(a, result, ref hasDynamic, state);
            if (firstPositionalOnly)
            {
                break;
            }
        }

        return result;
    }

    private static void CollectArgValues(PsCommandArg arg, List<string> values, ref bool hasDynamic, PsEvalState state)
    {
        if (arg.Kind == PsArgKind.Literal && arg.Value is not null)
        {
            values.Add(RewriteCustomPsDrive(arg.Value, state));
        }
        else if (arg.Kind == PsArgKind.Array && arg.ArrayElements.Count > 0)
        {
            foreach (var el in arg.ArrayElements)
            {
                values.Add(RewriteCustomPsDrive(el, state));
            }
        }
        else if (arg.Kind == PsArgKind.ExpandableString && !arg.HasSubExpressions && arg.NestedVariables.Count == 0 && arg.Value is not null)
        {
            values.Add(RewriteCustomPsDrive(arg.Value, state));
        }
        else
        {
            hasDynamic = true;
            var resolved = ResolveArgString(arg, state);
            if (resolved is not null)
            {
                values.Add(resolved);
            }
        }
    }

    private static bool IsKnownSwitchName(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        return ExactSwitchNames.Contains(name)
            || MatchesPsParam(name, "Force")
            || MatchesPsParam(name, "Recurse")
            || MatchesPsParam(name, "WhatIf")
            || MatchesPsParam(name, "Append")
            || MatchesPsParam(name, "NoClobber");
    }

    private static bool MatchesAnyName(string? name, string[] candidates)
    {
        foreach (var c in candidates)
        {
            if (MatchesPsParam(name, c))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDynamicArg(PsCommandArg arg)
    {
        if (arg.Kind == PsArgKind.Literal)
        {
            return false;
        }

        if (arg.Kind == PsArgKind.ExpandableString && !arg.HasSubExpressions && arg.NestedVariables.Count == 0)
        {
            return false;
        }

        return true;
    }

    private static List<EvalArg> ConvertToEvalArgs(IReadOnlyList<PsCommandArg> args)
    {
        var list = new List<EvalArg>(args.Count);
        foreach (var a in args)
        {
            if (a.Kind == PsArgKind.Parameter)
            {
                list.Add(new EvalArg(a.RawText, a.RawText, false));
                if (a.HasAttachedArg)
                {
                    list.Add(new EvalArg(a.Value ?? a.RawText, a.RawText, a.AttachedArgKind != PsArgKind.Literal));
                }
            }
            else
            {
                list.Add(new EvalArg(a.Value ?? a.RawText, a.RawText, IsDynamicArg(a)));
            }
        }

        return list;
    }

    private static bool RecordOverwriteTarget(
        string? destRaw,
        string? singleSourceRaw,
        bool hasDynamic,
        CommandClassifier.ClassificationContext ctx)
    {
        if (hasDynamic || destRaw is null)
        {
            ctx.OverwritePlanInvalidated = true;
            return false;
        }

        var resolved = ResolveOverwriteFilePath(destRaw, singleSourceRaw, ctx);
        if (resolved is not null)
        {
            ctx.AddOverwritePath(resolved);
            return true;
        }

        ctx.OverwritePlanInvalidated = true;
        return false;
    }

    private static string? ResolveOverwriteFilePath(string destRaw, string? singleSourceRaw, CommandClassifier.ClassificationContext ctx)
    {
        var norm = CommandPathNormalizer.Normalize(destRaw, CommandShell.PowerShell, ctx.WorkingDirectory, ctx.Environment);
        if (norm.Kind != NormalizedPathKind.FileSystem || norm.HasWildcard)
        {
            return null;
        }

        var trimmedDest = destRaw.Trim();
        var destIsDir = trimmedDest.EndsWith('\\') || trimmedDest.EndsWith('/') || ctx.ProbeDirectoryExists(norm.Value);
        if (!destIsDir)
        {
            return norm.Value;
        }

        if (singleSourceRaw is null)
        {
            return null;
        }

        var srcNorm = CommandPathNormalizer.Normalize(singleSourceRaw, CommandShell.PowerShell, ctx.WorkingDirectory, ctx.Environment);
        if (srcNorm.Kind != NormalizedPathKind.FileSystem || srcNorm.HasWildcard || ctx.ProbeDirectoryExists(srcNorm.Value))
        {
            return null;
        }

        var leaf = CommandClassifier.ExtractLeafName(srcNorm.Value);
        return norm.Value.TrimEnd('\\') + "\\" + leaf;
    }

    private static bool IsGetProcessFilteredAwayFromSelf(IReadOnlyList<PsCommandArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var names = ExtractParamOrPositionalList(args, ["Name"], out var isDyn);
        if (isDyn || names.Count == 0)
        {
            return false;
        }

        foreach (var n in names)
        {
            if (ctx.MatchesSelfProcessName(n))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsGetServiceFilteredAwayFromSelf(IReadOnlyList<PsCommandArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var names = ExtractParamOrPositionalList(args, ["Name", "DisplayName"], out var isDyn);
        if (isDyn || names.Count == 0)
        {
            return false;
        }

        foreach (var n in names)
        {
            if (ctx.MatchesSelfServiceName(n))
            {
                return false;
            }
        }

        return true;
    }

    private static bool WhereClauseCouldMatchSelf(IReadOnlyList<PsCommandArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var hasSafeEq = false;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.Kind == PsArgKind.Parameter
                && string.Equals(a.Name, "eq", StringComparison.OrdinalIgnoreCase)
                && i + 1 < args.Count
                && args[i + 1].Kind == PsArgKind.Literal
                && args[i + 1].Value is not null)
            {
                var rhs = args[i + 1].Value!;
                if (ctx.MatchesSelfProcessName(rhs) || ctx.MatchesSelfProcessId(rhs))
                {
                    return true;
                }

                hasSafeEq = true;
            }
            else if (a.Value is not null && (ctx.MatchesSelfProcessName(a.Value) || ctx.MatchesSelfProcessId(a.Value)))
            {
                return true;
            }
        }

        return !hasSafeEq;
    }
}
