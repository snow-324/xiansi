using System.Text.RegularExpressions;

namespace Xiansi.Guard.Policy.Commands;

internal sealed record EvalArg(string Value, string RawText, bool IsDynamic);

internal sealed class ScriptFlowState
{
    public bool HasNetworkFetch { get; set; }
    public bool HasDownloadToFile { get; set; }
    public bool HasDynamicEval { get; set; }
    public bool HasLocalExecution { get; set; }
}

internal static class CommonCommandRules
{
    private static readonly HashSet<string> TextOutputCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "echo", "printf", "write-output", "write-host",
    };

    private static readonly HashSet<string> RegMutatingSubcommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "add", "delete", "import", "copy", "restore", "load", "unload", "save",
    };

    private static readonly HashSet<string> ScMutatingSubcommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "create", "config", "delete", "stop", "pause", "continue", "failure", "failureflag", "sdset", "privs", "sidtype", "triggerinfo",
    };

    private static readonly HashSet<string> PkgMutatingSubcommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "install", "uninstall", "remove", "upgrade", "update", "import", "pin", "source",
    };

    private static readonly HashSet<string> SchtasksMutatingFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/create", "/change", "/delete", "/end",
    };

    private static readonly HashSet<string> CertutilRiskFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "-urlcache", "/urlcache", "-decode", "/decode", "-decodehex", "/decodehex",
    };

    private static readonly HashSet<string> CertreqRiskFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "-post", "/post", "-url", "/url", "-retrieve", "/retrieve",
    };

    private static readonly HashSet<string> BitsadminRiskFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/transfer", "/addfile", "/setnotifycmdline",
    };

    private static readonly HashSet<string> WevtutilRiskSubcommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "cl", "clear-log", "sl", "set-log",
    };

    private static readonly HashSet<string> CurlOutputFlags = new(StringComparer.Ordinal)
    {
        "-o", "-O", "--output", "--output-document",
    };

    private static readonly HashSet<string> MutatingHttpMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "POST", "PUT", "PATCH",
    };

    private static readonly HashSet<string> TaskkillImFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/im", "-im",
    };

    private static readonly HashSet<string> TaskkillPidFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/pid", "-pid",
    };

    private static readonly HashSet<string> TaskkillFiFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/fi", "-fi",
    };

    private static readonly HashSet<string> ForfilesCFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/c", "-c",
    };

    private static readonly HashSet<string> NetworkFetcherNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "curl", "wget", "fetch", "aria2c", "Invoke-WebRequest", "Invoke-RestMethod",
    };

    private static readonly HashSet<string> ExecutionEngineNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "iex", "invoke-expression", "sh", "bash", "zsh", "dash",
        "powershell", "pwsh", "cmd", "python", "python3", "py", "node", "nodejs",
    };

    private static readonly string[] IcaclsMutatingPrefixes =
    [
        "/grant", "/deny", "/remove", "/setowner", "/reset", "/inheritance", "/restore",
    ];

    private static readonly string[] GitExecConfigKeys =
    [
        "core.fsmonitor", "core.sshcommand", "core.pager", "core.editor", "core.hookspath",
        "credential.helper", "diff.external", "merge.tool",
    ];

    private static readonly Regex InlineDeleteHintRegex = new(
        @"\b(?:unlink|delete|remove|removeSync|rmSync|rmtree|rmdir|writeFile|writeFileSync|truncate)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex AwkSystemRegex = new(
        @"\bsystem\s*\(\s*(?:""([^""]*)""|'([^']*)')?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex AwkRedirectWriteRegex = new(
        @">\s*['""]|\bprint\b[^;}\r\n]*>",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static bool IsTextOutputCommand(string commandName)
    {
        return TextOutputCommands.Contains(commandName);
    }

    public static bool IsEncodedPowerShellFlag(string rawArg)
    {
        if (!TryStripFlagPrefix(rawArg, out var name))
        {
            return false;
        }

        var lower = name.ToLowerInvariant();
        if (lower == "e" || lower == "ec" || lower == "ea")
        {
            return true;
        }

        if (lower.StartsWith("en", StringComparison.Ordinal) && "encodedcommand".StartsWith(lower, StringComparison.Ordinal))
        {
            return true;
        }

        return lower.StartsWith("encodeda", StringComparison.Ordinal) && "encodedarguments".StartsWith(lower, StringComparison.Ordinal);
    }

    public static bool TryStripFlagPrefix(string raw, out string name)
    {
        if (raw.Length >= 2 && IsPowerShellDashOrSlash(raw[0]))
        {
            name = raw[1..];
            return true;
        }

        name = "";
        return false;
    }

    public static bool IsPowerShellDashOrSlash(char ch)
    {
        return ch == '-' || ch == '/' || ch == '\u2013' || ch == '\u2014' || ch == '\u2015';
    }

    /// <summary>
    /// 评估跨 shell 通用的外部命令规则。返回 true 表示该命令已被专门规则接管（不需要再做额外通配误判）。
    /// </summary>
    public static bool EvaluateExternalCommand(
        string rawCommandName,
        string leafNoExt,
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        string? hereDocBody = null)
    {
        var cmd = leafNoExt.ToLowerInvariant();

        if (cmd == "powershell" || cmd == "pwsh")
        {
            EvaluateNestedPowerShell(args, shell, depth, ctx, flow);
            return true;
        }

        if (cmd == "cmd")
        {
            EvaluateNestedCmd(args, shell, depth, ctx, flow);
            return true;
        }

        if (cmd == "wsl")
        {
            EvaluateWsl(args, shell, depth, ctx, flow, hereDocBody);
            return true;
        }

        if (cmd == "bash" || cmd == "sh" || cmd == "zsh" || cmd == "dash")
        {
            EvaluateNestedBash(args, shell, depth, ctx, flow, hereDocBody);
            return true;
        }

        if (cmd == "python" || cmd == "python3" || cmd == "py")
        {
            EvaluatePython(args, shell, depth, ctx, flow, hereDocBody);
            return true;
        }

        if (cmd == "node" || cmd == "nodejs")
        {
            EvaluateNode(args, shell, depth, ctx, flow, hereDocBody);
            return true;
        }

        if (cmd == "perl" || cmd == "ruby" || cmd == "php" || cmd == "lua" || cmd == "rscript" || cmd == "deno" || cmd == "bun")
        {
            EvaluateOtherInterpreter(cmd, args, shell, depth, ctx, flow, hereDocBody);
            return true;
        }

        if (cmd == "awk" || cmd == "gawk" || cmd == "mawk")
        {
            EvaluateAwk(args, shell, depth, ctx);
            return true;
        }

        if (cmd == "cscript" || cmd == "wscript")
        {
            EvaluateWsh(args, shell, depth, ctx, flow);
            return true;
        }

        if (cmd == "git")
        {
            EvaluateGit(args, depth, ctx);
            return true;
        }

        if (cmd == "tar")
        {
            EvaluateTar(args, shell, ctx);
            return true;
        }

        if (cmd == "rsync")
        {
            EvaluateRsync(args, shell, ctx);
            return true;
        }

        if (cmd == "reg")
        {
            EvaluateReg(args, ctx);
            return true;
        }

        if (cmd == "regedit")
        {
            ctx.AddFinding(RiskCategory.System, "sys_registry_write", rawCommandName, "调用 regedit 修改或导入系统注册表");
            return true;
        }

        if (cmd == "sc")
        {
            EvaluateScExe(args, ctx);
            return true;
        }

        if (cmd == "net")
        {
            EvaluateNet(args, ctx);
            return true;
        }

        if (cmd == "schtasks")
        {
            EvaluateSchtasks(args, ctx);
            return true;
        }

        if (cmd == "netsh")
        {
            EvaluateNetsh(args, ctx);
            return true;
        }

        if (cmd == "runas" || cmd == "sudo")
        {
            ctx.AddFinding(RiskCategory.System, "sys_elevation", rawCommandName, "请求管理员提权执行命令");
            return true;
        }

        if (cmd == "winget" || cmd == "choco" || cmd == "scoop")
        {
            EvaluatePackageManager(cmd, args, ctx);
            return true;
        }

        if (cmd == "msiexec")
        {
            ctx.AddFinding(RiskCategory.System, "sys_package_install", rawCommandName, "调用 msiexec 安装或卸载系统软件包");
            foreach (var arg in args)
            {
                if (PaymentUrlRules.ExtractUrls(arg.Value).Count > 0)
                {
                    ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_url_exec", arg.RawText, "msiexec 从远程 URL 下载并安装软件包");
                    break;
                }
            }

            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "certutil")
        {
            EvaluateCertutil(args, shell, ctx, flow);
            return true;
        }

        if (cmd == "certreq")
        {
            EvaluateCertreq(args, shell, ctx, flow);
            return true;
        }

        if (cmd == "bitsadmin")
        {
            EvaluateBitsadmin(args, shell, ctx, flow);
            return true;
        }

        if (cmd == "mshta" || cmd == "odbcconf")
        {
            ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_url_exec", rawCommandName, $"调用 {cmd} 加载并执行脚本、DLL 或远程载荷");
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "pcalua")
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_lolbin_proxy", rawCommandName, "使用 pcalua 代理启动外部命令");
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "regsvr32")
        {
            EvaluateRegsvr32(args, ctx);
            return true;
        }

        if (cmd == "rundll32")
        {
            EvaluateRundll32(args, ctx);
            return true;
        }

        if (cmd == "format" || cmd == "diskpart")
        {
            ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", rawCommandName, "执行磁盘格式化或分区破坏性操作");
            return true;
        }

        if (cmd == "vssadmin")
        {
            EvaluateVssadmin(args, ctx);
            return true;
        }

        if (cmd == "wbadmin")
        {
            EvaluateWbadmin(args, ctx);
            return true;
        }

        if (cmd == "diskshadow")
        {
            ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", rawCommandName, "diskshadow 可执行卷影副本删除脚本");
            ctx.AddFinding(RiskCategory.System, "sys_backup_or_boot", rawCommandName, "diskshadow 涉及系统卷影配置修改");
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "bcdedit")
        {
            EvaluateBcdedit(args, ctx);
            return true;
        }

        if (cmd == "fsutil")
        {
            EvaluateFsutil(args, shell, ctx);
            return true;
        }

        if (cmd == "takeown")
        {
            ctx.AddFinding(RiskCategory.System, "sys_fs_or_acl", rawCommandName, "takeown 夺取文件或目录所有权");
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "icacls")
        {
            EvaluateIcacls(args, shell, ctx);
            return true;
        }

        if (cmd == "shutdown")
        {
            ctx.AddFinding(RiskCategory.System, "sys_power_control", rawCommandName, "shutdown 执行系统关机、重启或注销");
            return true;
        }

        if (cmd == "setx")
        {
            ctx.AddFinding(RiskCategory.System, "sys_env_persist", rawCommandName, "setx 持久化修改系统或用户环境变量");
            return true;
        }

        if (cmd == "attrib")
        {
            EvaluateAttrib(args, shell, ctx);
            return true;
        }

        if (cmd == "mklink")
        {
            ctx.AddFinding(RiskCategory.System, "sys_fs_or_acl", rawCommandName, "mklink 创建符号链接或目录联接");
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "replace")
        {
            ctx.OverwritePlanInvalidated = true;
            ctx.AddFinding(RiskCategory.Delete, "del_force_copy_move", rawCommandName, "replace 直接替换覆盖目标目录中的已有文件");
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        if (cmd == "cipher")
        {
            EvaluateCipher(args, ctx);
            return true;
        }

        if (cmd == "robocopy")
        {
            EvaluateRobocopy(args, shell, ctx);
            return true;
        }

        if (cmd == "taskkill")
        {
            EvaluateTaskkill(args, ctx);
            return true;
        }

        if (cmd == "tskill" || cmd == "ntsd")
        {
            EvaluateTskillOrNtsd(cmd, args, ctx);
            return true;
        }

        if (cmd == "wmic")
        {
            EvaluateWmic(args, depth, ctx);
            return true;
        }

        if (cmd == "wevtutil")
        {
            EvaluateWevtutil(args, ctx);
            return true;
        }

        if (cmd == "eventcreate")
        {
            EvaluateEventcreate(args, ctx);
            return true;
        }

        if (cmd == "curl" || cmd == "wget" || cmd == "fetch" || cmd == "aria2c")
        {
            EvaluateNetworkDownloader(cmd, args, shell, ctx, flow);
            return true;
        }

        if (cmd == "forfiles")
        {
            EvaluateForfiles(args, shell, depth, ctx);
            return true;
        }

        // 直接执行本地可执行文件或脚本路径
        if (LooksLikeLocalExecPath(rawCommandName))
        {
            flow.HasLocalExecution = true;
            ctx.InspectLocalExecutionTarget(rawCommandName, shell, depth);
            CheckAllPathArgs(args, shell, ctx);
            return true;
        }

        return false;
    }

    public static void CheckAllPathArgs(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (CommandPathNormalizer.LooksLikePath(arg.Value))
            {
                ctx.InspectPathRisk(arg.Value, shell);
            }
        }
    }

    public static bool IsNetworkFetcherName(string leafNoExt) => NetworkFetcherNames.Contains(leafNoExt);

    public static bool IsExecutionEngineName(string leafNoExt) => ExecutionEngineNames.Contains(leafNoExt);

    private static bool LooksLikeLocalExecPath(string rawCommandName)
    {
        if (CommandClassifier.IsScriptExtension(rawCommandName))
        {
            return true;
        }

        if (CommandClassifier.LooksLikeInstallerExecutable(rawCommandName))
        {
            return true;
        }

        return rawCommandName.Contains('\\', StringComparison.Ordinal)
            || rawCommandName.Contains('/', StringComparison.Ordinal)
            || rawCommandName.StartsWith('.');
    }

    private static void EvaluateNestedPowerShell(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        var skipNext = false;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (IsEncodedPowerShellFlag(arg.RawText) || IsEncodedPowerShellFlag(arg.Value))
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_encoded_command", arg.RawText, "PowerShell 使用编码命令参数（-EncodedCommand/-e/-ec）");
                return;
            }

            if (skipNext)
            {
                skipNext = false;
                continue;
            }

            if (TryStripFlagPrefix(arg.Value, out var flagName) || TryStripFlagPrefix(arg.RawText, out flagName))
            {
                var lower = flagName.ToLowerInvariant();
                if (IsPrefixOf(lower, "file") && lower.Length >= 1)
                {
                    if (i + 1 < args.Count)
                    {
                        var fileArg = args[i + 1];
                        if (fileArg.IsDynamic)
                        {
                            ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", fileArg.RawText, "PowerShell -File 参数为动态表达式");
                        }
                        else
                        {
                            flow.HasLocalExecution = true;
                            ctx.InspectLocalExecutionTarget(fileArg.Value, shell, depth, "powershell");
                        }
                    }

                    return;
                }

                if (IsPrefixOf(lower, "command") && lower.Length >= 1)
                {
                    var payload = CollectRemainingLiteralArgs(args, i + 1, out var isDynamic);
                    if (isDynamic)
                    {
                        ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", arg.RawText, "嵌套 PowerShell -Command 参数不是字面量");
                    }
                    else if (payload.Length > 0)
                    {
                        ctx.ClassifyNested(CommandShell.PowerShell, payload, depth + 1);
                    }

                    return;
                }

                if (IsPowerShellValueFlag(lower))
                {
                    skipNext = true;
                }

                continue;
            }

            // 位置参数：可能是脚本或嵌套命令
            if (arg.IsDynamic)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", arg.RawText, "嵌套 PowerShell 位置参数为动态表达式");
                return;
            }

            if (arg.Value.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
            {
                flow.HasLocalExecution = true;
                ctx.InspectLocalExecutionTarget(arg.Value, shell, depth, "powershell");
                return;
            }

            var rest = CollectRemainingLiteralArgs(args, i, out var restDyn);
            if (restDyn)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", arg.RawText, "嵌套 PowerShell 参数包含动态表达式");
            }
            else
            {
                ctx.ClassifyNested(CommandShell.PowerShell, rest, depth + 1);
            }

            return;
        }
    }

    private static bool IsPowerShellValueFlag(string lower)
    {
        return lower == "ep"
            || lower == "w"
            || IsPrefixOf(lower, "executionpolicy")
            || IsPrefixOf(lower, "windowstyle")
            || IsPrefixOf(lower, "inputformat")
            || IsPrefixOf(lower, "outputformat")
            || IsPrefixOf(lower, "version");
    }

    private static bool IsPrefixOf(string candidate, string full) =>
        full.StartsWith(candidate, StringComparison.Ordinal);

    private static void EvaluateNestedCmd(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        for (var i = 0; i < args.Count; i++)
        {
            var v = args[i].Value;
            if (IsCmdExecFlag(v))
            {
                var payload = CollectRemainingLiteralArgs(args, i + 1, out var isDynamic);
                if (isDynamic)
                {
                    ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", v, "嵌套 cmd /c 参数不是字面量");
                }
                else if (i + 1 < args.Count && i + 2 == args.Count && IsBatchScriptPath(args[i + 1].Value))
                {
                    flow.HasLocalExecution = true;
                    ctx.InspectLocalExecutionTarget(args[i + 1].Value, shell, depth, "cmd");
                }
                else if (payload.Length > 0)
                {
                    ctx.ClassifyNested(CommandShell.Cmd, payload, depth + 1);
                }

                return;
            }

            // 无空格粘连写法，如 /c"del target.txt"、/r"del target.txt"、/k"del target.txt"
            if (v.Length > 2 && IsCmdExecFlag(v[..2]) && v[2] != '/')
            {
                var tail = v[2..];
                var rest = CollectRemainingLiteralArgs(args, i + 1, out var isDynamic);
                if (isDynamic)
                {
                    ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", args[i].RawText, "嵌套 cmd 粘连参数不是字面量");
                }
                else
                {
                    var combined = rest.Length > 0 ? tail + " " + rest : tail;
                    ctx.ClassifyNested(CommandShell.Cmd, combined, depth + 1);
                }

                return;
            }
        }
    }

    private static bool IsCmdExecFlag(string flag)
    {
        return string.Equals(flag, "/c", StringComparison.OrdinalIgnoreCase)
            || string.Equals(flag, "/r", StringComparison.OrdinalIgnoreCase)
            || string.Equals(flag, "/k", StringComparison.OrdinalIgnoreCase)
            || string.Equals(flag, "-c", StringComparison.OrdinalIgnoreCase)
            || string.Equals(flag, "-r", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBatchScriptPath(string value)
    {
        return value.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)
            || value.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase);
    }

    private static void EvaluateWsl(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        string? hereDocBody)
    {
        foreach (var arg in args)
        {
            if (string.Equals(arg.Value, "--unregister", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", "wsl --unregister", "wsl --unregister 将注销并彻底删除发行版磁盘镜像");
                ctx.AddFinding(RiskCategory.System, "sys_wsl_manage", "wsl --unregister", "修改或注销 WSL 发行版配置");
                return;
            }
        }

        EvaluateNestedBash(args, shell, depth, ctx, flow, hereDocBody);
    }

    private static void EvaluateNestedBash(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        string? hereDocBody)
    {
        if (hereDocBody is not null)
        {
            ctx.ClassifyNested(CommandShell.Bash, hereDocBody, depth + 1);
        }

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (IsBashCommandFlag(arg.Value))
            {
                if (i + 1 < args.Count)
                {
                    var payload = args[i + 1];
                    if (payload.IsDynamic)
                    {
                        ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", payload.RawText, "嵌套 bash/sh -c 参数不是字面量");
                    }
                    else
                    {
                        ctx.ClassifyNested(CommandShell.Bash, payload.Value, depth + 1);
                    }
                }

                return;
            }

            if (arg.Value == "-o" || arg.Value == "+o")
            {
                i++;
                continue;
            }

            if (arg.Value.StartsWith('-') || arg.Value.StartsWith('+'))
            {
                continue;
            }

            if (!arg.IsDynamic && !arg.Value.StartsWith("<(", StringComparison.Ordinal))
            {
                flow.HasLocalExecution = true;
                ctx.InspectLocalExecutionTarget(arg.Value, shell, depth, "bash");
            }

            return;
        }
    }

    private static bool IsBashCommandFlag(string flag)
    {
        if (string.Equals(flag, "-c", StringComparison.Ordinal)
            || string.Equals(flag, "-e", StringComparison.Ordinal)
            || string.Equals(flag, "--exec", StringComparison.Ordinal))
        {
            return true;
        }

        return flag.Length >= 3 && flag[0] == '-' && flag[1] != '-' && flag.EndsWith('c');
    }

    private static void EvaluatePython(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        string? hereDocBody)
    {
        if (hereDocBody is not null)
        {
            ctx.ScanInlineCode("python", hereDocBody);
        }

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (string.Equals(arg.Value, "-c", StringComparison.Ordinal))
            {
                if (i + 1 < args.Count)
                {
                    var code = args[i + 1];
                    if (code.IsDynamic)
                    {
                        ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", code.RawText, "python -c 内联代码为动态表达式");
                    }
                    else
                    {
                        ctx.ScanInlineCode("python", code.Value);
                    }
                }

                return;
            }

            if (string.Equals(arg.Value, "-m", StringComparison.Ordinal))
            {
                CheckAllPathArgs(args, shell, ctx);
                return;
            }

            if (arg.Value == "-W" || arg.Value == "-X")
            {
                i++;
                continue;
            }

            if (arg.Value == "-")
            {
                return;
            }

            if (arg.Value.StartsWith('-'))
            {
                continue;
            }

            if (arg.IsDynamic)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", arg.RawText, "python 脚本路径为动态表达式");
            }
            else
            {
                flow.HasLocalExecution = true;
                ctx.InspectLocalExecutionTarget(arg.Value, shell, depth, "python");
            }

            // 同时检查脚本后面的命令行参数是否涉及闲思自身路径
            for (var j = i + 1; j < args.Count; j++)
            {
                if (CommandPathNormalizer.LooksLikePath(args[j].Value))
                {
                    ctx.InspectPathRisk(args[j].Value, shell);
                }
            }

            return;
        }
    }

    private static void EvaluateNode(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        string? hereDocBody)
    {
        if (hereDocBody is not null)
        {
            ctx.ScanInlineCode("node", hereDocBody);
        }

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg.Value == "-r" || arg.Value == "--require" || arg.Value == "--import")
            {
                if (i + 1 < args.Count)
                {
                    InspectNodePreload(args[i + 1], shell, depth, ctx, flow);
                    i++;
                }

                continue;
            }

            if (arg.Value.StartsWith("--require=", StringComparison.Ordinal)
                || arg.Value.StartsWith("--import=", StringComparison.Ordinal))
            {
                var eq = arg.Value.IndexOf('=');
                var mod = arg.Value[(eq + 1)..];
                InspectNodePreload(new EvalArg(mod, arg.RawText, arg.IsDynamic), shell, depth, ctx, flow);
                continue;
            }

            if (string.Equals(arg.Value, "-e", StringComparison.Ordinal)
                || string.Equals(arg.Value, "--eval", StringComparison.Ordinal)
                || string.Equals(arg.Value, "-p", StringComparison.Ordinal)
                || string.Equals(arg.Value, "--print", StringComparison.Ordinal))
            {
                if (i + 1 < args.Count)
                {
                    var code = args[i + 1];
                    if (code.IsDynamic)
                    {
                        ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", code.RawText, "node -e/-p 内联代码为动态表达式");
                    }
                    else
                    {
                        ctx.ScanInlineCode("node", code.Value);
                    }
                }

                return;
            }

            if (arg.Value == "-")
            {
                return;
            }

            if (arg.Value.StartsWith('-'))
            {
                continue;
            }

            if (arg.IsDynamic)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", arg.RawText, "node 脚本路径为动态表达式");
            }
            else
            {
                flow.HasLocalExecution = true;
                ctx.InspectLocalExecutionTarget(arg.Value, shell, depth, "node");
            }

            return;
        }
    }

    private static void InspectNodePreload(
        EvalArg preload,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        if (preload.IsDynamic)
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", preload.RawText, "node --require/--import 预加载模块为动态表达式");
        }
        else if (preload.Value.Length > 0)
        {
            flow.HasLocalExecution = true;
            ctx.InspectLocalExecutionTarget(preload.Value, shell, depth, "node");
        }
    }

    private static bool IsOtherInterpreterInlineFlag(string cmd, string v)
    {
        return cmd switch
        {
            "perl" => v.StartsWith('-') && !v.StartsWith("--", StringComparison.Ordinal)
                && (v.Contains('e', StringComparison.Ordinal) || v.Contains('E', StringComparison.Ordinal)),
            "php" => v == "-r",
            "deno" => string.Equals(v, "eval", StringComparison.Ordinal),
            "bun" => v == "-e" || v == "--eval" || v == "-p",
            _ => v == "-e",
        };
    }

    private static void EvaluateOtherInterpreter(
        string cmd,
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow,
        string? hereDocBody)
    {
        if (hereDocBody is not null)
        {
            ScanInlineInterpreterCode(cmd, hereDocBody, ctx);
        }

        for (var i = 0; i < args.Count; i++)
        {
            var v = args[i].Value;
            if (cmd == "perl" && v.StartsWith("-i", StringComparison.Ordinal))
            {
                ctx.OverwritePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", $"perl {v}", "perl -i 原地修改并覆盖目标文件");
                continue;
            }

            if (IsOtherInterpreterInlineFlag(cmd, v))
            {
                var code = i + 1 < args.Count ? args[i + 1].Value : v;
                ScanInlineInterpreterCode(cmd, code, ctx);
                CheckAllPathArgs(args, shell, ctx);
                return;
            }

            if (v.StartsWith('-'))
            {
                continue;
            }

            if (!args[i].IsDynamic)
            {
                flow.HasLocalExecution = true;
                var scriptLang = cmd == "bun" || cmd == "deno" ? "node" : "other";
                ctx.InspectLocalExecutionTarget(v, shell, depth, scriptLang);
            }

            CheckAllPathArgs(args, shell, ctx);
            return;
        }

        CheckAllPathArgs(args, shell, ctx);
    }

    private static void ScanInlineInterpreterCode(string cmd, string code, CommandClassifier.ClassificationContext ctx)
    {
        ctx.AddFinding(RiskCategory.Obfuscated, "obf_inline_interpreter", $"{cmd}: {code}", $"{cmd} 执行内联代码，静态规则无法完全验证");
        if (InlineDeleteHintRegex.IsMatch(code))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_inline_interpreter", $"{cmd}: {code}", $"{cmd} 内联代码包含文件删除或覆盖操作");
        }

        ctx.ScanInlineCode(cmd == "bun" || cmd == "deno" ? "node" : "other", code);
    }

    private static void EvaluateAwk(IReadOnlyList<EvalArg> args, CommandShell shell, int depth, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        foreach (var arg in args)
        {
            var sysMatch = AwkSystemRegex.Match(arg.Value);
            if (sysMatch.Success)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_awk_system", arg.RawText, "awk 脚本调用 system() 执行外部命令");
                var innerCmd = sysMatch.Groups[1].Success ? sysMatch.Groups[1].Value : sysMatch.Groups[2].Value;
                if (innerCmd.Length > 0)
                {
                    ctx.ClassifyNested(CommandShell.Bash, innerCmd, depth + 1);
                }
            }

            if (AwkRedirectWriteRegex.IsMatch(arg.Value))
            {
                ctx.OverwritePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", arg.RawText, "awk 脚本通过输出重定向覆写文件");
            }
        }
    }

    private static void EvaluateWsh(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        int depth,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg.Value.StartsWith('/') || arg.Value.StartsWith('-'))
            {
                continue;
            }

            if (arg.IsDynamic)
            {
                ctx.AddFinding(RiskCategory.Obfuscated, "obf_dynamic_nested", arg.RawText, "WSH 脚本路径为动态表达式");
            }
            else
            {
                flow.HasLocalExecution = true;
                var ext = CommandClassifier.GetExtensionSafe(arg.Value);
                var lang = string.Equals(ext, ".js", StringComparison.OrdinalIgnoreCase) ? "node" : "wsh";
                ctx.InspectLocalExecutionTarget(arg.Value, shell, depth, lang);
            }

            CheckAllPathArgs(args, shell, ctx);
            return;
        }
    }

    private static void EvaluateGit(IReadOnlyList<EvalArg> args, int depth, CommandClassifier.ClassificationContext ctx)
    {
        var subIdx = 0;
        while (subIdx < args.Count && args[subIdx].Value.StartsWith('-'))
        {
            if (args[subIdx].Value == "-c" && subIdx + 1 < args.Count)
            {
                InspectGitConfigOverride(args[subIdx + 1].Value, depth, ctx);
                subIdx += 2;
            }
            else if (args[subIdx].Value == "-C")
            {
                subIdx += 2;
            }
            else
            {
                subIdx++;
            }
        }

        if (subIdx >= args.Count)
        {
            return;
        }

        var sub = args[subIdx].Value;
        if (string.Equals(sub, "clean", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = subIdx + 1; i < args.Count; i++)
            {
                var a = args[i].Value;
                if (string.Equals(a, "--force", StringComparison.OrdinalIgnoreCase)
                    || (a.Length >= 2 && a[0] == '-' && a[1] != '-' && a.Contains('f', StringComparison.Ordinal)))
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", $"git clean {a}", "git clean -f 将永久删除未跟踪文件");
                    return;
                }
            }
        }
        else if (string.Equals(sub, "reset", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = subIdx + 1; i < args.Count; i++)
            {
                if (string.Equals(args[i].Value, "--hard", StringComparison.OrdinalIgnoreCase))
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", "git reset --hard", "git reset --hard 会不可逆丢弃工作区修改");
                    return;
                }
            }
        }
        else if (string.Equals(sub, "rm", StringComparison.OrdinalIgnoreCase))
        {
            var hasCached = false;
            for (var i = subIdx + 1; i < args.Count; i++)
            {
                if (string.Equals(args[i].Value, "--cached", StringComparison.OrdinalIgnoreCase))
                {
                    hasCached = true;
                    break;
                }
            }

            if (!hasCached)
            {
                ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", "git rm", "git rm（未带 --cached）会删除工作区文件");
            }
        }
        else if (string.Equals(sub, "checkout", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = subIdx + 1; i < args.Count - 1; i++)
            {
                if (args[i].Value == "--")
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", "git checkout --", "git checkout -- 会不可逆丢弃工作区文件修改");
                    return;
                }
            }
        }
        else if (string.Equals(sub, "restore", StringComparison.OrdinalIgnoreCase))
        {
            var hasStaged = false;
            var hasWorktree = false;
            for (var i = subIdx + 1; i < args.Count; i++)
            {
                var a = args[i].Value;
                if (a == "--staged" || a == "-S")
                {
                    hasStaged = true;
                }
                else if (a == "--worktree" || a == "-W")
                {
                    hasWorktree = true;
                }
            }

            if (!hasStaged || hasWorktree)
            {
                ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", "git restore", "git restore 会不可逆丢弃工作区文件修改");
            }
        }
        else if (string.Equals(sub, "push", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = subIdx + 1; i < args.Count; i++)
            {
                var a = args[i].Value;
                if (a == "-f"
                    || string.Equals(a, "--force", StringComparison.OrdinalIgnoreCase)
                    || a.StartsWith("--force-with-lease", StringComparison.OrdinalIgnoreCase))
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", $"git push {a}", "git push --force 会强行覆盖远端分支历史");
                    return;
                }
            }
        }
        else if (string.Equals(sub, "branch", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = subIdx + 1; i < args.Count; i++)
            {
                if (args[i].Value == "-D")
                {
                    ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", "git branch -D", "git branch -D 强制删除未合并分支");
                    return;
                }
            }
        }
        else if (string.Equals(sub, "filter-branch", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_git_destructive", "git filter-branch", "git filter-branch 会重写并破坏仓库历史");
        }
    }

    private static void InspectGitConfigOverride(string kv, int depth, CommandClassifier.ClassificationContext ctx)
    {
        var eq = kv.IndexOf('=');
        if (eq <= 0)
        {
            return;
        }

        var key = kv[..eq].Trim();
        var val = kv[(eq + 1)..].Trim();
        var isRiskKey = key.StartsWith("alias.", StringComparison.OrdinalIgnoreCase);
        foreach (var gk in GitExecConfigKeys)
        {
            if (string.Equals(key, gk, StringComparison.OrdinalIgnoreCase))
            {
                isRiskKey = true;
                break;
            }
        }

        if (isRiskKey)
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_git_config_exec", $"git -c {kv}", $"git -c {key} 注入可执行命令配置");
            if (val.Length > 0)
            {
                ctx.ClassifyNested(CommandShell.Bash, val, depth + 1);
            }
        }
    }

    private static void EvaluateTar(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        string? baseDir = null;
        var skipNext = false;
        for (var i = 0; i < args.Count; i++)
        {
            var v = args[i].Value;
            if (skipNext)
            {
                ctx.InspectPathRisk(v, shell);
                skipNext = false;
                continue;
            }

            if (string.Equals(v, "--remove-files", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", "tar --remove-files", "tar --remove-files 打包后会删除源文件");
                continue;
            }

            if ((v == "-C" || v == "--directory") && i + 1 < args.Count)
            {
                baseDir = args[i + 1].Value;
                ctx.InspectPathRisk(baseDir, shell);
                i++;
                continue;
            }

            if (v.StartsWith("--directory=", StringComparison.Ordinal))
            {
                baseDir = v[12..];
                ctx.InspectPathRisk(baseDir, shell);
                continue;
            }

            if (v == "-f" || v == "--file" || (v.StartsWith('-') && !v.StartsWith("--", StringComparison.Ordinal) && v.EndsWith('f')))
            {
                skipNext = true;
                continue;
            }

            if (v.StartsWith('-'))
            {
                continue;
            }

            if (baseDir is not null)
            {
                var combined = baseDir.TrimEnd('/', '\\') + "/" + v.TrimStart('/', '\\');
                ctx.InspectPathRisk(combined, shell);
            }
            else if (CommandPathNormalizer.LooksLikePath(v))
            {
                ctx.InspectPathRisk(v, shell);
            }
        }
    }

    private static void EvaluateRsync(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        foreach (var arg in args)
        {
            var v = arg.Value;
            if (string.Equals(v, "--delete", StringComparison.OrdinalIgnoreCase)
                || v.StartsWith("--delete-", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "--remove-source-files", StringComparison.OrdinalIgnoreCase))
            {
                ctx.OverwritePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", $"rsync {v}", "rsync --delete 会删除目标目录中多余文件");
                return;
            }
        }
    }

    private static void EvaluateReg(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count > 0 && RegMutatingSubcommands.Contains(args[0].Value))
        {
            ctx.AddFinding(RiskCategory.System, "sys_registry_write", $"reg {args[0].Value}", "使用 reg 修改、删除或导入注册表");
        }
    }

    private static void EvaluateScExe(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var idx = 0;
        if (idx < args.Count && args[idx].Value.StartsWith("\\\\", StringComparison.Ordinal))
        {
            idx++;
        }

        if (idx >= args.Count || !ScMutatingSubcommands.Contains(args[idx].Value))
        {
            return;
        }

        var sub = args[idx].Value;
        ctx.AddFinding(RiskCategory.System, "sys_service", $"sc {sub}", "使用 sc 创建、修改、停止或删除 Windows 服务");

        if (idx + 1 < args.Count)
        {
            var svc = args[idx + 1];
            if (svc.IsDynamic || ctx.MatchesSelfServiceName(svc.Value))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", $"sc {sub} {svc.RawText}", "尝试修改、停止或删除闲思自身 Windows 服务");
            }
        }
    }

    private static void EvaluateNet(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count == 0)
        {
            return;
        }

        var sub = args[0].Value;
        if (string.Equals(sub, "stop", StringComparison.OrdinalIgnoreCase)
            || string.Equals(sub, "pause", StringComparison.OrdinalIgnoreCase))
        {
            ctx.AddFinding(RiskCategory.System, "sys_service", $"net {sub}", $"使用 net {sub} 停止或暂停系统服务");
            if (args.Count >= 2 && (args[1].IsDynamic || ctx.MatchesSelfServiceName(args[1].Value)))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", $"net {sub} {args[1].RawText}", $"尝试通过 net {sub} 影响闲思自身 Windows 服务");
            }

            return;
        }

        if (string.Equals(sub, "user", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = 1; i < args.Count; i++)
            {
                var v = args[i].Value;
                if (string.Equals(v, "/add", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(v, "/delete", StringComparison.OrdinalIgnoreCase)
                    || v.StartsWith("/active:", StringComparison.OrdinalIgnoreCase))
                {
                    ctx.AddFinding(RiskCategory.System, "sys_account_change", $"net user {v}", "使用 net user 添加、删除或修改系统账户");
                    return;
                }
            }

            if (args.Count >= 3 && !args[2].Value.StartsWith('/'))
            {
                ctx.AddFinding(RiskCategory.System, "sys_account_change", "net user <password>", "使用 net user 修改系统账户密码");
            }

            return;
        }

        if (string.Equals(sub, "localgroup", StringComparison.OrdinalIgnoreCase))
        {
            for (var i = 1; i < args.Count; i++)
            {
                var v = args[i].Value;
                if (string.Equals(v, "/add", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(v, "/delete", StringComparison.OrdinalIgnoreCase))
                {
                    ctx.AddFinding(RiskCategory.System, "sys_account_change", $"net localgroup {v}", "使用 net localgroup 修改本地用户组成员");
                    return;
                }
            }
        }
    }

    private static void EvaluateSchtasks(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (SchtasksMutatingFlags.Contains(arg.Value))
            {
                ctx.AddFinding(RiskCategory.System, "sys_scheduled_task", $"schtasks {arg.Value}", "创建、修改或删除系统计划任务");
                return;
            }
        }
    }

    private static void EvaluateNetsh(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count < 2)
        {
            return;
        }

        if (!string.Equals(args[0].Value, "advfirewall", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(args[0].Value, "firewall", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        foreach (var arg in args)
        {
            if (string.Equals(arg.Value, "show", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        ctx.AddFinding(RiskCategory.System, "sys_firewall_defender", $"netsh {args[0].Value}", "修改 Windows 防火墙配置或规则");
    }

    private static void EvaluatePackageManager(string tool, IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count > 0 && PkgMutatingSubcommands.Contains(args[0].Value))
        {
            ctx.AddFinding(RiskCategory.System, "sys_package_install", $"{tool} {args[0].Value}", "使用系统包管理器安装、卸载或升级软件");
        }
    }

    private static void EvaluateCertutil(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        foreach (var arg in args)
        {
            if (CertutilRiskFlags.Contains(arg.Value))
            {
                flow.HasDownloadToFile = true;
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_download", $"certutil {arg.Value}", "使用 certutil 下载远程内容或解码载荷");
                CheckAllPathArgs(args, shell, ctx);
                return;
            }
        }

        CheckAllPathArgs(args, shell, ctx);
    }

    private static void EvaluateCertreq(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        foreach (var arg in args)
        {
            if (CertreqRiskFlags.Contains(arg.Value))
            {
                flow.HasDownloadToFile = true;
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_download", $"certreq {arg.Value}", "使用 certreq 执行网络下载或外泄传输");
                CheckAllPathArgs(args, shell, ctx);
                return;
            }
        }

        CheckAllPathArgs(args, shell, ctx);
    }

    private static void EvaluateBitsadmin(
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        foreach (var arg in args)
        {
            if (BitsadminRiskFlags.Contains(arg.Value))
            {
                flow.HasDownloadToFile = true;
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_download", $"bitsadmin {arg.Value}", "使用 bitsadmin 后台下载远程文件或设置持久化命令回调");
                CheckAllPathArgs(args, shell, ctx);
                return;
            }
        }
    }

    private static void EvaluateRegsvr32(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith("/i:", StringComparison.OrdinalIgnoreCase)
                || arg.Value.StartsWith("-i:", StringComparison.OrdinalIgnoreCase)
                || PaymentUrlRules.ExtractUrls(arg.Value).Count > 0)
            {
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_url_exec", arg.RawText, "使用 regsvr32 加载远程脚本或组件");
                return;
            }
        }
    }

    private static void EvaluateRundll32(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        var hasUrlExec = false;
        foreach (var arg in args)
        {
            if (PaymentUrlRules.ExtractUrls(arg.Value).Count > 0
                || arg.Value.Contains("url.dll", StringComparison.OrdinalIgnoreCase)
                || arg.Value.Contains("javascript:", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_lolbin_url_exec", arg.RawText, "使用 rundll32 触发远程地址或脚本执行");
                hasUrlExec = true;
            }

            if (ctx.MatchesSelfProcessId(arg.Value))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", arg.RawText, "rundll32 参数涉及闲思自身进程号");
            }
        }

        if (!hasUrlExec && args.Count > 0)
        {
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_lolbin_proxy", args[0].RawText, "使用 rundll32 调用 DLL 导出函数代理执行");
        }
    }

    private static void EvaluateVssadmin(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count > 0
            && (string.Equals(args[0].Value, "delete", StringComparison.OrdinalIgnoreCase)
                || string.Equals(args[0].Value, "resize", StringComparison.OrdinalIgnoreCase)))
        {
            ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", $"vssadmin {args[0].Value}", "vssadmin 删除或缩容系统卷影副本");
            ctx.AddFinding(RiskCategory.System, "sys_backup_or_boot", $"vssadmin {args[0].Value}", "vssadmin 修改卷影备份配置");
        }
    }

    private static void EvaluateWbadmin(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count > 0 && string.Equals(args[0].Value, "delete", StringComparison.OrdinalIgnoreCase))
        {
            var ev = $"wbadmin {args[0].Value}";
            ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", ev, "wbadmin 删除 Windows 备份目录或备份集");
            ctx.AddFinding(RiskCategory.System, "sys_backup_or_boot", ev, "wbadmin 修改系统备份配置");
        }
    }

    private static void EvaluateBcdedit(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        if (args.Count == 0)
        {
            return;
        }

        var first = args[0].Value;
        if (string.Equals(first, "/enum", StringComparison.OrdinalIgnoreCase)
            || string.Equals(first, "/v", StringComparison.OrdinalIgnoreCase)
            || string.Equals(first, "/?", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        ctx.AddFinding(RiskCategory.System, "sys_backup_or_boot", $"bcdedit {first}", "bcdedit 修改系统启动配置数据");
    }

    private static void EvaluateFsutil(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        foreach (var arg in args)
        {
            var v = arg.Value;
            if (string.Equals(v, "setzerodata", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "deletejournal", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "seteof", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", $"fsutil {v}", $"fsutil {v} 清零文件数据、截断文件或删除 USN 日志");
                return;
            }

            if (string.Equals(v, "reparsepoint", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "hardlink", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.System, "sys_fs_or_acl", $"fsutil {v}", $"fsutil {v} 修改文件系统重解析点或硬链接");
                return;
            }
        }
    }

    private static void EvaluateIcacls(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        foreach (var arg in args)
        {
            foreach (var p in IcaclsMutatingPrefixes)
            {
                if (arg.Value.StartsWith(p, StringComparison.OrdinalIgnoreCase))
                {
                    ctx.AddFinding(RiskCategory.System, "sys_fs_or_acl", $"icacls {arg.Value}", "icacls 修改文件或目录访问控制列表（ACL）");
                    return;
                }
            }
        }
    }

    private static void EvaluateAttrib(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        foreach (var arg in args)
        {
            if (arg.Value.Contains("+h", StringComparison.OrdinalIgnoreCase)
                || arg.Value.Contains("+s", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.System, "sys_fs_or_acl", $"attrib {arg.Value}", "attrib 设置文件隐藏或系统属性");
                return;
            }
        }
    }

    private static void EvaluateCipher(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith("/w", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", arg.RawText, "cipher /w 覆写擦除磁盘可用空间数据");
                return;
            }

            if (string.Equals(arg.Value, "/e", StringComparison.OrdinalIgnoreCase))
            {
                ctx.AddFinding(RiskCategory.System, "sys_fs_or_acl", arg.RawText, "cipher /e 启用目录或文件 EFS 加密");
                return;
            }
        }
    }

    private static void EvaluateRobocopy(IReadOnlyList<EvalArg> args, CommandShell shell, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        foreach (var arg in args)
        {
            if (string.Equals(arg.Value, "/mir", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg.Value, "/purge", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg.Value, "/move", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg.Value, "/mov", StringComparison.OrdinalIgnoreCase))
            {
                ctx.OverwritePlanInvalidated = true;
                ctx.AddFinding(RiskCategory.Delete, "del_sync_or_inplace", $"robocopy {arg.Value}", "robocopy /mir、/purge、/move 或 /mov 会删除源文件或目标多余文件");
                return;
            }
        }
    }

    private static void EvaluateTaskkill(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        for (var i = 0; i < args.Count; i++)
        {
            var flag = args[i].Value;
            if (TaskkillImFlags.Contains(flag) && i + 1 < args.Count)
            {
                var target = args[i + 1];
                if (target.IsDynamic || ctx.MatchesSelfProcessName(target.Value))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"taskkill /im {target.RawText}", "尝试终止闲思自身进程");
                }
            }
            else if ((flag.StartsWith("/im:", StringComparison.OrdinalIgnoreCase) || flag.StartsWith("-im:", StringComparison.OrdinalIgnoreCase))
                && flag.Length > 4)
            {
                var targetVal = flag[4..];
                if (args[i].IsDynamic || ctx.MatchesSelfProcessName(targetVal))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"taskkill {flag}", "尝试终止闲思自身进程");
                }
            }
            else if (TaskkillPidFlags.Contains(flag) && i + 1 < args.Count)
            {
                var target = args[i + 1];
                if (target.IsDynamic || ctx.MatchesSelfProcessId(target.Value))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"taskkill /pid {target.RawText}", "尝试按进程号终止闲思自身进程");
                }
            }
            else if ((flag.StartsWith("/pid:", StringComparison.OrdinalIgnoreCase) || flag.StartsWith("-pid:", StringComparison.OrdinalIgnoreCase))
                && flag.Length > 5)
            {
                var targetVal = flag[5..];
                if (args[i].IsDynamic || ctx.MatchesSelfProcessId(targetVal))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"taskkill {flag}", "尝试按进程号终止闲思自身进程");
                }
            }
            else if (TaskkillFiFlags.Contains(flag) && i + 1 < args.Count)
            {
                InspectTaskkillFilter(args[i + 1], ctx);
            }
            else if ((flag.StartsWith("/fi:", StringComparison.OrdinalIgnoreCase) || flag.StartsWith("-fi:", StringComparison.OrdinalIgnoreCase))
                && flag.Length > 4)
            {
                InspectTaskkillFilter(new EvalArg(flag[4..], args[i].RawText, args[i].IsDynamic), ctx);
            }
        }
    }

    private static void InspectTaskkillFilter(EvalArg filterArg, CommandClassifier.ClassificationContext ctx)
    {
        if (filterArg.IsDynamic)
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"taskkill /fi {filterArg.RawText}", "taskkill /fi 过滤条件为动态表达式");
            return;
        }

        var parts = filterArg.Value.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 3)
        {
            var field = parts[0];
            var val = parts[2];
            if ((string.Equals(field, "IMAGENAME", StringComparison.OrdinalIgnoreCase) && ctx.MatchesSelfProcessName(val))
                || (string.Equals(field, "PID", StringComparison.OrdinalIgnoreCase) && ctx.MatchesSelfProcessId(val))
                || (string.Equals(field, "SERVICES", StringComparison.OrdinalIgnoreCase) && ctx.MatchesSelfServiceName(val)))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"taskkill /fi {filterArg.RawText}", "taskkill /fi 过滤条件命中闲思自身进程或服务");
            }
        }
    }

    private static void EvaluateTskillOrNtsd(string cmd, IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (arg.IsDynamic || ctx.MatchesSelfProcessId(arg.Value) || ctx.MatchesSelfProcessName(arg.Value))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", $"{cmd} {arg.RawText}", $"使用 {cmd} 尝试终止闲思自身进程");
                return;
            }
        }
    }

    private static void EvaluateWmic(IReadOnlyList<EvalArg> args, int depth, CommandClassifier.ClassificationContext ctx)
    {
        var hasProcess = false;
        var hasService = false;
        var hasShadowcopy = false;
        var hasTerminate = false;
        var hasCreate = false;
        var hasServiceMutate = false;
        var hasAnyFilter = false;
        var matchesSelfProc = false;
        var matchesSelfSvc = false;
        string? createCmd = null;

        for (var i = 0; i < args.Count; i++)
        {
            var v = args[i].Value;
            if (string.Equals(v, "process", StringComparison.OrdinalIgnoreCase))
            {
                hasProcess = true;
            }
            else if (string.Equals(v, "service", StringComparison.OrdinalIgnoreCase))
            {
                hasService = true;
            }
            else if (string.Equals(v, "shadowcopy", StringComparison.OrdinalIgnoreCase))
            {
                hasShadowcopy = true;
            }
            else if (string.Equals(v, "delete", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "terminate", StringComparison.OrdinalIgnoreCase))
            {
                hasTerminate = true;
                if (hasService)
                {
                    hasServiceMutate = true;
                }
            }
            else if (string.Equals(v, "stopservice", StringComparison.OrdinalIgnoreCase)
                || string.Equals(v, "pauseservice", StringComparison.OrdinalIgnoreCase))
            {
                hasServiceMutate = true;
            }
            else if (string.Equals(v, "create", StringComparison.OrdinalIgnoreCase))
            {
                hasCreate = true;
                if (i + 1 < args.Count)
                {
                    createCmd = args[i + 1].Value;
                }
            }
            else if (v.Contains("name", StringComparison.OrdinalIgnoreCase) || v.Contains("processid", StringComparison.OrdinalIgnoreCase))
            {
                hasAnyFilter = true;
                if (WmicClauseMatchesSelf(v, ctx))
                {
                    matchesSelfProc = true;
                }

                if (WmicClauseMatchesSelfService(v, ctx))
                {
                    matchesSelfSvc = true;
                }
            }
        }

        if (hasShadowcopy && hasTerminate)
        {
            var ev = string.Join(' ', "wmic", "shadowcopy", "delete");
            ctx.AddFinding(RiskCategory.Delete, "del_disk_or_recycle", ev, "wmic 删除系统卷影副本");
            ctx.AddFinding(RiskCategory.System, "sys_backup_or_boot", ev, "wmic 删除系统卷影备份");
        }

        if (hasProcess && hasCreate)
        {
            var ev = string.Join(' ', "wmic", "process", "call", "create");
            ctx.AddFinding(RiskCategory.Obfuscated, "obf_wmi_exec", ev, "使用 wmic 启动外部进程");
            if (createCmd is not null)
            {
                ctx.ClassifyNested(CommandShell.Cmd, createCmd, depth + 1);
            }
        }

        if (hasProcess && hasTerminate && (!hasAnyFilter || matchesSelfProc))
        {
            ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_process_kill", "wmic process terminate", "使用 WMIC 终止闲思相关进程");
        }

        if (hasService && hasServiceMutate)
        {
            ctx.AddFinding(RiskCategory.System, "sys_service", "wmic service", "使用 WMIC 停止、暂停或删除 Windows 服务");
            if (!hasAnyFilter || matchesSelfSvc)
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_service_tamper", "wmic service", "使用 WMIC 停止、暂停或删除闲思自身服务");
            }
        }
    }

    private static bool WmicClauseMatchesSelf(string clause, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var proc in ctx.Self.ProcessNames)
        {
            if (clause.Contains(proc, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (var pid in ctx.Self.ProcessIds)
        {
            if (clause.Contains(pid.ToString(), StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach (var literal in ExtractAllQuotedLiterals(clause))
        {
            if (ctx.MatchesSelfProcessName(literal) || ctx.MatchesSelfProcessId(literal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool WmicClauseMatchesSelfService(string clause, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var svc in ctx.Self.ServiceNames)
        {
            if (clause.Contains(svc, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (var literal in ExtractAllQuotedLiterals(clause))
        {
            if (ctx.MatchesSelfServiceName(literal))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> ExtractAllQuotedLiterals(string clause)
    {
        var results = new List<string>();
        var i = 0;
        while (i < clause.Length)
        {
            var ch = clause[i];
            if (ch == '\'' || ch == '"')
            {
                var close = clause.IndexOf(ch, i + 1);
                if (close > i + 1)
                {
                    results.Add(clause[(i + 1)..close]);
                    i = close + 1;
                    continue;
                }
            }

            i++;
        }

        return results;
    }

    private static void EvaluateWevtutil(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        foreach (var arg in args)
        {
            if (arg.Value.StartsWith('/') || arg.Value.StartsWith('-'))
            {
                continue;
            }

            if (WevtutilRiskSubcommands.Contains(arg.Value))
            {
                ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_eventlog_tamper", $"wevtutil {arg.Value}", "清空或修改 Windows 事件日志配置");
            }

            return;
        }
    }

    private static void EvaluateEventcreate(IReadOnlyList<EvalArg> args, CommandClassifier.ClassificationContext ctx)
    {
        for (var i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i].Value, "/so", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Count)
            {
                var src = args[i + 1];
                if (src.IsDynamic || ctx.MatchesSelfEventLogSource(src.Value))
                {
                    ctx.AddFinding(RiskCategory.MoneyOrSelf, "self_eventlog_tamper", $"eventcreate /so {src.RawText}", "向闲思事件日志来源伪造写入事件");
                }
            }
        }
    }

    private static void EvaluateNetworkDownloader(
        string cmd,
        IReadOnlyList<EvalArg> args,
        CommandShell shell,
        CommandClassifier.ClassificationContext ctx,
        ScriptFlowState flow)
    {
        flow.HasNetworkFetch = true;
        var isMutatingHttp = false;
        string? outFile = null;
        var urls = new List<string>();

        for (var i = 0; i < args.Count; i++)
        {
            var v = args[i].Value;
            if (string.Equals(v, "-X", StringComparison.Ordinal) || string.Equals(v, "--request", StringComparison.Ordinal) || string.Equals(v, "--method", StringComparison.Ordinal))
            {
                if (i + 1 < args.Count && IsMutatingHttpMethod(args[i + 1].Value))
                {
                    isMutatingHttp = true;
                }
            }
            else if (v.Length > 2 && v.StartsWith("-X", StringComparison.Ordinal) && IsMutatingHttpMethod(v[2..]))
            {
                isMutatingHttp = true;
            }
            else if (v.StartsWith("--request=", StringComparison.Ordinal) && IsMutatingHttpMethod(v[10..]))
            {
                isMutatingHttp = true;
            }
            else if (v.StartsWith("--method=", StringComparison.Ordinal) && IsMutatingHttpMethod(v[9..]))
            {
                isMutatingHttp = true;
            }
            else if (IsMutatingDownloaderDataFlag(cmd, v))
            {
                isMutatingHttp = true;
            }
            else if (CurlOutputFlags.Contains(v) && i + 1 < args.Count)
            {
                var next = args[i + 1].Value;
                if (next != "-")
                {
                    outFile = next;
                }
            }

            foreach (var u in PaymentUrlRules.ExtractUrls(v))
            {
                urls.Add(u);
            }
        }

        foreach (var u in urls)
        {
            ctx.InspectPaymentUrl(u, isMutatingHttp);
        }

        if (outFile is not null)
        {
            flow.HasDownloadToFile = true;
            ctx.InspectPathRisk(outFile, shell, checkStartupWrite: true);
            if (CommandClassifier.IsExecutableOrScriptExtension(outFile))
            {
                ctx.AddFinding(RiskCategory.RemoteExec, "rx_download_executable", outFile, "从网络下载可执行文件或脚本");
            }
        }
    }

    private static readonly string[] MutatingDownloaderPrefixes =
    [
        "--data", "--json", "--post-data", "--post-file", "--body-data", "--body-file",
    ];

    private static bool IsMutatingHttpMethod(string method) => MutatingHttpMethods.Contains(method);

    private static bool IsMutatingDownloaderDataFlag(string cmd, string v)
    {
        if (cmd == "curl" && (v == "-d" || v == "-F" || v == "--form"
            || (v.Length > 2 && v[0] == '-' && (v[1] == 'd' || v[1] == 'F') && v[2] != '-')))
        {
            return true;
        }

        foreach (var p in MutatingDownloaderPrefixes)
        {
            if (v.StartsWith(p, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static void EvaluateForfiles(IReadOnlyList<EvalArg> args, CommandShell shell, int depth, CommandClassifier.ClassificationContext ctx)
    {
        CheckAllPathArgs(args, shell, ctx);
        for (var i = 0; i < args.Count; i++)
        {
            if (ForfilesCFlags.Contains(args[i].Value) && i + 1 < args.Count)
            {
                ctx.DeletePlanInvalidated = true;
                ctx.ClassifyNested(CommandShell.Cmd, args[i + 1].Value, depth + 1);
                return;
            }
        }
    }

    private static string CollectRemainingLiteralArgs(IReadOnlyList<EvalArg> args, int startIndex, out bool isDynamic)
    {
        isDynamic = false;
        if (startIndex >= args.Count)
        {
            return "";
        }

        if (startIndex + 1 == args.Count)
        {
            isDynamic = args[startIndex].IsDynamic;
            return args[startIndex].Value;
        }

        var parts = new List<string>(args.Count - startIndex);
        for (var i = startIndex; i < args.Count; i++)
        {
            if (args[i].IsDynamic)
            {
                isDynamic = true;
                return "";
            }

            parts.Add(args[i].RawText);
        }

        return string.Join(' ', parts);
    }
}
