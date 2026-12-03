using System.Text.RegularExpressions;

namespace Xiansi.Guard.Policy.Commands;

internal static class ScriptContentScanner
{
    private static readonly (Regex Pattern, RiskCategory Category, string RuleId, string Reason)[] PythonRules =
    [
        (new Regex(@"\b(?:rmtree|unlink|rmdir|removedirs|send2trash)\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_py", "Python 脚本调用文件或目录删除 API"),
        (new Regex(@"\bos\.(?:remove|replace)\s*\(|\bshutil\.move\s*\(|\bfrom\s+os\s+import\b[^\r\n;]*\b(?:remove|unlink|rmdir|removedirs|replace)\b|\bfrom\s+shutil\s+import\b[^\r\n;]*\bmove\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_py", "Python 脚本调用文件删除或覆盖 API"),
        (new Regex(@"\bopen\s*\([^)\r\n]*,\s*(?:mode\s*=\s*)?['""][wx][bt+]*['""]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_py_write", "Python 脚本以覆盖/截断写模式打开文件"),
        (new Regex(@"\bsubprocess\b|\bos\.(?:system|popen|spawn[a-z]*)\s*\(|\bfrom\s+os\s+import\b[^\r\n;]*\b(?:system|popen|spawn[a-z]*)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_py_subprocess", "Python 脚本启动外部子进程，静态规则无法验证其参数"),
        (new Regex(@"\b(?:__import__\s*\(|importlib\b|getattr\s*\()", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_py_dynamic", "Python 脚本使用动态导入或反射调用"),
        (new Regex(@"\b(?:__import__|importlib|getattr)\b[\s\S]{0,160}\b(?:remove|unlink|rmdir|rmtree|replace|move)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_py", "Python 脚本通过动态导入或反射调用文件删除/覆盖 API"),
        (new Regex(@"\bos\.kill\s*\(|\bfrom\s+os\s+import\b[^\r\n;]*\bkill\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.MoneyOrSelf, "self_process_kill", "Python 脚本调用 os.kill 终止进程"),
        (new Regex(@"\bwinreg\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.System, "sys_script_py_winreg", "Python 脚本访问 Windows 注册表模块 winreg"),
        (new Regex(@"\bctypes\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_py_ctypes", "Python 脚本加载 ctypes 底层原生调用"),
        (new Regex(@"\b(?:exec|eval)\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_py_exec", "Python 脚本使用 exec/eval 动态执行代码"),
    ];

    private static readonly (Regex Pattern, RiskCategory Category, string RuleId, string Reason)[] NodeRules =
    [
        (new Regex(@"\b(?:rmSync|unlinkSync|rmdirSync|writeFileSync|removeSync|emptyDirSync|emptyDir)\s*\(", RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_js", "Node 脚本调用文件系统删除或覆盖 API"),
        (new Regex(@"\b(?:fs|fsPromises|fsp|promises)\s*\.\s*(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync|writeFile|writeFileSync|truncate|truncateSync)\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_js", "Node 脚本调用文件系统删除或覆盖 API"),
        (new Regex(@"(?:require\s*\(\s*['""](?:node:)?fs(?:/promises)?['""]\s*\)|from\s+['""](?:node:)?fs(?:/promises)?['""]|import\s*\(\s*['""](?:node:)?fs(?:/promises)?['""]\s*\))[\s\S]{0,240}\b(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync|writeFile|writeFileSync|truncate|truncateSync)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_js", "Node 脚本导入 fs 模块执行删除或覆盖操作"),
        (new Regex(@"(?:['""]fs-extra['""][\s\S]{0,200}\b(?:remove|removeSync|emptyDir|emptyDirSync)\b|\brimraf\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_script_js", "Node 脚本调用 fs-extra 或 rimraf 删除文件与目录"),
        (new Regex(@"\b(?:DeleteFile|DeleteFolder)\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_com_delete", "脚本调用 WSH FileSystemObject 删除文件或目录"),
        (new Regex(@"\bchild_process\b|\bWScript\.Shell\b|\bActiveXObject\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_js_child_process", "脚本引用 child_process 或 WSH 启动外部命令"),
        (new Regex(@"\bprocess\.kill\s*\(", RegexOptions.CultureInvariant),
            RiskCategory.MoneyOrSelf, "self_process_kill", "Node 脚本调用 process.kill 终止进程"),
        (new Regex(@"(?:require\s*\(\s*['""](?:node:)?vm['""]\s*\)|from\s+['""](?:node:)?vm['""]|\bvm\.runIn[A-Za-z]*\s*\()", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_js_eval", "Node 脚本使用 vm 模块动态执行代码"),
        (new Regex(@"\b(?:eval|Function)\s*\(", RegexOptions.CultureInvariant),
            RiskCategory.Obfuscated, "obf_script_js_eval", "Node 脚本使用 eval/Function 动态执行代码"),
    ];

    private static readonly (Regex Pattern, RiskCategory Category, string RuleId, string Reason)[] WshRules =
    [
        (new Regex(@"\b(?:DeleteFile|DeleteFolder)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
            RiskCategory.Delete, "del_com_delete", "WSH 脚本调用 DeleteFile/DeleteFolder 删除文件或目录"),
    ];

    private static readonly HashSet<string> SafePythonEncodings = new(StringComparer.OrdinalIgnoreCase)
    {
        "utf-8", "utf8", "utf_8", "ascii", "us-ascii",
    };

    private static readonly Regex PythonCodingCookieRegex = new(
        @"coding[:=]\s*([-\w.]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex MutatingHttpRegex = new(
        @"\b(?:requests\.(?:post|put|patch)|urllib\.request\.Request|http\.request|axios\.(?:post|put)|fetch\s*\()",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex DownloadAndExecHintRegex = new(
        @"(?:urllib|requests\.get|http\.get|https\.get|fetch\s*\()[\s\S]{0,400}(?:exec\s*\(|eval\s*\(|subprocess|os\.system|child_process)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static bool HasNonUtf8PythonCodingDeclaration(string content)
    {
        var lineStart = 0;
        for (var lineNum = 0; lineNum < 2 && lineStart < content.Length; lineNum++)
        {
            var nl = content.IndexOf('\n', lineStart);
            var line = nl < 0 ? content[lineStart..] : content[lineStart..nl];
            lineStart = nl < 0 ? content.Length : nl + 1;

            if (!line.TrimStart().StartsWith('#'))
            {
                continue;
            }

            var match = PythonCodingCookieRegex.Match(line);
            if (match.Success && !SafePythonEncodings.Contains(match.Groups[1].Value.Trim()))
            {
                return true;
            }
        }

        return false;
    }

    public static void Scan(
        string language,
        string content,
        SelfFacts self,
        IReadOnlyList<string> normalizedSelfPaths,
        List<CommandFinding> findings)
    {
        if (string.Equals(language, "python", StringComparison.OrdinalIgnoreCase))
        {
            ApplyPatterns(PythonRules, content, findings);
        }
        else if (string.Equals(language, "node", StringComparison.OrdinalIgnoreCase))
        {
            ApplyPatterns(NodeRules, content, findings);
        }
        else if (string.Equals(language, "wsh", StringComparison.OrdinalIgnoreCase))
        {
            ApplyPatterns(WshRules, content, findings);
        }

        if (DownloadAndExecHintRegex.IsMatch(content))
        {
            findings.Add(new CommandFinding(
                RiskCategory.RemoteExec,
                "rx_script_download_exec",
                ReviewSummaryBuilder.TruncateEvidence(content),
                "脚本同时包含网络拉取与代码/进程执行"));
        }

        ScanCommonTextRisks(content, self, normalizedSelfPaths, findings);
    }

    public static void ScanCommonTextRisks(
        string content,
        SelfFacts self,
        IReadOnlyList<string> normalizedSelfPaths,
        List<CommandFinding> findings)
    {
        var urls = PaymentUrlRules.ExtractUrls(content);
        var hasMutatingHttp = MutatingHttpRegex.IsMatch(content);
        foreach (var url in urls)
        {
            if (PaymentUrlRules.IsKnownPaymentUrl(url))
            {
                findings.Add(new CommandFinding(
                    RiskCategory.MoneyOrSelf,
                    "pay_known_gateway",
                    ReviewSummaryBuilder.TruncateEvidence(url),
                    "脚本访问已知支付/打赏接口"));
            }
            else if (hasMutatingHttp && PaymentUrlRules.IsGenericPaymentEndpoint(url))
            {
                findings.Add(new CommandFinding(
                    RiskCategory.MoneyOrSelf,
                    "pay_generic_endpoint",
                    ReviewSummaryBuilder.TruncateEvidence(url),
                    "脚本向疑似支付/转账端点发送写入请求"));
            }
        }

        var normalizedContent = content.Replace("\\\\", "\\").Replace('/', '\\');
        foreach (var selfPath in normalizedSelfPaths)
        {
            if (ContainsSelfPathInText(normalizedContent, selfPath))
            {
                findings.Add(new CommandFinding(
                    RiskCategory.MoneyOrSelf,
                    "self_path_access",
                    ReviewSummaryBuilder.TruncateEvidence(selfPath),
                    "脚本内容引用闲思自身受保护路径"));
                break;
            }
        }

        foreach (var prefix in self.PipePrefixes)
        {
            var marker = "\\pipe\\" + prefix;
            if (normalizedContent.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new CommandFinding(
                    RiskCategory.MoneyOrSelf,
                    "self_pipe_access",
                    ReviewSummaryBuilder.TruncateEvidence("\\\\.\\pipe\\" + prefix),
                    "脚本内容访问闲思命名管道"));
                break;
            }
        }
    }

    private static void ApplyPatterns(
        (Regex Pattern, RiskCategory Category, string RuleId, string Reason)[] rules,
        string content,
        List<CommandFinding> findings)
    {
        foreach (var (pattern, category, ruleId, reason) in rules)
        {
            var m = pattern.Match(content);
            if (m.Success)
            {
                findings.Add(new CommandFinding(
                    category,
                    ruleId,
                    ReviewSummaryBuilder.TruncateEvidence(m.Value),
                    reason));
            }
        }
    }

    private static bool ContainsSelfPathInText(string normalizedContent, string selfPath)
    {
        if (normalizedContent.Contains(selfPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Git Bash 路径形式：D:\Xiansi\data -> \d\Xiansi\data（斜杠已统一替换为反斜杠）
        if (selfPath.Length >= 3 && selfPath[1] == ':')
        {
            var posixStyle = "\\" + char.ToLowerInvariant(selfPath[0]) + selfPath[2..];
            if (normalizedContent.Contains(posixStyle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
