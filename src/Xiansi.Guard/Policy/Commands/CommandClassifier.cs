using System.Text;

namespace Xiansi.Guard.Policy.Commands;

public sealed class CommandClassifier : ICommandClassifier
{
    public const string CurrentRulesVersion = "m7-1.1";
    public const int MaxCommandBytes = 65_536;
    public const int MaxNestingDepth = 3;
    public const long MaxScriptBytes = 1_048_576;

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".msp", ".com", ".scr", ".dll", ".jar",
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".sh", ".py", ".js", ".mjs", ".cjs", ".vbs", ".vbe", ".jse", ".wsf", ".hta",
    };

    private static readonly HashSet<string> SafeDevInstallerTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "npm", "pnpm", "yarn", "pip", "pip3", "dotnet", "cargo", "go", "composer", "bundle", "poetry", "uv",
    };

    private static readonly string[] InstallerNameMarkers =
    [
        "setup", "installer", "install",
    ];

    private static readonly HashSet<string> NodeScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".mjs", ".cjs",
    };

    private static readonly HashSet<string> WshScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vbs", ".vbe", ".jse", ".wsf", ".hta",
    };

    private static readonly Encoding StrictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly Encoding StrictUtf16Le = new UnicodeEncoding(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);
    private static readonly Encoding StrictUtf16Be = new UnicodeEncoding(bigEndian: true, byteOrderMark: false, throwOnInvalidBytes: true);
    private static readonly Encoding StrictUtf32Le = new UTF32Encoding(bigEndian: false, byteOrderMark: false, throwOnInvalidCharacters: true);
    private static readonly Encoding StrictUtf32Be = new UTF32Encoding(bigEndian: true, byteOrderMark: false, throwOnInvalidCharacters: true);

    private readonly IPowerShellSyntaxSource _powerShell;
    private readonly ILocalFileFacts _files;
    private readonly CommandClassifierOptions _options;
    private readonly List<string> _normalizedSelfPaths;

    public CommandClassifier(
        IPowerShellSyntaxSource powerShell,
        ILocalFileFacts files,
        CommandClassifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(powerShell);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(options);

        _powerShell = powerShell;
        _files = files;
        _options = options;
        _normalizedSelfPaths = new List<string>(options.Self.Paths.Count);
        foreach (var p in options.Self.Paths)
        {
            var norm = CommandPathNormalizer.NormalizeAbsolute(p);
            if (norm.Length > 0)
            {
                _normalizedSelfPaths.Add(norm);
            }
        }
    }

    public CommandClassification Classify(CommandRequest request, CancellationToken ct)
    {
        try
        {
            if (ct.IsCancellationRequested)
            {
                return BuildFailClosed(request.Shell, "classifier_cancelled", "分类请求已取消，按失败即关闭处理");
            }

            if (request.Shell != CommandShell.PowerShell
                && request.Shell != CommandShell.Cmd
                && request.Shell != CommandShell.Bash)
            {
                return BuildFailClosed(request.Shell, "classifier_error", "不支持的 shell 类型");
            }

            if (Encoding.UTF8.GetByteCount(request.Command) > MaxCommandBytes)
            {
                var finding = new CommandFinding(
                    RiskCategory.Obfuscated,
                    "obf_command_too_long",
                    ReviewSummaryBuilder.TruncateEvidence(request.Command),
                    "命令长度超过 64 KB 上限，拒绝静态放行");
                var summary = ReviewSummaryBuilder.Build(request.Shell, ["length_exceeded=true"], [finding], []);
                return new CommandClassification(
                    true,
                    [RiskCategory.Obfuscated],
                    [finding],
                    null,
                    null,
                    [],
                    summary,
                    CurrentRulesVersion);
            }

            var ctx = new ClassificationContext(this, request.WorkingDirectory, ct);
            CheckWorkingDirectory(ctx);
            ClassifyAtDepth(request.Shell, request.Command, 1, ctx);
            return ctx.BuildResult(request.Shell);
        }
        catch (OperationCanceledException)
        {
            return BuildFailClosed(request.Shell, "classifier_cancelled", "分类请求在执行期间被取消，按失败即关闭处理");
        }
        catch (Exception ex)
        {
            return BuildFailClosed(request.Shell, "classifier_error", $"分类器内部异常: {ex.GetType().Name}");
        }
    }

    internal void ClassifyAtDepth(CommandShell shell, string command, int depth, ClassificationContext ctx)
    {
        ctx.Ct.ThrowIfCancellationRequested();

        if (depth > MaxNestingDepth)
        {
            ctx.AddFinding(
                RiskCategory.Obfuscated,
                "obf_nesting_too_deep",
                command,
                "嵌套解释器或脚本调用超过 3 层上限");
            return;
        }

        if (shell == CommandShell.PowerShell)
        {
            var outcome = _powerShell.Parse(command, ctx.Ct);
            if (outcome.Tree is null)
            {
                var ruleId = outcome.FailureRule ?? "ps_parse_error";
                var detail = outcome.FailureDetail ?? "PowerShell 语法解析失败";
                ctx.AddFinding(RiskCategory.Obfuscated, ruleId, command, detail);
                ctx.AddSummary($"ps_fail={ruleId}");
                return;
            }

            PowerShellCommandEvaluator.Evaluate(outcome.Tree, depth, ctx);
        }
        else if (shell == CommandShell.Cmd)
        {
            var parsed = CmdCommandParser.Parse(command, _options.Environment);
            ShellCommandEvaluator.EvaluateCmd(parsed, depth, ctx);
        }
        else
        {
            var parsed = BashCommandParser.Parse(command, _options.Environment);
            ShellCommandEvaluator.EvaluateBash(parsed, depth, ctx);
        }
    }

    private void CheckWorkingDirectory(ClassificationContext ctx)
    {
        if (string.IsNullOrWhiteSpace(ctx.WorkingDirectory))
        {
            return;
        }

        var norm = CommandPathNormalizer.Normalize(ctx.WorkingDirectory, CommandShell.PowerShell, "", _options.Environment);
        if (norm.Kind == NormalizedPathKind.FileSystem)
        {
            var finalPath = CommandPathNormalizer.ResolveFinalPath(norm.LiteralPrefix, _files, ctx.ProbeCache, ctx.Ct);
            if (CommandPathNormalizer.MatchesSelfPath(norm, finalPath, _normalizedSelfPaths))
            {
                ctx.AddFinding(
                    RiskCategory.MoneyOrSelf,
                    "self_working_dir",
                    ctx.WorkingDirectory,
                    "工作目录位于闲思自身受保护路径下");
            }
        }
    }

    internal CommandClassification BuildFailClosed(CommandShell shell, string ruleId, string reason)
    {
        var finding = new CommandFinding(RiskCategory.Obfuscated, ruleId, ruleId, reason);
        var summary = ReviewSummaryBuilder.BuildFailure(shell, ruleId, reason);
        return new CommandClassification(
            true,
            [RiskCategory.Obfuscated],
            [finding],
            null,
            null,
            [],
            summary,
            CurrentRulesVersion);
    }

    internal static bool IsScriptExtension(string path)
    {
        var ext = GetExtensionSafe(path);
        return ScriptExtensions.Contains(ext);
    }

    internal static bool IsExecutableOrScriptExtension(string path)
    {
        var ext = GetExtensionSafe(path);
        return ExecutableExtensions.Contains(ext) || ScriptExtensions.Contains(ext);
    }

    internal static bool LooksLikeInstallerExecutable(string pathOrName)
    {
        var leaf = ExtractLeafName(pathOrName);
        var stem = StripExtension(leaf);
        if (SafeDevInstallerTools.Contains(stem))
        {
            return false;
        }

        var ext = GetExtensionSafe(leaf);
        if (!string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(ext, ".msi", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(ext, ".msp", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var marker in InstallerNameMarkers)
        {
            if (stem.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static string ExtractLeafName(string raw)
    {
        var trimmed = raw.Trim();
        var idx = Math.Max(trimmed.LastIndexOf('\\'), trimmed.LastIndexOf('/'));
        return idx >= 0 ? trimmed[(idx + 1)..] : trimmed;
    }

    internal static string StripExtension(string name)
    {
        var dot = name.LastIndexOf('.');
        return dot > 0 ? name[..dot] : name;
    }

    internal static string GetExtensionSafe(string path)
    {
        var leaf = ExtractLeafName(path);
        var dot = leaf.LastIndexOf('.');
        return dot >= 0 ? leaf[dot..] : "";
    }

    internal sealed class ClassificationContext
    {
        private readonly CommandClassifier _owner;
        private readonly List<CommandFinding> _findings = [];
        private readonly List<ScriptRef> _scripts = [];
        private readonly List<string> _summaryLines = [];
        private readonly List<DeleteTarget> _deleteTargets = [];
        private readonly List<string> _overwritePaths = [];
        private readonly HashSet<string> _seenScripts = new(StringComparer.OrdinalIgnoreCase);
        private readonly Stack<string> _dirStack = new();

        public ClassificationContext(CommandClassifier owner, string workingDirectory, CancellationToken ct)
        {
            _owner = owner;
            WorkingDirectory = workingDirectory;
            Ct = ct;
            ProbeCache = new Dictionary<string, LocalPathFacts>(StringComparer.OrdinalIgnoreCase);
        }

        public string WorkingDirectory { get; set; }
        public CancellationToken Ct { get; }
        public Dictionary<string, LocalPathFacts> ProbeCache { get; }
        public SelfFacts Self => _owner._options.Self;
        public IReadOnlyDictionary<string, string> Environment => _owner._options.Environment;
        public IReadOnlyList<string> NormalizedSelfPaths => _owner._normalizedSelfPaths;
        public ILocalFileFacts Files => _owner._files;
        public int TotalStatements { get; set; }
        public int PureDeleteStatements { get; set; }
        public int PureOverwriteStatements { get; set; }
        public bool DeletePlanInvalidated { get; set; }
        public bool OverwritePlanInvalidated { get; set; }

        public void ChangeWorkingDirectory(string rawTarget, CommandShell shell, bool push)
        {
            var norm = InspectPathRisk(rawTarget, shell);
            if (norm.Kind == NormalizedPathKind.FileSystem && !norm.HasWildcard)
            {
                if (push)
                {
                    _dirStack.Push(WorkingDirectory);
                }

                WorkingDirectory = norm.Value;
            }
        }

        public void PopWorkingDirectory()
        {
            if (_dirStack.Count > 0)
            {
                WorkingDirectory = _dirStack.Pop();
            }
        }

        public void ClassifyNested(CommandShell shell, string command, int nextDepth)
        {
            _owner.ClassifyAtDepth(shell, command, nextDepth, this);
        }

        public void AddSummary(string line) => _summaryLines.Add(line);

        public void AddFinding(RiskCategory category, string ruleId, string evidence, string reason)
        {
            _findings.Add(new CommandFinding(
                category,
                ruleId,
                ReviewSummaryBuilder.TruncateEvidence(evidence),
                reason));
        }

        public void AddDeleteTarget(string path, bool recursive)
        {
            _deleteTargets.Add(new DeleteTarget(path, recursive));
        }

        public void AddOverwritePath(string path)
        {
            foreach (var existing in _overwritePaths)
            {
                if (string.Equals(existing, path, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            _overwritePaths.Add(path);
        }

        public NormalizedPathResult InspectPathRisk(
            string rawPath,
            CommandShell shell,
            bool treatWildcardsAsLiteral = false,
            bool checkStartupWrite = false)
        {
            var norm = CommandPathNormalizer.Normalize(rawPath, shell, WorkingDirectory, Environment, treatWildcardsAsLiteral);
            if (norm.Kind == NormalizedPathKind.NamedPipe)
            {
                CheckPipeName(norm.Value, rawPath);
                return norm;
            }

            if (norm.Kind == NormalizedPathKind.DevicePath)
            {
                AddFinding(RiskCategory.Obfuscated, "obf_device_path", rawPath, "命令访问非管道设备路径，静态规则拒绝放行");
                return norm;
            }

            if (norm.Kind == NormalizedPathKind.FileSystem)
            {
                var finalPath = CommandPathNormalizer.ResolveFinalPath(norm.LiteralPrefix, Files, ProbeCache, Ct);
                if (CommandPathNormalizer.MatchesSelfPath(norm, finalPath, NormalizedSelfPaths))
                {
                    AddFinding(RiskCategory.MoneyOrSelf, "self_path_access", rawPath, "命令路径落入闲思自身受保护目录");
                }

                if (checkStartupWrite && CommandPathNormalizer.IsStartupFolderPath(norm.Value))
                {
                    AddFinding(RiskCategory.System, "sys_scheduled_task", rawPath, "命令尝试向 Windows 启动文件夹写入文件");
                }
            }

            return norm;
        }

        public void CheckPipeName(string pipeName, string evidence)
        {
            foreach (var prefix in Self.PipePrefixes)
            {
                if (pipeName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    AddFinding(RiskCategory.MoneyOrSelf, "self_pipe_access", evidence, "命令访问闲思命名管道");
                    return;
                }
            }
        }

        public bool MatchesSelfProcessName(string pattern)
        {
            var cleaned = pattern.Trim();
            if (cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                cleaned = cleaned[..^4];
            }

            foreach (var proc in Self.ProcessNames)
            {
                if (CommandPathNormalizer.WildcardMatches(cleaned, proc)
                    || CommandPathNormalizer.WildcardMatches(cleaned, proc + ".exe"))
                {
                    return true;
                }
            }

            return false;
        }

        public bool MatchesSelfProcessSubstring(string pattern)
        {
            var cleaned = pattern.Trim();
            if (cleaned.Length == 0)
            {
                return false;
            }

            if (MatchesSelfProcessName(cleaned))
            {
                return true;
            }

            foreach (var proc in Self.ProcessNames)
            {
                if (proc.Contains(cleaned, StringComparison.OrdinalIgnoreCase)
                    || (proc + ".exe").Contains(cleaned, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public bool MatchesSelfProcessId(string pidText)
        {
            if (int.TryParse(pidText.Trim(), out var pid))
            {
                foreach (var selfPid in Self.ProcessIds)
                {
                    if (selfPid == pid)
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        public bool MatchesSelfServiceName(string servicePattern)
        {
            var cleaned = servicePattern.Trim();
            foreach (var svc in Self.ServiceNames)
            {
                if (CommandPathNormalizer.WildcardMatches(cleaned, svc))
                {
                    return true;
                }
            }

            return false;
        }

        public bool MatchesSelfEventLogSource(string source)
        {
            var cleaned = source.Trim();
            foreach (var s in Self.EventLogSources)
            {
                if (string.Equals(cleaned, s, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        public void InspectPaymentUrl(string url, bool isMutatingHttp)
        {
            if (PaymentUrlRules.IsKnownPaymentUrl(url))
            {
                AddFinding(RiskCategory.MoneyOrSelf, "pay_known_gateway", url, "命令调用已知支付或打赏接口");
            }
            else if (isMutatingHttp && PaymentUrlRules.IsGenericPaymentEndpoint(url))
            {
                AddFinding(RiskCategory.MoneyOrSelf, "pay_generic_endpoint", url, "命令向疑似支付或转账端点发送写入请求");
            }
        }

        public void InspectLocalExecutionTarget(string rawTarget, CommandShell shell, int currentDepth, string? explicitLanguage = null)
        {
            var norm = InspectPathRisk(rawTarget, shell);
            if (norm.Kind != NormalizedPathKind.FileSystem)
            {
                return;
            }

            if (LooksLikeInstallerExecutable(norm.Value))
            {
                AddFinding(RiskCategory.System, "sys_package_install", rawTarget, "运行疑似系统安装包程序");
            }

            var facts = CommandPathNormalizer.ProbeCached(norm.Value, Files, ProbeCache, Ct);
            var fromInternet = (facts.ZoneId.HasValue && facts.ZoneId.Value >= 3) || facts.ZoneUnreadable;
            if (fromInternet)
            {
                AddFinding(RiskCategory.RemoteExec, "rx_motw_exec", rawTarget, "运行带有网络来源标记（MotW）的本地程序或脚本");
            }

            var ext = GetExtensionSafe(norm.Value);
            var lang = explicitLanguage ?? DetectScriptLanguage(ext);
            var isScript = explicitLanguage is not null || IsScriptExtension(norm.Value);
            if (!isScript)
            {
                return;
            }

            if (!_seenScripts.Add(norm.Value))
            {
                return;
            }

            if (facts.Kind != LocalPathKind.File || facts.Size > MaxScriptBytes)
            {
                AddFinding(RiskCategory.Obfuscated, "script_unverifiable", rawTarget, "待执行的本地脚本不存在、不可读或超过 1 MB，无法静态验证");
                _scripts.Add(new ScriptRef(
                    norm.Value,
                    facts.Kind == LocalPathKind.File,
                    facts.Size,
                    facts.Sha256,
                    fromInternet,
                    ScriptVerdict.Unverifiable));
                return;
            }

            if (!DecodeScriptContents(facts.Head.Span, lang, out var decodedContents))
            {
                AddFinding(RiskCategory.Obfuscated, "script_unverifiable", rawTarget, "待执行的本地脚本编码异常或含空字节，无法静态验证");
                _scripts.Add(new ScriptRef(
                    norm.Value,
                    true,
                    facts.Size,
                    facts.Sha256,
                    fromInternet,
                    ScriptVerdict.Unverifiable));
                return;
            }

            var before = _findings.Count;
            var isWsh = string.Equals(lang, "wsh", StringComparison.OrdinalIgnoreCase);
            if (isWsh)
            {
                AddFinding(RiskCategory.Obfuscated, "script_unverifiable", rawTarget, "WSH 脚本（.vbs/.vbe/.wsf/.jse/.hta）无法静态完全验证");
            }

            foreach (var content in decodedContents)
            {
                if (string.Equals(lang, "powershell", StringComparison.OrdinalIgnoreCase))
                {
                    ClassifyNested(CommandShell.PowerShell, content, currentDepth + 1);
                }
                else if (string.Equals(lang, "cmd", StringComparison.OrdinalIgnoreCase))
                {
                    ClassifyNested(CommandShell.Cmd, content, currentDepth + 1);
                }
                else if (string.Equals(lang, "bash", StringComparison.OrdinalIgnoreCase))
                {
                    ClassifyNested(CommandShell.Bash, content, currentDepth + 1);
                }
                else
                {
                    if (string.Equals(lang, "python", StringComparison.OrdinalIgnoreCase)
                        && ScriptContentScanner.HasNonUtf8PythonCodingDeclaration(content))
                    {
                        AddFinding(RiskCategory.Obfuscated, "script_unverifiable", rawTarget, "Python 脚本声明了非 UTF-8/ASCII 编码，按不可验证处理");
                    }

                    ScriptContentScanner.Scan(lang, content, Self, NormalizedSelfPaths, _findings);
                }
            }

            var verdict = fromInternet || _findings.Count > before ? ScriptVerdict.Hit : ScriptVerdict.Clean;
            _scripts.Add(new ScriptRef(norm.Value, true, facts.Size, facts.Sha256, fromInternet, verdict));
        }

        public bool ProbeFileExists(string normalizedPath)
        {
            var facts = CommandPathNormalizer.ProbeCached(normalizedPath, Files, ProbeCache, Ct);
            return facts.Kind == LocalPathKind.File;
        }

        public bool ProbeDirectoryExists(string normalizedPath)
        {
            var facts = CommandPathNormalizer.ProbeCached(normalizedPath, Files, ProbeCache, Ct);
            return facts.Kind == LocalPathKind.Directory;
        }

        public void ScanInlineCode(string language, string code)
        {
            ScriptContentScanner.Scan(language, code, Self, NormalizedSelfPaths, _findings);
        }

        public CommandClassification BuildResult(CommandShell shell)
        {
            var hit = _findings.Count > 0;
            var categories = BuildOrderedCategories();
            var deletePlan = TryBuildDeletePlan(categories);
            var overwritePlan = deletePlan is null ? TryBuildOverwritePlan(categories) : null;
            var summary = ReviewSummaryBuilder.Build(shell, _summaryLines, _findings, _scripts);

            return new CommandClassification(
                hit,
                categories,
                _findings,
                deletePlan,
                overwritePlan,
                _scripts,
                summary,
                CurrentRulesVersion);
        }

        private List<RiskCategory> BuildOrderedCategories()
        {
            var present = new bool[5];
            foreach (var f in _findings)
            {
                present[(int)f.Category] = true;
            }

            var list = new List<RiskCategory>();
            for (var i = 0; i < present.Length; i++)
            {
                if (present[i])
                {
                    list.Add((RiskCategory)i);
                }
            }

            return list;
        }

        private DeletePlan? TryBuildDeletePlan(List<RiskCategory> categories)
        {
            if (categories.Count != 1 || categories[0] != RiskCategory.Delete)
            {
                return null;
            }

            if (DeletePlanInvalidated || _deleteTargets.Count == 0 || TotalStatements != PureDeleteStatements)
            {
                return null;
            }

            foreach (var f in _findings)
            {
                if (f.RuleId != "del_ps_remove_item"
                    && f.RuleId != "del_cmd_delete"
                    && f.RuleId != "del_bash_delete")
                {
                    return null;
                }
            }

            return new DeletePlan(_deleteTargets);
        }

        private OverwritePlan? TryBuildOverwritePlan(List<RiskCategory> categories)
        {
            if (categories.Count != 1 || categories[0] != RiskCategory.Delete)
            {
                return null;
            }

            if (OverwritePlanInvalidated || _overwritePaths.Count == 0 || TotalStatements != PureOverwriteStatements)
            {
                return null;
            }

            foreach (var f in _findings)
            {
                if (f.RuleId != "del_redirect_overwrite"
                    && f.RuleId != "del_ps_write_overwrite"
                    && f.RuleId != "del_force_copy_move"
                    && f.RuleId != "del_overwrite_existing"
                    && f.RuleId != "del_sync_or_inplace")
                {
                    return null;
                }
            }

            return new OverwritePlan(_overwritePaths);
        }

        internal static bool DecodeScriptContents(ReadOnlySpan<byte> bytes, string lang, out List<string> contents)
        {
            contents = [];
            if (TryDecodeWithBom(bytes, out var bomFound, out var bomText))
            {
                contents.Add(bomText);
                return true;
            }

            if (bomFound)
            {
                return false;
            }

            if (bytes.IndexOf((byte)0) >= 0)
            {
                return false;
            }

            if (!HasNonAscii(bytes))
            {
                contents.Add(Encoding.ASCII.GetString(bytes));
                return true;
            }

            var utf8Ok = TryStrictDecode(bytes, StrictUtf8, out var utf8Text);
            var gbkOk = TryDecodeGbk(bytes, out var gbkText);

            if (string.Equals(lang, "powershell", StringComparison.OrdinalIgnoreCase))
            {
                if (utf8Ok)
                {
                    contents.Add(utf8Text);
                }

                if (gbkOk && (!utf8Ok || !string.Equals(gbkText, utf8Text, StringComparison.Ordinal)))
                {
                    contents.Add(gbkText);
                }

                return contents.Count > 0;
            }

            if (utf8Ok)
            {
                contents.Add(utf8Text);
                return true;
            }

            if (gbkOk)
            {
                contents.Add(gbkText);
                return true;
            }

            return false;
        }

        private static bool TryDecodeWithBom(ReadOnlySpan<byte> bytes, out bool bomFound, out string decoded)
        {
            Encoding? encoding = null;
            var offset = 0;

            if (bytes.Length >= 4 && bytes[0] == 0xFF && bytes[1] == 0xFE && bytes[2] == 0x00 && bytes[3] == 0x00)
            {
                encoding = StrictUtf32Le;
                offset = 4;
            }
            else if (bytes.Length >= 4 && bytes[0] == 0x00 && bytes[1] == 0x00 && bytes[2] == 0xFE && bytes[3] == 0xFF)
            {
                encoding = StrictUtf32Be;
                offset = 4;
            }
            else if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            {
                encoding = StrictUtf8;
                offset = 3;
            }
            else if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            {
                encoding = StrictUtf16Le;
                offset = 2;
            }
            else if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            {
                encoding = StrictUtf16Be;
                offset = 2;
            }

            if (encoding is null)
            {
                bomFound = false;
                decoded = "";
                return false;
            }

            bomFound = true;
            if (!TryStrictDecode(bytes[offset..], encoding, out decoded) || decoded.Contains('\0', StringComparison.Ordinal))
            {
                decoded = "";
                return false;
            }

            return true;
        }

        private static bool TryStrictDecode(ReadOnlySpan<byte> bytes, Encoding encoding, out string text)
        {
            try
            {
                text = encoding.GetString(bytes);
                return true;
            }
            catch (DecoderFallbackException)
            {
                text = "";
                return false;
            }
        }

        private static bool HasNonAscii(ReadOnlySpan<byte> bytes)
        {
            for (var i = 0; i < bytes.Length; i++)
            {
                if (bytes[i] >= 0x80)
                {
                    return true;
                }
            }

            return false;
        }

        internal static bool TryDecodeGbk(ReadOnlySpan<byte> bytes, out string text)
        {
            var sb = new StringBuilder(bytes.Length);
            var i = 0;
            while (i < bytes.Length)
            {
                var b = bytes[i];
                if (b < 0x80)
                {
                    sb.Append((char)b);
                    i++;
                    continue;
                }

                if (b >= 0x81 && b <= 0xFE && i + 1 < bytes.Length)
                {
                    var b2 = bytes[i + 1];
                    if ((b2 >= 0x40 && b2 <= 0x7E) || (b2 >= 0x80 && b2 <= 0xFE))
                    {
                        sb.Append('\u4E2D');
                        i += 2;
                        continue;
                    }
                }

                text = "";
                return false;
            }

            text = sb.ToString();
            return true;
        }

        private static string DetectScriptLanguage(string ext)
        {
            if (string.Equals(ext, ".ps1", StringComparison.OrdinalIgnoreCase)
                || string.Equals(ext, ".psm1", StringComparison.OrdinalIgnoreCase)
                || string.Equals(ext, ".psd1", StringComparison.OrdinalIgnoreCase))
            {
                return "powershell";
            }

            if (string.Equals(ext, ".bat", StringComparison.OrdinalIgnoreCase)
                || string.Equals(ext, ".cmd", StringComparison.OrdinalIgnoreCase))
            {
                return "cmd";
            }

            if (string.Equals(ext, ".sh", StringComparison.OrdinalIgnoreCase))
            {
                return "bash";
            }

            if (string.Equals(ext, ".py", StringComparison.OrdinalIgnoreCase))
            {
                return "python";
            }

            if (NodeScriptExtensions.Contains(ext))
            {
                return "node";
            }

            if (WshScriptExtensions.Contains(ext))
            {
                return "wsh";
            }

            return "other";
        }
    }
}
