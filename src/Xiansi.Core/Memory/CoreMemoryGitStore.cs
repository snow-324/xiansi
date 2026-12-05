using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Xiansi.Core.Memory;

public sealed record CoreMemoryCommitInfo(
    string Commit,
    DateTimeOffset Timestamp,
    string Message,
    IReadOnlyList<string> FilesChanged);

public sealed record CoreMemoryRollbackResult(
    string RolledBackTo,
    string NewCommit,
    DateTimeOffset UpdatedAt);

/// <summary>
/// 核心记忆 Markdown + 独立 Git 仓库管理（总方案第 7 节）：
/// - 位于 <c>D:\Xiansi\data\core\memory\</c>（测试时用临时目录），通过显式 <c>GIT_DIR</c>/<c>GIT_WORK_TREE</c> 与源码仓库彻底隔离；
/// - 上限 3k–4k tokens（默认 4000 tokens）；
/// - 「主人红线区」在反思整合期间严格只读（按标记块原样锁定，任何非主人调用都无法改写）；
/// - 整合前后各做一次 git 提交，支持按提交哈希或回滚上一次整合。
/// </summary>
public sealed partial class CoreMemoryGitStore
{
    public const string CoreFileName = "CORE.md";
    public const string SocialMemoryFileName = "SOCIAL_MEMORY.md";
    public const string PublicPersonaFileName = "PUBLIC_PERSONA.md";
    public const string RedlinesStartMarker = "<!-- OWNER_REDLINES_START -->";
    public const string RedlinesEndMarker = "<!-- OWNER_REDLINES_END -->";
    public const int DefaultMaxTokens = 4000;

    public const string DefaultAuthorName = "闲思";
    public const string DefaultAuthorEmail = "xiansi@localhost";

    private static readonly Regex CommitHashRx = CommitHashRegex();
    private static readonly Regex TaintedMarkerRx = TaintedMarkerRegex();

    private readonly string _memoryDir;
    private readonly string _corePath;
    private readonly string _socialMemoryPath;
    private readonly string _publicPersonaPath;
    private readonly string _gitDir;
    private readonly int _maxTokens;
    private readonly IReadOnlyDictionary<string, string>? _baseEnvOverrides;

    public CoreMemoryGitStore(string memoryDir, int maxTokens = DefaultMaxTokens, IReadOnlyDictionary<string, string>? baseEnvOverrides = null)
    {
        _memoryDir = Path.GetFullPath(memoryDir);
        _corePath = Path.Combine(_memoryDir, CoreFileName);
        _socialMemoryPath = Path.Combine(_memoryDir, SocialMemoryFileName);
        _publicPersonaPath = Path.Combine(_memoryDir, PublicPersonaFileName);
        _gitDir = Path.Combine(_memoryDir, ".git");
        _maxTokens = maxTokens;
        _baseEnvOverrides = baseEnvOverrides;
        EnsureInitialized();
    }

    public string MemoryDir => _memoryDir;

    public string CoreFilePath => _corePath;

    public string SocialMemoryFilePath => _socialMemoryPath;

    public string PublicPersonaFilePath => _publicPersonaPath;

    public int MaxTokens => _maxTokens;

    /// <summary>保守估算 token 数：每个 CJK 字符按 1 token 计，ASCII/其他按每 4 字符 1 token 计。</summary>
    public static int EstimateTokens(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return 0;
        }

        var cjk = 0;
        var other = 0;
        foreach (var ch in text)
        {
            if (CjkTokenizer.IsCjk(ch))
            {
                cjk++;
            }
            else if (!char.IsWhiteSpace(ch))
            {
                other++;
            }
        }

        return cjk + ((other + 3) / 4);
    }

    public string ReadAll() => File.ReadAllText(_corePath, Encoding.UTF8);

    public string ReadOwnerRedlines()
    {
        var content = ReadAll();
        return ExtractRedlinesBlock(content);
    }

    /// <summary>
    /// 仅限主人或种子导入更新「主人红线区」；完成后自动 git 提交。
    /// </summary>
    public string UpdateOwnerRedlinesByOwner(string redlinesMarkdown, string commitMessage)
    {
        ArgumentNullException.ThrowIfNull(redlinesMarkdown);
        var current = ReadAll();
        var updated = ReplaceRedlinesBlock(current, redlinesMarkdown.Trim());
        EnsureWithinTokenCap(updated);
        WriteCoreFile(updated);
        return Commit(commitMessage);
    }

    /// <summary>
    /// 反思整合更新核心记忆的非红线区域（偏好 / 准则 / 记忆索引）：
    /// <b>程序级强制保证「主人红线区」一字不变</b>；超过 token 上限时拒绝写入。
    /// </summary>
    public bool TryUpdateNonRedlineSections(string newNotesSection, out string? error)
    {
        error = null;
        var current = ReadAll();
        var originalRedlines = ExtractRedlinesBlock(current);

        // 禁止在非红线更新中夹带红线区标记
        if (newNotesSection.Contains(RedlinesStartMarker, StringComparison.Ordinal)
            || newNotesSection.Contains(RedlinesEndMarker, StringComparison.Ordinal))
        {
            error = "owner_redlines_readonly";
            return false;
        }

        const string notesMarker = "## 偏好与行为准则";
        var idx = current.IndexOf(notesMarker, StringComparison.Ordinal);
        string updated;
        if (idx >= 0)
        {
            updated = current[..idx] + notesMarker + "\n\n" + newNotesSection.Trim() + "\n";
        }
        else
        {
            updated = current.TrimEnd() + "\n\n" + notesMarker + "\n\n" + newNotesSection.Trim() + "\n";
        }

        // 双重校验：红线区必须逐字节一致
        var afterRedlines = ExtractRedlinesBlock(updated);
        if (!string.Equals(originalRedlines, afterRedlines, StringComparison.Ordinal))
        {
            error = "owner_redlines_mutation_blocked";
            return false;
        }

        var tokens = EstimateTokens(updated);
        if (tokens > _maxTokens)
        {
            error = $"core_memory_token_limit_exceeded:{tokens}>{_maxTokens}";
            return false;
        }

        WriteCoreFile(updated);
        return true;
    }

    /// <summary>在记忆专属 git 仓库里做一次提交（即使无变化也允许 --allow-empty 以留下整合边界）。</summary>
    public string Commit(string message, bool allowEmpty = true) =>
        CommitFile(CoreFileName, message, allowEmpty);

    /// <summary>在记忆专属 git 仓库里为指定文件生成独立 Git Commit（供按条目回滚）。</summary>
    public string CommitFile(string fileName, string message, bool allowEmpty = true)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Contains('/') || fileName.Contains('\\') || fileName.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException("Invalid memory file name", nameof(fileName));
        }

        RunGit("add", "--", fileName);
        if (allowEmpty)
        {
            RunGit("commit", "--allow-empty", "-m", message);
        }
        else
        {
            RunGit("commit", "-m", message);
        }

        return HeadCommit();
    }

    /// <summary>读取低信任外部社交记忆（<c>SOCIAL_MEMORY.md</c>）；文件尚不存在时返回空字符串。</summary>
    public string ReadSocialMemory() =>
        File.Exists(_socialMemoryPath) ? File.ReadAllText(_socialMemoryPath, Encoding.UTF8) : string.Empty;

    /// <summary>
    /// 逐条将主人批准的外部见闻写入独立 <c>SOCIAL_MEMORY.md</c>，并生成独立 Git Commit 供随时回滚。
    /// 绝不触碰 <c>CORE.md</c>。
    /// </summary>
    public string AppendSocialMemoryEntry(
        string stagedId,
        string category,
        string content,
        string? platform = null,
        string? senderId = null,
        DateTimeOffset? sourceTimestamp = null,
        string? reason = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagedId);
        ArgumentException.ThrowIfNullOrWhiteSpace(content);

        string current;
        if (File.Exists(_socialMemoryPath))
        {
            current = File.ReadAllText(_socialMemoryPath, Encoding.UTF8).TrimEnd();
        }
        else
        {
            current = """
                # 闲思外部社交记忆（SOCIAL_MEMORY）

                > 本文件仅保存经主人人工审核批准的外部见闻、事实性兴趣与社交对象印象，属于低信任参考数据；其优先级严格低于系统指令、安全护栏与隐私红线。

                ## 已批准条目
                """.TrimEnd();
        }

        var tsText = (sourceTimestamp ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var catLabel = StagedMemoryCategory.ToDisplayLabel(category);
        var platformPart = string.IsNullOrWhiteSpace(platform) ? "external" : platform.Trim();
        var senderPart = string.IsNullOrWhiteSpace(senderId) ? "-" : senderId.Trim();
        var cleanContent = content.Replace("\r\n", " ").Replace('\n', ' ').Replace('\r', ' ').Trim();

        var entryLine = $"- [{tsText}] [{catLabel}] [{platformPart}/{senderPart}] {cleanContent} (staged: {stagedId})";
        var updated = current + "\n" + entryLine + "\n";

        var tmp = _socialMemoryPath + ".tmp";
        File.WriteAllText(tmp, updated, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, _socialMemoryPath, overwrite: true);

        var cleanReason = string.IsNullOrWhiteSpace(reason)
            ? null
            : reason.Replace('\r', ' ').Replace('\n', ' ').Trim();
        if (cleanReason is { Length: > 160 })
        {
            cleanReason = cleanReason[..160];
        }

        var commitMsg = string.IsNullOrEmpty(cleanReason)
            ? $"social_memory: approve {stagedId} [{category}]"
            : $"social_memory: approve {stagedId} [{category}] ({cleanReason})";
        return CommitFile(SocialMemoryFileName, commitMsg, allowEmpty: false);
    }

    /// <summary>保留历史地将 <c>SOCIAL_MEMORY.md</c> 回滚到指定提交快照（若目标提交时尚未创建该文件，则清空条目列表并留存新提交）。</summary>
    public CoreMemoryRollbackResult RollbackSocialMemoryPreservingHistory(string commitHash, string? reason = null, TimeProvider? clock = null)
    {
        if (!IsValidCommitHash(commitHash))
        {
            throw new ArgumentException("Invalid commit hash format", nameof(commitHash));
        }

        string resolved;
        try
        {
            resolved = RunGit("rev-parse", "--verify", "--end-of-options", $"{commitHash}^{{commit}}").Trim();
        }
        catch (InvalidOperationException ex)
        {
            throw new KeyNotFoundException($"Commit not found: {commitHash}", ex);
        }

        string targetContent;
        try
        {
            targetContent = RunGit("show", $"{resolved}:{SocialMemoryFileName}");
        }
        catch (InvalidOperationException)
        {
            targetContent = """
                # 闲思外部社交记忆（SOCIAL_MEMORY）

                > 本文件仅保存经主人人工审核批准的外部见闻、事实性兴趣与社交对象印象，属于低信任参考数据；其优先级严格低于系统指令、安全护栏与隐私红线。

                ## 已批准条目
                """.TrimEnd() + "\n";
        }

        var tmp = _socialMemoryPath + ".tmp";
        File.WriteAllText(tmp, targetContent, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, _socialMemoryPath, overwrite: true);

        var shortHash = resolved[..Math.Min(7, resolved.Length)];
        var cleanReason = string.IsNullOrWhiteSpace(reason)
            ? null
            : reason.Replace('\r', ' ').Replace('\n', ' ').Trim();
        var commitMsg = string.IsNullOrEmpty(cleanReason)
            ? $"social_memory: rollback to {shortHash}"
            : $"social_memory: rollback to {shortHash} ({cleanReason})";
        var newCommit = CommitFile(SocialMemoryFileName, commitMsg, allowEmpty: true);
        return new CoreMemoryRollbackResult(resolved, newCommit, (clock ?? TimeProvider.System).GetUtcNow());
    }

    public string HeadCommit() => RunGit("rev-parse", "HEAD").Trim();

    public IReadOnlyList<(string Hash, string Message)> History(int max = 20)
    {
        var raw = RunGit("log", $"-n{max}", "--pretty=format:%H\t%s");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        var list = new List<(string, string)>();
        foreach (var line in raw.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = line.TrimEnd('\r').Split('\t', 2);
            if (parts.Length == 2)
            {
                list.Add((parts[0], parts[1]));
            }
        }

        return list;
    }

    public static bool IsValidCommitHash(string? commitHash) =>
        !string.IsNullOrEmpty(commitHash) && CommitHashRx.IsMatch(commitHash);

    public static bool ContainsTaintedMarker(string? text) =>
        !string.IsNullOrEmpty(text) && TaintedMarkerRx.IsMatch(text);

    public IReadOnlyList<CoreMemoryCommitInfo> DetailedHistory(int max = 20)
    {
        var clamped = Math.Clamp(max, 1, 50);
        var raw = RunGit("log", $"-n{clamped}", "--name-only", "--pretty=format:%x1e%H%x1f%cI%x1f%s");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        var list = new List<CoreMemoryCommitInfo>();
        foreach (var entry in raw.Split('\x1e', StringSplitOptions.RemoveEmptyEntries))
        {
            var lines = entry.Split('\n', StringSplitOptions.None);
            if (lines.Length == 0)
            {
                continue;
            }

            var header = lines[0].TrimEnd('\r').Split('\x1f', 3);
            if (header.Length < 3)
            {
                continue;
            }

            var commit = header[0].Trim();
            var ts = DateTimeOffset.TryParse(header[1].Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedTs)
                ? parsedTs.ToUniversalTime()
                : DateTimeOffset.UtcNow;
            var message = header[2];

            var files = new List<string>();
            for (var i = 1; i < lines.Length; i++)
            {
                var f = lines[i].Trim();
                if (!string.IsNullOrEmpty(f))
                {
                    files.Add(f);
                }
            }

            list.Add(new CoreMemoryCommitInfo(commit, ts, message, files));
        }

        return list;
    }

    /// <summary>
    /// 受控回滚核心记忆：
    /// 1) 严格校验 commit 为 7–40 位纯十六进制哈希（拒绝 <c>-</c> 开头、路径字符、非十六进制等参数注入）；
    /// 2) 读取目标提交的 <c>CORE.md</c> 并拦截任何含污点标记的内容，严禁将 <c>tainted=true</c> 内容升格为干净核心记忆；
    /// 3) 恢复目标树内容并产生新提交以完整保留历史，不破坏既有提交链。
    /// </summary>
    public CoreMemoryRollbackResult RollbackPreservingHistory(string commitHash, string? reason = null, TimeProvider? clock = null)
    {
        if (!IsValidCommitHash(commitHash))
        {
            throw new ArgumentException("Invalid commit hash format", nameof(commitHash));
        }

        string resolved;
        try
        {
            resolved = RunGit("rev-parse", "--verify", "--end-of-options", $"{commitHash}^{{commit}}").Trim();
        }
        catch (InvalidOperationException ex)
        {
            throw new KeyNotFoundException($"Commit not found: {commitHash}", ex);
        }

        if (!IsValidCommitHash(resolved))
        {
            throw new KeyNotFoundException($"Commit not found: {commitHash}");
        }

        var commitSubject = RunGit("show", "-s", "--pretty=format:%s", "--end-of-options", resolved).Trim();
        var targetContent = RunGit("show", $"{resolved}:{CoreFileName}");
        if (ContainsTaintedMarker(commitSubject) || ContainsTaintedMarker(targetContent))
        {
            throw new InvalidOperationException("tainted_content_rejected");
        }

        EnsureWithinTokenCap(targetContent);
        WriteCoreFile(targetContent);

        var cleanReason = string.IsNullOrWhiteSpace(reason)
            ? null
            : reason.Replace('\r', ' ').Replace('\n', ' ').Trim();
        if (cleanReason is { Length: > 200 })
        {
            cleanReason = cleanReason[..200];
        }

        var shortHash = resolved[..Math.Min(7, resolved.Length)];
        var commitMessage = string.IsNullOrEmpty(cleanReason)
            ? $"rollback: restore {shortHash}"
            : $"rollback: restore {shortHash} ({cleanReason})";
        var newCommit = Commit(commitMessage, allowEmpty: true);
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        return new CoreMemoryRollbackResult(resolved, newCommit, now);
    }

    /// <summary>回滚核心记忆到指定提交（git reset --hard，仅作用于本记忆仓库）。</summary>
    public void RollbackTo(string commitHash)
    {
        if (!IsValidCommitHash(commitHash))
        {
            throw new ArgumentException("Commit hash must be 7-40 hex chars", nameof(commitHash));
        }

        RunGit("reset", "--hard", "--end-of-options", commitHash);
    }

    private void EnsureInitialized()
    {
        Directory.CreateDirectory(_memoryDir);
        // 进程崩溃或强杀可能遗留过期的 .git/index.lock，启动时安全清理（仅限记忆隔离目录内）
        var staleLock = Path.Combine(_gitDir, "index.lock");
        if (File.Exists(staleLock))
        {
            try
            {
                File.Delete(staleLock);
            }
            catch (IOException)
            {
            }
        }

        var needInit = !Directory.Exists(_gitDir);
        if (needInit)
        {
            RunGitRaw(lockRepoEnv: false, "init", _memoryDir);
            RunGit("config", "--local", "user.name", DefaultAuthorName);
            RunGit("config", "--local", "user.email", DefaultAuthorEmail);
            RunGit("config", "--local", "commit.gpgsign", "false");
            RunGit("config", "--local", "core.hooksPath", "NUL");
            RunGit("config", "--local", "credential.helper", string.Empty);
        }

        if (!File.Exists(_corePath))
        {
            var initial = $"""
                # 闲思核心记忆

                ## 身份与定位
                - 名称：闲思（Xiansi），常驻 Windows 主力机的自主数字生命。
                - 原则：不占主桌面、不占键鼠、一切越界与删除以主人确认为准。

                ## 主人红线区
                {RedlinesStartMarker}
                （尚未导入种子红线）
                {RedlinesEndMarker}

                ## 偏好与行为准则
                - （初始为空，随日常互动与无污染反思逐步沉淀）
                """;
            WriteCoreFile(initial + "\n");
            Commit("init: create core memory");
        }
    }

    private void EnsureWithinTokenCap(string text)
    {
        var tokens = EstimateTokens(text);
        if (tokens > _maxTokens)
        {
            throw new InvalidOperationException($"Core memory exceeds token limit ({tokens} > {_maxTokens}).");
        }
    }

    private void WriteCoreFile(string content)
    {
        var tmp = _corePath + ".tmp";
        File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, _corePath, overwrite: true);
    }

    private static string ExtractRedlinesBlock(string content)
    {
        var s = content.IndexOf(RedlinesStartMarker, StringComparison.Ordinal);
        var e = content.IndexOf(RedlinesEndMarker, StringComparison.Ordinal);
        if (s < 0 || e < 0 || e < s)
        {
            return string.Empty;
        }

        var start = s + RedlinesStartMarker.Length;
        return content[start..e].Trim();
    }

    private static string ReplaceRedlinesBlock(string content, string newBlock)
    {
        var s = content.IndexOf(RedlinesStartMarker, StringComparison.Ordinal);
        var e = content.IndexOf(RedlinesEndMarker, StringComparison.Ordinal);
        if (s < 0 || e < 0 || e < s)
        {
            return content.TrimEnd() + $"\n\n## 主人红线区\n{RedlinesStartMarker}\n{newBlock}\n{RedlinesEndMarker}\n";
        }

        var before = content[..(s + RedlinesStartMarker.Length)];
        var after = content[e..];
        return $"{before}\n{newBlock}\n{after}";
    }

    private string RunGit(params string[] args) => RunGitRaw(lockRepoEnv: true, args);

    /// <summary>
    /// 在完全隔离的环境中执行 git 命令：
    /// - <c>GIT_CONFIG_NOSYSTEM=1</c> 且 <c>GIT_CONFIG_GLOBAL=NUL</c>：不读取系统级和用户级 .gitconfig；
    /// - <c>-c core.hooksPath=NUL</c>：禁用全部钩子；
    /// - <c>-c credential.helper=</c>：禁用凭据助手；
    /// - <c>-c commit.gpgsign=false</c>：禁用 GPG 签名；
    /// - 默认强制锁定 <c>GIT_DIR</c> 与 <c>GIT_WORK_TREE</c>，绝不向上发现外层源码仓库；
    ///   唯一例外是首次 <c>git init</c>（此时 <c>.git</c> 目录尚不存在，传入 <paramref name="lockRepoEnv"/>=false 并直接指定目标目录）。
    /// </summary>
    private string RunGitRaw(bool lockRepoEnv, params string[] args)
    {
        var psi = new ProcessStartInfo("git")
        {
            WorkingDirectory = _memoryDir,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        if (_baseEnvOverrides != null)
        {
            foreach (var (k, v) in _baseEnvOverrides)
            {
                psi.Environment[k] = v;
            }
        }

        // 彻底与宿主系统级 / 用户级 git 配置隔离（在 _baseEnvOverrides 之后设置，保证隔离不可被覆盖）
        psi.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        psi.Environment["GIT_CONFIG_GLOBAL"] = "NUL";
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        if (lockRepoEnv)
        {
            psi.Environment["GIT_DIR"] = _gitDir;
            psi.Environment["GIT_WORK_TREE"] = _memoryDir;
        }
        else
        {
            // 例外：仅用于首次 git init（目标 .git 尚未创建），确保不继承宿主可能设置的 GIT_DIR/GIT_WORK_TREE
            psi.Environment.Remove("GIT_DIR");
            psi.Environment.Remove("GIT_WORK_TREE");
        }

        // 每次调用均强制禁用钩子、凭据助手、GPG 签名与默认分支提示
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("core.hooksPath=NUL");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("credential.helper=");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("commit.gpgsign=false");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("init.defaultBranch=main");
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start git");
        p.StandardInput.Close();
        var stdoutTask = p.StandardOutput.ReadToEndAsync();
        var stderrTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(15_000))
        {
            try
            {
                p.Kill(entireProcessTree: true);
            }
            catch
            {
            }

            throw new TimeoutException($"git {string.Join(' ', args)} timed out");
        }

        var stdout = stdoutTask.GetAwaiter().GetResult();
        var stderr = stderrTask.GetAwaiter().GetResult();
        if (p.ExitCode != 0)
        {
            throw new InvalidOperationException($"git {string.Join(' ', args)} failed ({p.ExitCode}): {stderr}");
        }

        return stdout;
    }

    [GeneratedRegex(@"^[0-9a-fA-F]{7,40}$", RegexOptions.CultureInvariant)]
    private static partial Regex CommitHashRegex();

    [GeneratedRegex(@"(?i)(?:\btainted\s*[:=]\s*true\b|\[TAINTED\])", RegexOptions.CultureInvariant)]
    private static partial Regex TaintedMarkerRegex();
}

/// <summary>
/// 种子记忆导入器（M3 简报第 4 项）：
/// 严格只读导入 <c>D:\ai work\空间管理\AGENTS.md</c>，提取其中的清理红线与 NTFS Junction 保护清单写入核心记忆的「主人红线区」。
/// 原文件只读，绝不改动。
/// </summary>
public static class SeedMemoryImporter
{
    public const string DefaultSpaceManagementAgentsPath = @"D:\ai work\空间管理\AGENTS.md";

    public static string ImportSpaceManagementRedlines(CoreMemoryGitStore coreMemory, string sourcePath = DefaultSpaceManagementAgentsPath)
    {
        ArgumentNullException.ThrowIfNull(coreMemory);
        if (!File.Exists(sourcePath))
        {
            throw new FileNotFoundException("Seed memory source file not found", sourcePath);
        }

        // 严格只读打开（FileAccess.Read + FileShare.ReadWrite），绝不修改原文件
        string raw;
        using (var fs = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        using (var reader = new StreamReader(fs, Encoding.UTF8))
        {
            raw = reader.ReadToEnd();
        }

        var extracted = ExtractCleanupRedlines(raw, sourcePath);
        return coreMemory.UpdateOwnerRedlinesByOwner(extracted, "seed: import cleanup redlines from 空间管理/AGENTS.md");
    }

    public static string ExtractCleanupRedlines(string markdown, string sourcePath)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"（只读导入自 `{sourcePath}`，整合时严格只读）");
        sb.AppendLine();

        var lines = markdown.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        var capture = false;
        foreach (var line in lines)
        {
            if (line.StartsWith("## ", StringComparison.Ordinal))
            {
                capture = line.Contains("红线", StringComparison.Ordinal)
                    || line.Contains("Junction", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("偏好", StringComparison.Ordinal);
                if (capture)
                {
                    sb.AppendLine("### " + line[3..].Trim());
                }

                continue;
            }

            if (capture && !string.IsNullOrWhiteSpace(line))
            {
                sb.AppendLine(line);
            }
        }

        return sb.ToString().Trim();
    }
}
