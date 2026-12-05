using System.Text;
using System.Text.RegularExpressions;

namespace Xiansi.Core.Memory;

public sealed record PublicPersonaSnapshot(
    string Content,
    string Source,
    int TokenEstimate,
    DateTimeOffset UpdatedAt,
    string? CommitHash = null);

/// <summary>
/// 对外人设脱敏投影器（M9 Phase 1）：
/// 默认从 <c>user_prompt.md</c> 脱敏投影生成 <c>PUBLIC_PERSONA.md</c>，
/// 彻底剥离主人真实姓名、学校、城市、本地路径、私密项目、联系方式与密钥等隐私信息。
/// </summary>
public static partial class PublicPersonaSanitizer
{
    public const string DefaultHeader = "# 闲思对外人设（PUBLIC_PERSONA）";

    public const string FallbackSafePersona = """
        # 闲思对外人设（PUBLIC_PERSONA）

        > 本文件用于 B 站等公开外部渠道，已与主机核心记忆隔离，不含主人真实姓名、学校、城市、本地路径与私密项目。

        - 公开身份：闲思（Xiansi），一位常驻个人桌面、对科技、二次元与创作保持好奇心的自主数字生命。
        - 对外风格：轻松、真诚、友善、接地气，避免说教与僵硬官腔。
        - 隐私边界：绝不透露主人真实姓名、就读学校、所在城市、本机路径、私密项目名称或任何账号密钥。
        """;

    /// <summary>
    /// 从原始 <c>user_prompt</c> 脱敏投影生成对外人设文本。
    /// 任何命中隐私字段/本地路径/私密项目/密钥的行都会被整行剔除或脱敏替换。
    /// </summary>
    public static string ProjectFromUserPrompt(string? userPrompt, IEnumerable<string>? extraPrivacyTerms = null)
    {
        if (string.IsNullOrWhiteSpace(userPrompt))
        {
            return FallbackSafePersona.Trim() + "\n";
        }

        var extraTerms = (extraPrivacyTerms ?? [])
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Select(t => t.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var keptLines = new List<string>();
        foreach (var rawLine in userPrompt.Replace("\r\n", "\n").Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                if (keptLines.Count > 0 && !string.IsNullOrEmpty(keptLines[^1]))
                {
                    keptLines.Add(string.Empty);
                }

                continue;
            }

            // 跳过原标题行（统一使用对外人设标题）
            if (trimmed.StartsWith("# ", StringComparison.Ordinal))
            {
                continue;
            }

            // 整行剔除明确包含隐私字段标签、私密项目、真实姓名、学校、城市或本地路径的行
            if (ContainsSensitiveLine(trimmed, extraTerms))
            {
                continue;
            }

            // 行内二次兜底脱敏：清除可能残留的路径、邮箱、手机号、密钥片段
            var sanitized = ScrubInlineTokens(trimmed, extraTerms);
            if (!string.IsNullOrWhiteSpace(sanitized))
            {
                keptLines.Add(sanitized);
            }
        }

        while (keptLines.Count > 0 && string.IsNullOrWhiteSpace(keptLines[^1]))
        {
            keptLines.RemoveAt(keptLines.Count - 1);
        }

        if (keptLines.Count == 0)
        {
            return FallbackSafePersona.Trim() + "\n";
        }

        var sb = new StringBuilder();
        sb.AppendLine(DefaultHeader);
        sb.AppendLine();
        sb.AppendLine("> 本文件由用户提示词脱敏投影生成，仅用于公开外部渠道，不含主人真实姓名、学校、城市、本地路径与私密项目。");
        sb.AppendLine();
        foreach (var line in keptLines)
        {
            sb.AppendLine(line);
        }

        return sb.ToString().TrimEnd() + "\n";
    }

    /// <summary>对外渠道加载时的二次防线脱敏（即使文件被手动编辑，也剥离明显的本地路径与密钥片段）。</summary>
    public static string SanitizeForExternalPrompt(string? content, IEnumerable<string>? extraPrivacyTerms = null)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return FallbackSafePersona.Trim();
        }

        var extraTerms = (extraPrivacyTerms ?? [])
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Select(t => t.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var sb = new StringBuilder();
        foreach (var rawLine in content.Replace("\r\n", "\n").Split('\n'))
        {
            var cleaned = ScrubInlineTokens(rawLine, extraTerms);
            sb.AppendLine(cleaned);
        }

        return sb.ToString().Trim();
    }

    private static bool ContainsSensitiveLine(string line, List<string> extraTerms)
    {
        if (SensitiveFieldLabelRegex().IsMatch(line)
            || SchoolMentionRegex().IsMatch(line)
            || CityMentionRegex().IsMatch(line)
            || LocalPathRegex().IsMatch(line)
            || PrivateProjectRegex().IsMatch(line)
            || SecretTokenRegex().IsMatch(line))
        {
            return true;
        }

        foreach (var term in extraTerms)
        {
            if (line.Contains(term, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string ScrubInlineTokens(string line, List<string> extraTerms)
    {
        var s = LocalPathRegex().Replace(line, "[已脱敏路径]");
        s = SecretTokenRegex().Replace(s, "[已脱敏密钥]");
        s = EmailRegex().Replace(s, "[已脱敏邮箱]");
        s = PhoneRegex().Replace(s, "[已脱敏号码]");
        foreach (var term in extraTerms)
        {
            s = s.Replace(term, "[已脱敏]", StringComparison.OrdinalIgnoreCase);
        }

        return s;
    }

    [GeneratedRegex(
        @"(?i)(?:真实姓名|主人姓名|姓名|真名|学校|就读|学院|大学|所在城市|城市|坐标|居住地|籍贯|家庭住址|住址|本地路径|工作目录|数据目录|私密项目|保密项目|内部项目|私有仓库|real\s*name|school|university|college|city|location|home\s*address|local\s*path|private\s*project)\s*[:：=]",
        RegexOptions.CultureInvariant)]
    private static partial Regex SensitiveFieldLabelRegex();

    [GeneratedRegex(
        @"(?:就读于|毕业于|在校于)[^\s，。；、]{2,20}|[\u4e00-\u9fa5]{2,12}(?:大学|学院|中学|高中|小学|研究院)",
        RegexOptions.CultureInvariant)]
    private static partial Regex SchoolMentionRegex();

    [GeneratedRegex(
        @"(?:住在|位于|常驻|坐标|来自|身处|在)[\u4e00-\u9fa5]{2,8}(?:市|省|自治区|特别行政区|区)|(?:北京|上海|广州|深圳|武汉|杭州|成都|南京|重庆|西安|苏州|天津|长沙|郑州|合肥|厦门|青岛|大连|沈阳|哈尔滨|昆明|贵阳|南宁|福州|济南|太原|石家庄|南昌|长春|兰州|海口|吉隆坡)(?:市|区)?",
        RegexOptions.CultureInvariant)]
    private static partial Regex CityMentionRegex();

    [GeneratedRegex(
        @"(?:[A-Za-z]:\\[^\s""'<>|]+|\\\\[A-Za-z0-9_.-]+\\[^\s""'<>|]+|/(?:Users|home|root|etc|var|opt|mnt)/[^\s""'<>|]+|%[A-Za-z0-9_]+%\\[^\s""'<>|]+)",
        RegexOptions.CultureInvariant)]
    private static partial Regex LocalPathRegex();

    [GeneratedRegex(
        @"(?i)(?:私密项目|保密项目|未公开项目|私人项目|内部项目|private\s+project|secret\s+project)",
        RegexOptions.CultureInvariant)]
    private static partial Regex PrivateProjectRegex();

    [GeneratedRegex(
        @"(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        RegexOptions.CultureInvariant)]
    private static partial Regex SecretTokenRegex();

    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"(?<!\d)1[3-9]\d{9}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex PhoneRegex();
}

/// <summary>
/// 对外人设存储（<c>PUBLIC_PERSONA.md</c>，存放于隔离记忆仓库目录内）：
/// 首次读取时若文件尚不存在，默认从 <c>user_prompt.md</c>（或默认提示词）脱敏投影生成；
/// 支持通过 <c>persona.public.get</c> / <c>persona.public.set</c> 读写并留存独立 Git 提交。
/// </summary>
public sealed class PublicPersonaStore
{
    public const int MaxChars = 8000;

    private readonly CoreMemoryGitStore _gitStore;
    private readonly string? _userPromptPath;
    private readonly string _fallbackUserPrompt;
    private readonly TimeProvider _clock;
    private readonly IReadOnlyList<string> _extraPrivacyTerms;

    public PublicPersonaStore(
        CoreMemoryGitStore gitStore,
        string? userPromptPath = null,
        TimeProvider? clock = null,
        string? fallbackUserPrompt = null,
        IEnumerable<string>? extraPrivacyTerms = null)
    {
        _gitStore = gitStore;
        _userPromptPath = userPromptPath;
        _clock = clock ?? TimeProvider.System;
        _fallbackUserPrompt = fallbackUserPrompt ?? string.Empty;
        _extraPrivacyTerms = extraPrivacyTerms?.Where(s => !string.IsNullOrWhiteSpace(s)).ToList() ?? [];
    }

    public string FilePath => _gitStore.PublicPersonaFilePath;

    public PublicPersonaSnapshot Get()
    {
        if (File.Exists(FilePath))
        {
            var existing = File.ReadAllText(FilePath, Encoding.UTF8);
            var updatedAt = new DateTimeOffset(File.GetLastWriteTimeUtc(FilePath), TimeSpan.Zero);
            return new PublicPersonaSnapshot(
                existing,
                Source: "file",
                TokenEstimate: CoreMemoryGitStore.EstimateTokens(existing),
                UpdatedAt: updatedAt);
        }

        // 首次访问时自动从 user_prompt 脱敏投影生成 PUBLIC_PERSONA.md
        var projected = ProjectDefaultFromUserPrompt();
        WriteAtomic(projected);
        return new PublicPersonaSnapshot(
            projected,
            Source: "projected_default",
            TokenEstimate: CoreMemoryGitStore.EstimateTokens(projected),
            UpdatedAt: _clock.GetUtcNow());
    }

    public PublicPersonaSnapshot Set(string content, string? reason = null)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            throw new ArgumentException("PUBLIC_PERSONA.md 内容不能为空", nameof(content));
        }

        var normalized = content.Replace("\r\n", "\n").Trim();
        if (normalized.Length > MaxChars)
        {
            throw new ArgumentException($"PUBLIC_PERSONA.md 内容长度不能超过 {MaxChars} 字符", nameof(content));
        }

        WriteAtomic(normalized + "\n");
        var cleanReason = string.IsNullOrWhiteSpace(reason)
            ? null
            : reason.Replace('\r', ' ').Replace('\n', ' ').Trim();
        if (cleanReason is { Length: > 160 })
        {
            cleanReason = cleanReason[..160];
        }

        var commitMsg = string.IsNullOrEmpty(cleanReason)
            ? "persona: update PUBLIC_PERSONA.md"
            : $"persona: update PUBLIC_PERSONA.md ({cleanReason})";
        var commit = _gitStore.CommitFile(CoreMemoryGitStore.PublicPersonaFileName, commitMsg, allowEmpty: true);

        return new PublicPersonaSnapshot(
            normalized + "\n",
            Source: "file",
            TokenEstimate: CoreMemoryGitStore.EstimateTokens(normalized),
            UpdatedAt: _clock.GetUtcNow(),
            CommitHash: commit);
    }

    public PublicPersonaSnapshot ResetFromUserPrompt(string? reason = null)
    {
        var projected = ProjectDefaultFromUserPrompt();
        WriteAtomic(projected);
        var commitMsg = string.IsNullOrWhiteSpace(reason)
            ? "persona: reset PUBLIC_PERSONA.md from sanitized user_prompt"
            : $"persona: reset PUBLIC_PERSONA.md ({reason.Replace('\r', ' ').Replace('\n', ' ').Trim()})";
        var commit = _gitStore.CommitFile(CoreMemoryGitStore.PublicPersonaFileName, commitMsg, allowEmpty: true);
        return new PublicPersonaSnapshot(
            projected,
            Source: "projected_default",
            TokenEstimate: CoreMemoryGitStore.EstimateTokens(projected),
            UpdatedAt: _clock.GetUtcNow(),
            CommitHash: commit);
    }

    /// <summary>供 B 站等外部渠道周期读取：确保已生成且经二次防线脱敏。</summary>
    public string ReadForExternalChannel()
    {
        var snap = Get();
        return PublicPersonaSanitizer.SanitizeForExternalPrompt(snap.Content, _extraPrivacyTerms);
    }

    private string ProjectDefaultFromUserPrompt()
    {
        string raw = _fallbackUserPrompt;
        if (!string.IsNullOrWhiteSpace(_userPromptPath) && File.Exists(_userPromptPath))
        {
            try
            {
                raw = File.ReadAllText(_userPromptPath, Encoding.UTF8);
            }
            catch (IOException)
            {
            }
        }

        return PublicPersonaSanitizer.ProjectFromUserPrompt(raw, _extraPrivacyTerms);
    }

    private void WriteAtomic(string content)
    {
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmp, FilePath, overwrite: true);
    }
}
