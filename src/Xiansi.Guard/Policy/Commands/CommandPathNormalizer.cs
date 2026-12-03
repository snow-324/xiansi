using System.Text;

namespace Xiansi.Guard.Policy.Commands;

internal enum NormalizedPathKind
{
    FileSystem,
    Registry,
    NonFileSystem,
    Url,
    NamedPipe,
    DevicePath,
    UncPath,
    PosixVirtual,
    NullDevice,
}

internal sealed record NormalizedPathResult(
    NormalizedPathKind Kind,
    string Value,
    bool HasWildcard,
    string LiteralPrefix);

internal static class CommandPathNormalizer
{
    private static readonly string[] NonFsDrives =
    [
        "Env:", "Variable:", "Function:", "Alias:", "Cert:", "WSMan:",
    ];

    private static readonly string[] RegistryPrefixes =
    [
        "HKLM:", "HKCU:", "HKCR:", "HKU:", "HKCC:",
        "HKLM\\", "HKCU\\", "HKCR\\", "HKU\\", "HKCC\\",
        "HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER", "HKEY_CLASSES_ROOT", "HKEY_USERS", "HKEY_CURRENT_CONFIG",
        "Registry::",
    ];

    private static readonly string[] AutostartRegistrySegments =
    [
        "\\Run",
        "\\RunOnce",
        "\\RunServices",
        "\\Winlogon",
        "\\Image File Execution Options",
        "\\Policies",
        "\\Shell Folders",
        "\\User Shell Folders",
        "\\StartupApproved",
    ];

    public static NormalizedPathResult Normalize(
        string raw,
        CommandShell shell,
        string workingDirectory,
        IReadOnlyDictionary<string, string> env,
        bool treatWildcardsAsLiteral = false)
    {
        var s = raw.Trim();
        if (s.Length == 0)
        {
            return new NormalizedPathResult(NormalizedPathKind.NonFileSystem, "", false, "");
        }

        if (IsUrl(s))
        {
            return new NormalizedPathResult(NormalizedPathKind.Url, s, false, s);
        }

        if (IsNullDevice(s))
        {
            return new NormalizedPathResult(NormalizedPathKind.NullDevice, s, false, s);
        }

        if (TryExtractPipeName(s, out var pipeName))
        {
            return new NormalizedPathResult(NormalizedPathKind.NamedPipe, pipeName, false, pipeName);
        }

        if (IsNonPipeDevicePath(s))
        {
            return new NormalizedPathResult(NormalizedPathKind.DevicePath, s, false, s);
        }

        if (s.StartsWith("\\\\?\\", StringComparison.Ordinal))
        {
            s = s[4..];
        }

        if (IsUncPath(s))
        {
            return new NormalizedPathResult(NormalizedPathKind.UncPath, s.Replace('/', '\\'), false, s);
        }

        if (IsRegistryPath(s))
        {
            return new NormalizedPathResult(NormalizedPathKind.Registry, s, false, s);
        }

        if (IsNonFsDrive(s))
        {
            return new NormalizedPathResult(NormalizedPathKind.NonFileSystem, s, false, s);
        }

        s = PreprocessShellPath(s, shell, env, out var isPosixVirtual);
        if (isPosixVirtual)
        {
            return new NormalizedPathResult(NormalizedPathKind.PosixVirtual, s, false, s);
        }

        s = StripAdsSuffix(s);
        if (IsDriveRelative(s))
        {
            var unifiedRel = s.Replace('/', '\\');
            if (IsDriveAbsolute(workingDirectory)
                && char.ToUpperInvariant(unifiedRel[0]) == char.ToUpperInvariant(workingDirectory[0]))
            {
                s = unifiedRel[2..];
            }
            else
            {
                var driveRoot = $"{char.ToUpperInvariant(unifiedRel[0])}:\\";
                return new NormalizedPathResult(NormalizedPathKind.FileSystem, driveRoot, true, driveRoot);
            }
        }

        var normalized = CollapseAndClean(s, workingDirectory);
        var hasWildcard = !treatWildcardsAsLiteral && ContainsWildcard(normalized, shell == CommandShell.PowerShell);
        var literalPrefix = hasWildcard ? ExtractLiteralPrefix(normalized, shell == CommandShell.PowerShell) : normalized;
        return new NormalizedPathResult(NormalizedPathKind.FileSystem, normalized, hasWildcard, literalPrefix);
    }

    public static string NormalizeAbsolute(string path)
    {
        var s = path.Trim();
        if (s.StartsWith("\\\\?\\", StringComparison.Ordinal))
        {
            s = s[4..];
        }

        s = StripAdsSuffix(s);
        return CollapseAndClean(s, "");
    }

    public static string? ResolveFinalPath(
        string normalizedPath,
        ILocalFileFacts files,
        Dictionary<string, LocalPathFacts> cache,
        CancellationToken ct)
    {
        if (!IsDriveAbsolute(normalizedPath))
        {
            return null;
        }

        var suffix = new List<string>();
        var current = normalizedPath;
        while (true)
        {
            var facts = ProbeCached(current, files, cache, ct);
            if (facts.Kind != LocalPathKind.Missing && facts.FinalPath is not null)
            {
                var baseFinal = NormalizeAbsolute(facts.FinalPath);
                if (suffix.Count == 0)
                {
                    return baseFinal;
                }

                suffix.Reverse();
                return CombineSegments(baseFinal, suffix);
            }

            if (current.Length <= 3)
            {
                return null;
            }

            var lastSlash = current.LastIndexOf('\\');
            suffix.Add(current[(lastSlash + 1)..]);
            current = lastSlash == 2 ? current[..3] : current[..lastSlash];
        }
    }

    public static LocalPathFacts ProbeCached(
        string fullPath,
        ILocalFileFacts files,
        Dictionary<string, LocalPathFacts> cache,
        CancellationToken ct)
    {
        if (cache.TryGetValue(fullPath, out var existing))
        {
            return existing;
        }

        var probed = files.Probe(fullPath, ct);
        cache[fullPath] = probed;
        return probed;
    }

    public static bool MatchesSelfPath(
        NormalizedPathResult path,
        string? finalPath,
        IReadOnlyList<string> normalizedSelfPaths)
    {
        if (path.Kind != NormalizedPathKind.FileSystem)
        {
            return false;
        }

        foreach (var self in normalizedSelfPaths)
        {
            if (MatchesSingleSelf(path.LiteralPrefix, path.HasWildcard, self))
            {
                return true;
            }

            if (finalPath is not null && MatchesSingleSelf(finalPath, path.HasWildcard, self))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsUnderPath(string candidate, string prefix)
    {
        if (string.Equals(candidate, prefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var withSlash = prefix.EndsWith('\\') ? prefix : prefix + "\\";
        return candidate.StartsWith(withSlash, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsRegistryHighRiskTarget(string raw)
    {
        var s = raw.Trim().Replace('/', '\\');
        if (s.StartsWith("Registry::", StringComparison.OrdinalIgnoreCase))
        {
            s = s[10..];
        }

        if (s.StartsWith("HKLM:", StringComparison.OrdinalIgnoreCase)
            || s.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase)
            || s.StartsWith("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var seg in AutostartRegistrySegments)
        {
            if (s.Contains(seg, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsStartupFolderPath(string normalizedPath)
    {
        return normalizedPath.Contains("\\Start Menu\\Programs\\Startup", StringComparison.OrdinalIgnoreCase);
    }

    public static bool WildcardMatches(string pattern, string candidate)
    {
        var p = 0;
        var c = 0;
        var starP = -1;
        var starC = 0;
        while (c < candidate.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(candidate[c])))
            {
                p++;
                c++;
            }
            else if (p < pattern.Length && (pattern[p] == '*' || pattern[p] == '%'))
            {
                starP = p;
                starC = c;
                p++;
            }
            else if (starP >= 0)
            {
                p = starP + 1;
                starC++;
                c = starC;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && (pattern[p] == '*' || pattern[p] == '%'))
        {
            p++;
        }

        return p == pattern.Length;
    }

    public static bool LooksLikePath(string token)
    {
        if (token.Length == 0 || token.StartsWith('-'))
        {
            return false;
        }

        if (token.Contains('\\', StringComparison.Ordinal)
            || token.Contains('/', StringComparison.Ordinal)
            || token.Contains(':', StringComparison.Ordinal)
            || token.StartsWith('~')
            || token.StartsWith("..", StringComparison.Ordinal))
        {
            return true;
        }

        return token.Contains('*', StringComparison.Ordinal) || token.Contains('?', StringComparison.Ordinal);
    }

    public static string ExpandEnvVars(string text, CommandShell shell, IReadOnlyDictionary<string, string> env)
    {
        if (shell == CommandShell.PowerShell)
        {
            return ExpandPowerShellEnv(text, env);
        }

        if (shell == CommandShell.Cmd)
        {
            return ExpandPercentEnv(text, env);
        }

        return ExpandBashEnv(text, env);
    }

    private static bool MatchesSingleSelf(string candidate, bool hasWildcard, string self)
    {
        if (IsUnderPath(candidate, self))
        {
            return true;
        }

        return hasWildcard && IsUnderPath(self, candidate);
    }

    private static bool IsUrl(string s)
    {
        return s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            || s.StartsWith("ftp://", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsNullDevice(string s)
    {
        return string.Equals(s, "nul", StringComparison.OrdinalIgnoreCase)
            || string.Equals(s, "nul:", StringComparison.OrdinalIgnoreCase)
            || string.Equals(s, "$null", StringComparison.OrdinalIgnoreCase)
            || string.Equals(s, "/dev/null", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryExtractPipeName(string s, out string pipeName)
    {
        var norm = s.Replace('/', '\\');
        string[] prefixes =
        [
            "\\\\.\\pipe\\",
            "\\\\?\\pipe\\",
            "\\\\localhost\\pipe\\",
            "\\\\127.0.0.1\\pipe\\",
        ];
        foreach (var prefix in prefixes)
        {
            if (norm.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                pipeName = norm[prefix.Length..];
                return true;
            }
        }

        pipeName = "";
        return false;
    }

    private static bool IsNonPipeDevicePath(string s)
    {
        var norm = s.Replace('/', '\\');
        return norm.StartsWith("\\\\.\\", StringComparison.Ordinal)
            || norm.StartsWith("\\\\?\\GLOBALROOT", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith("\\??\\", StringComparison.Ordinal);
    }

    private static bool IsUncPath(string s)
    {
        return s.StartsWith("\\\\", StringComparison.Ordinal) || s.StartsWith("//", StringComparison.Ordinal);
    }

    private static bool IsRegistryPath(string s)
    {
        foreach (var prefix in RegistryPrefixes)
        {
            if (s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsNonFsDrive(string s)
    {
        foreach (var prefix in NonFsDrives)
        {
            if (s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string PreprocessShellPath(
        string s,
        CommandShell shell,
        IReadOnlyDictionary<string, string> env,
        out bool isPosixVirtual)
    {
        isPosixVirtual = false;

        if (shell == CommandShell.PowerShell)
        {
            if (s.StartsWith("Microsoft.PowerShell.Core\\FileSystem::", StringComparison.OrdinalIgnoreCase))
            {
                s = s[38..];
            }
            else if (s.StartsWith("FileSystem::", StringComparison.OrdinalIgnoreCase))
            {
                s = s[12..];
            }

            s = ExpandPowerShellEnv(s, env);
            s = ExpandTilde(s, env);
            return s;
        }

        if (shell == CommandShell.Cmd)
        {
            return ExpandPercentEnv(s, env);
        }

        s = ExpandBashEnv(s, env);
        s = ExpandTilde(s, env);
        if (s.StartsWith('/'))
        {
            if (TryConvertGitBashDrivePath(s, out var converted))
            {
                return converted;
            }

            isPosixVirtual = true;
            return s;
        }

        return s;
    }

    private static bool TryConvertGitBashDrivePath(string s, out string windowsPath)
    {
        // /mnt/d/foo or /mnt/d
        if (s.StartsWith("/mnt/", StringComparison.OrdinalIgnoreCase)
            && s.Length >= 6
            && char.IsAsciiLetter(s[5])
            && (s.Length == 6 || s[6] == '/'))
        {
            var rest = s.Length == 6 ? "\\" : s[6..].Replace('/', '\\');
            windowsPath = $"{char.ToUpperInvariant(s[5])}:{rest}";
            return true;
        }

        // /d/foo or /d
        if (s.Length >= 2
            && char.IsAsciiLetter(s[1])
            && (s.Length == 2 || s[2] == '/'))
        {
            var rest = s.Length == 2 ? "\\" : s[2..].Replace('/', '\\');
            windowsPath = $"{char.ToUpperInvariant(s[1])}:{rest}";
            return true;
        }

        windowsPath = "";
        return false;
    }

    private static string ExpandTilde(string s, IReadOnlyDictionary<string, string> env)
    {
        if (s == "~" || s.StartsWith("~\\", StringComparison.Ordinal) || s.StartsWith("~/", StringComparison.Ordinal))
        {
            var home = LookupEnv(env, "HOME") ?? LookupEnv(env, "USERPROFILE");
            if (home is not null)
            {
                return s.Length == 1 ? home : home + s[1..];
            }
        }

        return s;
    }

    private static string ExpandPowerShellEnv(string text, IReadOnlyDictionary<string, string> env)
    {
        var sb = new StringBuilder(text.Length);
        var i = 0;
        while (i < text.Length)
        {
            if (i + 5 < text.Length && text.AsSpan(i, 5).Equals("$env:", StringComparison.OrdinalIgnoreCase))
            {
                var start = i + 5;
                var end = start;
                while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] == '_'))
                {
                    end++;
                }

                var varName = text[start..end];
                var val = LookupEnv(env, varName);
                sb.Append(val ?? text[i..end]);
                i = end;
            }
            else
            {
                sb.Append(text[i]);
                i++;
            }
        }

        return sb.ToString();
    }

    private static string ExpandPercentEnv(string text, IReadOnlyDictionary<string, string> env)
    {
        var sb = new StringBuilder(text.Length);
        var i = 0;
        while (i < text.Length)
        {
            if (text[i] == '%')
            {
                var close = text.IndexOf('%', i + 1);
                if (close > i + 1)
                {
                    var varName = text[(i + 1)..close];
                    var val = LookupEnv(env, varName);
                    sb.Append(val ?? text[i..(close + 1)]);
                    i = close + 1;
                    continue;
                }
            }

            sb.Append(text[i]);
            i++;
        }

        return sb.ToString();
    }

    private static string ExpandBashEnv(string text, IReadOnlyDictionary<string, string> env)
    {
        var sb = new StringBuilder(text.Length);
        var i = 0;
        while (i < text.Length)
        {
            if (text[i] == '$' && i + 1 < text.Length)
            {
                if (text[i + 1] == '{')
                {
                    var close = text.IndexOf('}', i + 2);
                    if (close > i + 2)
                    {
                        var varName = text[(i + 2)..close];
                        var val = LookupEnv(env, varName);
                        sb.Append(val ?? text[i..(close + 1)]);
                        i = close + 1;
                        continue;
                    }
                }
                else if (char.IsAsciiLetter(text[i + 1]) || text[i + 1] == '_')
                {
                    var start = i + 1;
                    var end = start;
                    while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] == '_'))
                    {
                        end++;
                    }

                    var varName = text[start..end];
                    var val = LookupEnv(env, varName);
                    sb.Append(val ?? text[i..end]);
                    i = end;
                    continue;
                }
            }

            sb.Append(text[i]);
            i++;
        }

        return sb.ToString();
    }

    public static string? LookupEnv(IReadOnlyDictionary<string, string> env, string name)
    {
        if (env.TryGetValue(name, out var exact))
        {
            return exact;
        }

        foreach (var kv in env)
        {
            if (string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return kv.Value;
            }
        }

        return null;
    }

    private static string StripAdsSuffix(string s)
    {
        if (s.Length <= 2)
        {
            return s;
        }

        var colonIdx = s.IndexOf(':', 2);
        return colonIdx >= 2 ? s[..colonIdx] : s;
    }

    private static bool IsDriveAbsolute(string s)
    {
        return s.Length >= 3 && char.IsAsciiLetter(s[0]) && s[1] == ':' && (s[2] == '\\' || s[2] == '/');
    }

    private static bool IsDriveRelative(string s)
    {
        return s.Length > 2 && char.IsAsciiLetter(s[0]) && s[1] == ':' && s[2] != '\\' && s[2] != '/';
    }

    private static string CollapseAndClean(string raw, string workingDirectory)
    {
        var unified = raw.Replace('/', '\\');
        string combined;
        if (IsDriveAbsolute(unified))
        {
            combined = unified;
        }
        else if (unified.Length == 2 && char.IsAsciiLetter(unified[0]) && unified[1] == ':')
        {
            combined = unified + "\\";
        }
        else if (unified.StartsWith('\\') && IsDriveAbsolute(workingDirectory))
        {
            combined = workingDirectory[..2] + unified;
        }
        else if (workingDirectory.Length > 0)
        {
            var baseDir = workingDirectory.Replace('/', '\\').TrimEnd('\\');
            combined = baseDir + "\\" + unified;
        }
        else
        {
            combined = unified;
        }

        if (!IsDriveAbsolute(combined))
        {
            return combined;
        }

        var drive = char.ToUpperInvariant(combined[0]);
        var parts = combined[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        foreach (var rawSeg in parts)
        {
            if (rawSeg == ".")
            {
                continue;
            }

            if (rawSeg == "..")
            {
                if (stack.Count > 0)
                {
                    stack.RemoveAt(stack.Count - 1);
                }

                continue;
            }

            var cleaned = rawSeg.TrimEnd('.', ' ');
            if (cleaned.Length > 0)
            {
                stack.Add(cleaned);
            }
        }

        return stack.Count == 0
            ? $"{drive}:\\"
            : $"{drive}:\\{string.Join('\\', stack)}";
    }

    private static string CombineSegments(string baseDir, List<string> segments)
    {
        var trimmed = baseDir.TrimEnd('\\');
        return $"{trimmed}\\{string.Join('\\', segments)}";
    }

    private static bool ContainsWildcard(string path, bool includeBrackets)
    {
        for (var i = 0; i < path.Length; i++)
        {
            var ch = path[i];
            if (ch == '*' || ch == '?')
            {
                return true;
            }

            if (includeBrackets && (ch == '[' || ch == ']'))
            {
                return true;
            }
        }

        return false;
    }

    private static string ExtractLiteralPrefix(string normalized, bool includeBrackets)
    {
        if (!IsDriveAbsolute(normalized))
        {
            return normalized;
        }

        var parts = normalized[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var kept = new List<string>();
        foreach (var seg in parts)
        {
            if (ContainsWildcard(seg, includeBrackets))
            {
                break;
            }

            kept.Add(seg);
        }

        return kept.Count == 0
            ? normalized[..3]
            : $"{normalized[..3]}{string.Join('\\', kept)}";
    }
}
