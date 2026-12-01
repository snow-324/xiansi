using System.Globalization;
using System.Text;

namespace Xiansi.Guard.Policy;

/// <summary>
/// 卡片展示净化与后果分类（RT-04、RT-14）：
/// 1) 识别并显式转义双向控制符（RLO/LRO 等）、零宽字符与控制字符，防止文件名欺骗与理由伪造；
/// 2) 针对越权动作给出结构化的后果代码（如移进自由区、写入自启动位置、覆盖已有文件、超出快照上限）。
/// </summary>
public static class DisplaySanitizer
{
    public const string WarnBidi = "bidi_control";
    public const string WarnZeroWidth = "zero_width";
    public const string WarnControl = "control_char";
    public const string WarnMixedScript = "mixed_script";

    private static readonly string[] AutostartPathHints =
    [
        @"\start menu\programs\startup",
        @"\startup\",
    ];

    private static readonly HashSet<string> AutostartLeafNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "profile.ps1",
        "microsoft.powershell_profile.ps1",
        "microsoft.vscode_profile.ps1",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".gitconfig",
        "directory.build.props",
        "directory.build.targets",
    };

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cmd", ".bat", ".ps1", ".exe", ".com", ".msi", ".vbs", ".js", ".jse", ".wsf", ".lnk", ".scr", ".dll", ".hta", ".pif",
    };

    public static bool IsBidiControl(char c) =>
        c is '\u061C' or '\u200E' or '\u200F'
        || (c >= '\u202A' && c <= '\u202E')
        || (c >= '\u2066' && c <= '\u2069');

    public static bool IsZeroWidth(char c) =>
        c is '\u200B' or '\u200C' or '\u200D' or '\u2060' or '\uFEFF';

    public static bool IsLineBreak(char c) =>
        c is '\r' or '\n' or '\u0085' or '\u2028' or '\u2029';

    public static bool IsControlChar(char c) =>
        c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F);

    /// <summary>净化用于卡片展示的路径：双向控制符、零宽字符、控制字符一律替换为 ⟦U+XXXX⟧，并记录告警标记。</summary>
    public static string SanitizePath(string raw, out IReadOnlyList<string> warnings)
    {
        var warn = new HashSet<string>(StringComparer.Ordinal);
        var result = EscapeChars(raw, collapseLineBreaks: false, warn);
        if (HasMixedScriptSegment(raw))
        {
            warn.Add(WarnMixedScript);
        }

        warnings = [.. warn.OrderBy(x => x, StringComparer.Ordinal)];
        return result;
    }

    /// <summary>净化用于卡片展示的理由：换行压成单行空格，双向控制符、零宽字符和其他控制字符显式转义。</summary>
    public static string SanitizeReason(string raw, out IReadOnlyList<string> warnings)
    {
        var warn = new HashSet<string>(StringComparer.Ordinal);
        var result = EscapeChars(raw, collapseLineBreaks: true, warn);
        warnings = [.. warn.OrderBy(x => x, StringComparer.Ordinal)];
        return result;
    }

    private static string EscapeChars(string raw, bool collapseLineBreaks, HashSet<string> warn)
    {
        StringBuilder? sb = null;
        var prevSpace = false;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (collapseLineBreaks && IsLineBreak(c))
            {
                warn.Add(WarnControl);
                sb ??= new StringBuilder(raw.Length + 16).Append(raw, 0, i);
                if (!prevSpace)
                {
                    sb.Append(' ');
                    prevSpace = true;
                }

                continue;
            }

            if (IsBidiControl(c))
            {
                warn.Add(WarnBidi);
                sb ??= new StringBuilder(raw.Length + 16).Append(raw, 0, i);
                sb.Append("⟦U+").Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)).Append('⟧');
                prevSpace = false;
            }
            else if (IsZeroWidth(c))
            {
                warn.Add(WarnZeroWidth);
                sb ??= new StringBuilder(raw.Length + 16).Append(raw, 0, i);
                sb.Append("⟦U+").Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)).Append('⟧');
                prevSpace = false;
            }
            else if (IsControlChar(c) || IsLineBreak(c))
            {
                warn.Add(WarnControl);
                sb ??= new StringBuilder(raw.Length + 16).Append(raw, 0, i);
                sb.Append("⟦U+").Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)).Append('⟧');
                prevSpace = false;
            }
            else
            {
                sb?.Append(c);
                prevSpace = c == ' ';
            }
        }

        return sb == null ? raw : sb.ToString();
    }

    private static bool HasMixedScriptSegment(string path)
    {
        foreach (var seg in path.Split('\\', '/'))
        {
            var hasLatin = false;
            var hasCyrillicOrGreek = false;
            foreach (var c in seg)
            {
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                {
                    hasLatin = true;
                }
                else if ((c >= '\u0400' && c <= '\u04FF') || (c >= '\u0370' && c <= '\u03FF'))
                {
                    hasCyrillicOrGreek = true;
                }
            }

            if (hasLatin && hasCyrillicOrGreek)
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsAutostartPath(string path)
    {
        var lower = path.Replace('/', '\\').ToLowerInvariant();
        foreach (var hint in AutostartPathHints)
        {
            if (lower.Contains(hint, StringComparison.Ordinal))
            {
                return true;
            }
        }

        var leaf = Path.GetFileName(lower);
        return AutostartLeafNames.Contains(leaf);
    }

    public static bool IsExecutableExtension(string path) =>
        ExecutableExtensions.Contains(Path.GetExtension(path));

    /// <summary>生成越权卡片的结构化后果代码（RT-04、RT-08）。</summary>
    public static IReadOnlyList<string> ClassifyConsequences(
        string tool,
        string primaryPath,
        Zone primaryZone,
        string? destinationPath = null,
        Zone? destinationZone = null,
        string? writeMode = null,
        bool exceedsSnapshotLimit = false)
    {
        var list = new List<string>();
        switch (tool)
        {
            case "move":
                if (destinationZone == Zone.Z3Free)
                {
                    list.Add("into_free_zone");
                }

                if (destinationPath != null && IsAutostartPath(destinationPath))
                {
                    list.Add("autostart_location");
                }

                if (destinationPath != null && IsExecutableExtension(destinationPath))
                {
                    list.Add("creates_executable");
                }

                break;

            case "write_text":
                if (writeMode == "overwrite")
                {
                    list.Add("overwrites_existing");
                }

                if (primaryZone != Zone.Z3Free)
                {
                    list.Add("modifies_non_free_file");
                }

                if (exceedsSnapshotLimit)
                {
                    list.Add("exceeds_snapshot_limit");
                }

                if (IsAutostartPath(primaryPath))
                {
                    list.Add("autostart_location");
                }

                break;

            case "create_new_file":
                if (IsAutostartPath(primaryPath))
                {
                    list.Add("autostart_location");
                }

                if (IsExecutableExtension(primaryPath))
                {
                    list.Add("creates_executable");
                }

                break;

            case "read_text":
            case "list_dir":
                if (primaryZone == Zone.Z0Forbidden)
                {
                    list.Add("reads_forbidden_zone");
                }

                break;
        }

        return list;
    }
}
