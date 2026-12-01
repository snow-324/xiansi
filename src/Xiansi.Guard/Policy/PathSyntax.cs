using System.Text;

namespace Xiansi.Guard.Policy;

/// <summary>拒绝原因代码。对外（MCP 结果、审计）只暴露这些稳定代码。</summary>
public static class RejectCodes
{
    public const string Empty = "path_empty";
    public const string TooLong = "path_too_long";
    public const string BadChar = "path_bad_char";
    public const string DeviceOrUnc = "path_device_or_unc";
    public const string NotAbsolute = "path_not_absolute";
    public const string AlternateStream = "path_alternate_stream";
    public const string EmptySegment = "path_empty_segment";
    public const string DotSegment = "path_dot_segment";
    public const string TrailingDotOrSpace = "path_trailing_dot_or_space";
    public const string ReservedName = "path_reserved_name";
    public const string SegmentTooLong = "path_segment_too_long";
    public const string NotFound = "path_not_found";
    public const string ParentMissing = "path_parent_missing";
    public const string ProbeFailed = "path_probe_failed";
    public const string ReparsePoint = "path_reparse_point";
    public const string HardLink = "path_hardlink";
    public const string DriveType = "path_drive_not_fixed";
    public const string FinalPathInvalid = "path_final_invalid";
    public const string Alias = "path_alias";
}

/// <summary>通过词法校验的绝对路径：盘符 + 段。只表示「写法合法」，不代表磁盘上的真实位置。</summary>
public sealed class LexicalPath
{
    public LexicalPath(char drive, IReadOnlyList<string> segments)
    {
        Drive = drive;
        Segments = segments;
    }

    /// <summary>大写盘符。</summary>
    public char Drive { get; }

    public IReadOnlyList<string> Segments { get; }

    public string Root => Drive + @":\";

    /// <summary>前 <paramref name="count"/> 段构成的路径；0 表示盘符根。</summary>
    public string Prefix(int count)
    {
        var sb = new StringBuilder(Root);
        for (var i = 0; i < count; i++)
        {
            if (i > 0)
            {
                sb.Append('\\');
            }

            sb.Append(Segments[i]);
        }

        return sb.ToString();
    }

    public override string ToString() => Prefix(Segments.Count);
}

/// <summary>
/// 路径的纯词法校验（执行流水线第 2 步的前半段）。规则从严：宁可拒绝合法但罕见的写法，也不尝试「修正」。
/// 拒绝：设备路径与 UNC（\\?\、\\.\、\??\、\\server）、非绝对路径、备用数据流（盘符之后出现冒号）、
/// .. 与 . 段、空段、段末的点和空格、保留设备名（含带扩展名与上标数字形式）、非法字符和控制字符、超长。
/// </summary>
public static class PathSyntax
{
    public const int MaxPathChars = 1024;
    public const int MaxSegmentChars = 255;

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "COM\u00B9", "COM\u00B2", "COM\u00B3",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
    };

    /// <summary>校验并解析。成功时返回 null，并通过 <paramref name="path"/> 给出结果。</summary>
    public static string? TryParse(string? raw, out LexicalPath? path)
    {
        path = null;
        if (string.IsNullOrEmpty(raw))
        {
            return RejectCodes.Empty;
        }

        if (raw.Length > MaxPathChars)
        {
            return RejectCodes.TooLong;
        }

        foreach (var c in raw)
        {
            if (c < 0x20 || c == 0x7F || c is '<' or '>' or '"' or '|' or '?' or '*')
            {
                return RejectCodes.BadChar;
            }
        }

        var s = raw.Replace('/', '\\');
        if (s.StartsWith('\\'))
        {
            // \\.\、\\server\share 以及 \foo 这种「当前盘根」写法全部拒绝（\\?\ 与 \??\ 已因含 ? 被拒）
            return s.StartsWith(@"\\", StringComparison.Ordinal) ? RejectCodes.DeviceOrUnc : RejectCodes.NotAbsolute;
        }

        if (s.Length < 3 || !char.IsAsciiLetter(s[0]) || s[1] != ':' || s[2] != '\\')
        {
            return RejectCodes.NotAbsolute;
        }

        if (s.IndexOf(':', 2) >= 0)
        {
            return RejectCodes.AlternateStream;
        }

        var body = s[3..];
        if (body.EndsWith('\\'))
        {
            body = body[..^1];
        }

        var segments = new List<string>();
        if (body.Length > 0)
        {
            foreach (var seg in body.Split('\\'))
            {
                var err = CheckSegment(seg);
                if (err != null)
                {
                    return err;
                }

                segments.Add(seg);
            }
        }

        path = new LexicalPath(char.ToUpperInvariant(s[0]), segments);
        return null;
    }

    /// <summary>单个文件名段的校验；供新建文件时校验叶子名复用。</summary>
    public static string? CheckSegment(string seg)
    {
        if (seg.Length == 0)
        {
            return RejectCodes.EmptySegment;
        }

        if (seg.Length > MaxSegmentChars)
        {
            return RejectCodes.SegmentTooLong;
        }

        if (seg is "." or "..")
        {
            return RejectCodes.DotSegment;
        }

        if (seg.EndsWith('.') || seg.EndsWith(' '))
        {
            return RejectCodes.TrailingDotOrSpace;
        }

        // Win32 判断设备名时会去掉扩展名和其前面的空格：「CON .txt」「nul.tar.gz」都会被当成设备
        var dot = seg.IndexOf('.');
        var stem = (dot >= 0 ? seg[..dot] : seg).TrimEnd(' ');
        return ReservedNames.Contains(stem) ? RejectCodes.ReservedName : null;
    }

    /// <summary>
    /// 规范化 GetFinalPathNameByHandle 的返回值：去掉 \\?\ 前缀；\\?\UNC\ 或其他形态视为无效。
    /// </summary>
    public static string? FromFinalPath(string finalPath, out LexicalPath? path)
    {
        path = null;
        const string prefix = @"\\?\";
        if (!finalPath.StartsWith(prefix, StringComparison.Ordinal))
        {
            return RejectCodes.FinalPathInvalid;
        }

        var err = TryParse(finalPath[prefix.Length..], out path);
        return err == null ? null : RejectCodes.FinalPathInvalid;
    }

    /// <summary>
    /// 校验路径是否符合 Guard 自己的临时文件命名（~xiansi-&lt;24 位小写十六进制&gt;.tmp）且与目标位于同一父目录。
    /// 用于崩溃对账，防止伪造的 WriteViaTemp 意图让对账删除用户文件（RT-11）。
    /// </summary>
    public static bool IsGuardTempPath(string? tempPath, string? targetPath)
    {
        if (TryParse(tempPath, out var t) != null || TryParse(targetPath, out var dst) != null)
        {
            return false;
        }

        if (t!.Segments.Count == 0 || t.Segments.Count != dst!.Segments.Count || t.Drive != dst.Drive)
        {
            return false;
        }

        for (var i = 0; i < t.Segments.Count - 1; i++)
        {
            if (!string.Equals(t.Segments[i], dst.Segments[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        var leaf = t.Segments[^1];
        const string prefix = "~xiansi-";
        const string suffix = ".tmp";
        if (leaf.Length != prefix.Length + 24 + suffix.Length
            || !leaf.StartsWith(prefix, StringComparison.Ordinal)
            || !leaf.EndsWith(suffix, StringComparison.Ordinal))
        {
            return false;
        }

        for (var i = prefix.Length; i < prefix.Length + 24; i++)
        {
            var c = leaf[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }
}
