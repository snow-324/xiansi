namespace Xiansi.Guard.Policy;

public enum ProbeStatus
{
    Exists,
    NotFound,
    Error,
}

/// <summary>对单个路径的探测结果（由 Win32 适配层填充；探测时不跟随重解析点）。</summary>
public sealed record ProbeInfo
{
    public ProbeStatus Status { get; init; }
    public bool IsDirectory { get; init; }
    public bool IsReparsePoint { get; init; }
    public uint LinkCount { get; init; } = 1;
    /// <summary>GetFinalPathNameByHandle(VOLUME_NAME_DOS) 的原始返回值，形如 \\?\D:\a\b。</summary>
    public string? FinalPath { get; init; }
    public ulong VolumeSerial { get; init; }
    /// <summary>卷内文件 ID（16 进制）。</summary>
    public string FileId { get; init; } = "";
    public long Size { get; init; }
    public long LastWriteUtcTicks { get; init; }

    public static ProbeInfo NotFound { get; } = new() { Status = ProbeStatus.NotFound };
    public static ProbeInfo Failed { get; } = new() { Status = ProbeStatus.Error };
}

/// <summary>路径探测接口。生产实现在 <c>Platform.Win32PathProbe</c>，测试里用替身。</summary>
public interface IPathProbe
{
    /// <summary>盘符对应的是否为本地固定磁盘（排除网络盘、可移动盘、光驱、RAM 盘等）。</summary>
    bool IsFixedDrive(char drive);

    ProbeInfo Probe(string path);
}

/// <summary>规范化结果。<see cref="Path"/> 是用于分区判定的最终路径。</summary>
public sealed record ResolvedPath(LexicalPath Path, bool Exists, ProbeInfo? Info)
{
    public string FullPath => Path.ToString();

    public bool IsDirectory => Info?.IsDirectory == true;

    public string LeafName => Path.Segments.Count == 0 ? "" : Path.Segments[^1];
}

/// <summary>
/// 路径规范化（执行流水线第 2 步）：词法校验 → 逐层探测（任何一层是重解析点即拒绝）→ 取最终路径
/// （解决 8.3 短名和大小写）→ 在最终路径上再逐层确认没有重解析点 → 硬链接数大于 1 拒绝。
/// 叶子不存在时（新建、移动目标），以父目录的最终路径拼上已校验的叶子名。
/// </summary>
public sealed class PathNormalizer
{
    private readonly IPathProbe _probe;

    public PathNormalizer(IPathProbe probe) => _probe = probe;

    /// <summary>成功返回 null 并给出 <paramref name="resolved"/>；失败返回拒绝代码。</summary>
    public string? Resolve(string? raw, bool allowMissingLeaf, out ResolvedPath? resolved)
    {
        resolved = null;
        var err = PathSyntax.TryParse(raw, out var lex);
        if (err != null)
        {
            return err;
        }

        if (!_probe.IsFixedDrive(lex!.Drive))
        {
            return RejectCodes.DriveType;
        }

        var n = lex.Segments.Count;
        var infos = new List<ProbeInfo>(n);
        var leafMissing = false;
        for (var i = 1; i <= n; i++)
        {
            var info = _probe.Probe(lex.Prefix(i));
            if (info.Status == ProbeStatus.Error)
            {
                return RejectCodes.ProbeFailed;
            }

            if (info.Status == ProbeStatus.NotFound)
            {
                if (i < n)
                {
                    return RejectCodes.ParentMissing;
                }

                if (!allowMissingLeaf)
                {
                    return RejectCodes.NotFound;
                }

                leafMissing = true;
                break;
            }

            if (info.IsReparsePoint)
            {
                return RejectCodes.ReparsePoint;
            }

            infos.Add(info);
        }

        // 锚点：存在的最深一层（叶子存在时就是叶子；否则是父目录；n == 0 时是盘符根）
        var anchorIndex = infos.Count;
        var anchorInfo = anchorIndex == 0 ? _probe.Probe(lex.Root) : infos[^1];
        if (anchorInfo.Status != ProbeStatus.Exists || anchorInfo.FinalPath == null)
        {
            return RejectCodes.ProbeFailed;
        }

        err = PathSyntax.FromFinalPath(anchorInfo.FinalPath, out var final);
        if (err != null)
        {
            return err;
        }

        if (final!.Drive != lex.Drive || final.Segments.Count != anchorIndex)
        {
            // subst、卷挂载点等让「写法」与「真实位置」层数不一致的情况：一律拒绝
            return RejectCodes.Alias;
        }

        if (!string.Equals(final.ToString(), lex.Prefix(anchorIndex), StringComparison.OrdinalIgnoreCase))
        {
            // 写法与真实路径不同（8.3 短名等）：在真实路径上重新逐层确认没有重解析点
            for (var i = 1; i <= anchorIndex; i++)
            {
                var info = _probe.Probe(final.Prefix(i));
                if (info.Status != ProbeStatus.Exists)
                {
                    return RejectCodes.ProbeFailed;
                }

                if (info.IsReparsePoint)
                {
                    return RejectCodes.ReparsePoint;
                }
            }
        }

        if (!leafMissing && !anchorInfo.IsDirectory && anchorInfo.LinkCount > 1)
        {
            return RejectCodes.HardLink;
        }

        if (leafMissing)
        {
            var segs = new List<string>(final.Segments) { lex.Segments[^1] };
            resolved = new ResolvedPath(new LexicalPath(final.Drive, segs), false, null);
        }
        else
        {
            resolved = new ResolvedPath(final, true, anchorInfo);
        }

        return null;
    }
}
