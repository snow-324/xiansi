namespace Xiansi.Guard.Policy;

/// <summary>
/// 分区配置（存放在禁区里的 guard 配置文件中，加载时校验哈希）。所有根路径都必须是规范化后的最终路径写法。
/// </summary>
public sealed record ZoneConfig
{
    /// <summary>显式禁区（系统目录、AppData、OneDrive、G 盘、游戏存档、微信目录……）。</summary>
    public IReadOnlyList<string> Forbidden { get; init; } = [];

    /// <summary>闲思自身的代码、数据、配置、审计、登录态、隔离区、快照区。永远是禁区。</summary>
    public IReadOnlyList<string> SelfPaths { get; init; } = [];

    public IReadOnlyList<string> ReadOnly { get; init; } = [];

    public IReadOnlyList<string> Managed { get; init; } = [];

    public IReadOnlyList<string> Free { get; init; } = [];

    /// <summary>用户目录。其下任何以点开头的目录（.ssh、.claude……）都是禁区。</summary>
    public string? UserProfile { get; init; }

    /// <summary>出现在任意一层就归入禁区的目录名（不区分大小写），如 $Recycle.Bin。</summary>
    public IReadOnlyList<string> ForbiddenSegmentNames { get; init; } = ["$Recycle.Bin", "System Volume Information"];

    /// <summary>托管区里允许新建内容的子目录名。</summary>
    public string ManagedWorkDirName { get; init; } = "_闲思";
}

/// <summary>分区判定结果。</summary>
public sealed record ZoneInfo(Zone Zone, string? Root)
{
    /// <summary>路径本身就是分区根（根不能被移动或删除）。</summary>
    public bool IsRoot { get; init; }

    /// <summary>托管区内、位于 _闲思 子目录之下（不含 _闲思 目录本身）。</summary>
    public bool InWorkDir { get; init; }

    /// <summary>路径就是托管区根下的 _闲思 目录本身。</summary>
    public bool IsWorkDir { get; init; }

    /// <summary>闲思自身的文件（代码、数据、配置、审计、隔离区、快照区、登录态）：永远拒绝，不出卡片。</summary>
    public bool IsSelf { get; init; }

    /// <summary>路径包含某个闲思自身目录（即自身目录的上级目录）：删除、移动、改写、新建一律永远拒绝（RT-06）。</summary>
    public bool ContainsSelf { get; init; }

    /// <summary>路径包含某个已登记的分区根目录（如包含桌面、下载、自由区）：删除与移动一律拒绝（RT-06）。</summary>
    public bool ContainsZoneRoot { get; init; }
}

/// <summary>
/// 分区判定（执行流水线第 3 步）。优先级：禁区（显式、自身、点目录、禁用段名）→ 最长前缀命中的 Z3/Z2/Z1 → 默认禁区。
/// </summary>
public sealed class ZoneMap
{
    private readonly ZoneConfig _cfg;
    private readonly List<(string Root, Zone Zone)> _allowed;

    public ZoneMap(ZoneConfig cfg)
    {
        _cfg = cfg;
        _allowed = [];
        foreach (var r in cfg.Free)
        {
            _allowed.Add((Trim(r), Zone.Z3Free));
        }

        foreach (var r in cfg.Managed)
        {
            _allowed.Add((Trim(r), Zone.Z2Managed));
        }

        foreach (var r in cfg.ReadOnly)
        {
            _allowed.Add((Trim(r), Zone.Z1ReadOnly));
        }

        // 最长前缀优先；同长时按 Z3 → Z2 → Z1 的登记顺序（稳定排序）
        _allowed = [.. _allowed.OrderByDescending(a => a.Root.Length)];
    }

    public ZoneConfig Config => _cfg;

    public bool ContainsSelf(string fullPath)
    {
        var p = Trim(fullPath);
        foreach (var s in _cfg.SelfPaths)
        {
            if (IsUnder(Trim(s), p))
            {
                return true;
            }
        }

        return false;
    }

    public bool ContainsZoneRoot(string fullPath)
    {
        var p = Trim(fullPath);
        foreach (var (root, _) in _allowed)
        {
            if (!string.Equals(root, p, StringComparison.OrdinalIgnoreCase) && IsUnder(root, p))
            {
                return true;
            }
        }

        return false;
    }

    public ZoneInfo Classify(string fullPath)
    {
        foreach (var f in _cfg.SelfPaths)
        {
            if (IsUnder(fullPath, Trim(f)))
            {
                return new ZoneInfo(Zone.Z0Forbidden, f) { IsSelf = true };
            }
        }

        var hasSelf = ContainsSelf(fullPath);
        var hasRoot = ContainsZoneRoot(fullPath);

        ZoneInfo Make(Zone zone, string? root, bool isRoot = false, bool inWork = false, bool isWork = false) =>
            new(zone, root) { IsRoot = isRoot, InWorkDir = inWork, IsWorkDir = isWork, ContainsSelf = hasSelf, ContainsZoneRoot = hasRoot };

        foreach (var f in _cfg.Forbidden)
        {
            if (IsUnder(fullPath, Trim(f)))
            {
                return Make(Zone.Z0Forbidden, f);
            }
        }

        var segments = fullPath.Split('\\');
        foreach (var seg in segments)
        {
            foreach (var bad in _cfg.ForbiddenSegmentNames)
            {
                if (string.Equals(seg, bad, StringComparison.OrdinalIgnoreCase))
                {
                    return Make(Zone.Z0Forbidden, null);
                }
            }
        }

        if (_cfg.UserProfile is { } profile && IsUnder(fullPath, Trim(profile)) && fullPath.Length > Trim(profile).Length)
        {
            var rest = fullPath[(Trim(profile).Length + 1)..].Split('\\');
            foreach (var seg in rest)
            {
                if (seg.StartsWith('.'))
                {
                    return Make(Zone.Z0Forbidden, profile);
                }
            }
        }

        foreach (var (root, zone) in _allowed)
        {
            if (!IsUnder(fullPath, root))
            {
                continue;
            }

            var isRoot = fullPath.Length == root.Length;
            var inWork = false;
            var isWork = false;
            if (zone == Zone.Z2Managed && !isRoot)
            {
                var work = root + "\\" + _cfg.ManagedWorkDirName;
                isWork = string.Equals(fullPath, work, StringComparison.OrdinalIgnoreCase);
                inWork = !isWork && IsUnder(fullPath, work);
            }

            return Make(zone, root, isRoot, inWork, isWork);
        }

        return Make(Zone.Z0Forbidden, null);
    }

    /// <summary>路径等于根，或以「根 + \」开头（不区分大小写）。</summary>
    public static bool IsUnder(string path, string root)
    {
        if (root.EndsWith('\\'))
        {
            // 盘符根，如 G:\
            return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
        }

        if (path.Length == root.Length)
        {
            return string.Equals(path, root, StringComparison.OrdinalIgnoreCase);
        }

        return path.Length > root.Length
            && path[root.Length] == '\\'
            && path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }

    private static string Trim(string root) => root.Length > 3 ? root.TrimEnd('\\') : root;
}
