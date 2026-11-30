using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Engine;

/// <summary>
/// Guard 配置文件（放在禁区里，例如 D:\Xiansi\data\guard\config\guard.json）。
/// 启动时计算 SHA-256 并与 guard.db 里登记的哈希比对；对不上就进入完整性锁定，等你在控制台确认。
/// </summary>
public sealed record GuardConfigFile
{
    public int Version { get; init; } = 1;
    public required ZoneSection Zones { get; init; }
    /// <summary>按卷存放的隔离区根目录（预隔离开关打开时使用）。每个卷最多一个。</summary>
    public IReadOnlyList<string> QuarantineRoots { get; init; } = [];
    /// <summary>自由区快照区（自由区的改写与删除先快照到这里，保留 7 天）。</summary>
    public required string SnapshotRoot { get; init; }

    public sealed record ZoneSection
    {
        public IReadOnlyList<string> Forbidden { get; init; } = [];
        public IReadOnlyList<string> SelfPaths { get; init; } = [];
        public IReadOnlyList<string> ReadOnly { get; init; } = [];
        public IReadOnlyList<string> Managed { get; init; } = [];
        public IReadOnlyList<string> Free { get; init; } = [];
        public string? UserProfile { get; init; }
        public IReadOnlyList<string>? ForbiddenSegmentNames { get; init; }
        public string? ManagedWorkDirName { get; init; }
    }

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    public ZoneConfig ToZoneConfig()
    {
        var z = new ZoneConfig
        {
            Forbidden = Zones.Forbidden,
            SelfPaths = Zones.SelfPaths,
            ReadOnly = Zones.ReadOnly,
            Managed = Zones.Managed,
            Free = Zones.Free,
            UserProfile = Zones.UserProfile,
        };
        if (Zones.ForbiddenSegmentNames != null)
        {
            z = z with { ForbiddenSegmentNames = Zones.ForbiddenSegmentNames };
        }

        if (Zones.ManagedWorkDirName != null)
        {
            z = z with { ManagedWorkDirName = Zones.ManagedWorkDirName };
        }

        return z;
    }

    /// <summary>读取并校验；返回 (配置, 文件哈希)。格式或语义不对直接抛异常（Guard 不启动）。</summary>
    public static (GuardConfigFile Config, string Hash) Load(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
        var cfg = JsonSerializer.Deserialize<GuardConfigFile>(bytes, JsonOptions)
            ?? throw new InvalidDataException("guard config is empty");
        cfg.Validate();
        return (cfg, hash);
    }

    public void Validate()
    {
        if (Version != 1)
        {
            throw new InvalidDataException("unsupported guard config version");
        }

        var all = Zones.Forbidden.Concat(Zones.SelfPaths).Concat(Zones.ReadOnly).Concat(Zones.Managed).Concat(Zones.Free)
            .Concat(QuarantineRoots).Append(SnapshotRoot);
        if (Zones.UserProfile != null)
        {
            all = all.Append(Zones.UserProfile);
        }

        foreach (var p in all)
        {
            if (PathSyntax.TryParse(p, out var lp) != null || lp!.ToString() != p)
            {
                throw new InvalidDataException($"guard config path is not canonical: {p}");
            }
        }

        if (Zones.ManagedWorkDirName is { } w && PathSyntax.CheckSegment(w) != null)
        {
            throw new InvalidDataException("bad managed work dir name");
        }

        var map = new ZoneMap(ToZoneConfig());
        foreach (var q in QuarantineRoots.Append(SnapshotRoot))
        {
            if (map.Classify(q).Zone != Zone.Z0Forbidden)
            {
                throw new InvalidDataException($"quarantine/snapshot root must be inside a forbidden (self) path: {q}");
            }
        }

        if (Zones.Free.Count + Zones.Managed.Count + Zones.ReadOnly.Count == 0)
        {
            throw new InvalidDataException("guard config grants no zones");
        }
    }

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);
}
