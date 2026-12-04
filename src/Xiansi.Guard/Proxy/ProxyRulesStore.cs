using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xiansi.Guard.Policy.Proxy;

namespace Xiansi.Guard.Proxy;

/// <summary>
/// 出站代理白/黑名单与端口白名单持久化存储（落盘于 Guard 配置目录 net_proxy_rules.json，纳入综合配置哈希与自身文件保护）。
/// </summary>
public sealed class ProxyRulesStore
{
    public const string DefaultFileName = "net_proxy_rules.json";
    private readonly string _configPath;
    private readonly Lock _lock = new();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    private sealed class StoredRulesFile
    {
        public int Version { get; set; } = 1;
        public List<string> PlatformAllowlist { get; set; } = [];
        public List<string> SandboxBlocklist { get; set; } = [];
        public List<int> AllowedPorts { get; set; } = [80, 443];
    }

    public ProxyRulesStore(string configPath)
    {
        _configPath = configPath;
    }

    public string ConfigPath => _configPath;

    public string? ComputeFileHash()
    {
        lock (_lock)
        {
            return File.Exists(_configPath)
                ? Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(_configPath)))
                : null;
        }
    }

    public ProxyRulesConfig LoadOrDefault()
    {
        lock (_lock)
        {
            if (!File.Exists(_configPath))
            {
                return ProxyRulesConfig.Default;
            }

            try
            {
                var raw = JsonSerializer.Deserialize<StoredRulesFile>(File.ReadAllText(_configPath), JsonOptions);
                if (raw == null || raw.Version != 1)
                {
                    return ProxyRulesConfig.Default;
                }

                var check = ProxyPolicy.ValidateRulesConfig(raw.PlatformAllowlist, raw.SandboxBlocklist, raw.AllowedPorts);
                return check.Ok && check.Normalized != null ? check.Normalized : ProxyRulesConfig.Default;
            }
            catch
            {
                return ProxyRulesConfig.Default;
            }
        }
    }

    public void Save(ProxyRulesConfig config)
    {
        lock (_lock)
        {
            var payload = new StoredRulesFile
            {
                Version = config.Version,
                PlatformAllowlist = [.. config.PlatformAllowlist],
                SandboxBlocklist = [.. config.SandboxBlocklist],
                AllowedPorts = [.. config.AllowedPorts],
            };
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            var dir = Path.GetDirectoryName(_configPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var tmp = _configPath + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            File.Move(tmp, _configPath, overwrite: true);
        }
    }
}
