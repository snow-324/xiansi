using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Platform;

public sealed record ExplicitProxyView(bool Configured, string? ProxyDisplay)
{
    public static ExplicitProxyView Unconfigured { get; } = new(false, null);
}

/// <summary>
/// Guard 服务态显式上游代理持久化存储（ADR-036 S10）：
/// 服务账户无法读取登录用户的 <c>HKCU</c> 代理设置，因此通过审批管道 <c>proxy.set</c> 独立配置并以 CurrentUser DPAPI 加密落盘于 <c>proxy.json</c>；
/// 供审查模型与机外见证共用，并纳入综合配置哈希与自身文件保护。
/// </summary>
public sealed class ExplicitProxyStore
{
    public const string DefaultFileName = "proxy.json";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Xiansi.Guard.ExplicitProxy.v1");
    private readonly string _configPath;
    private readonly IDpapiProtector _protector;
    private readonly object _lock = new();

    private sealed class StoredProxyFile
    {
        [JsonPropertyName("version")]
        public int Version { get; set; } = 1;

        [JsonPropertyName("encrypted_proxy_url")]
        public string? EncryptedProxyUrl { get; set; }

        [JsonPropertyName("proxy_display")]
        public string? ProxyDisplay { get; set; }
    }

    public ExplicitProxyStore(string configPath, IDpapiProtector protector)
    {
        _configPath = configPath;
        _protector = protector;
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

    public ExplicitProxyView GetView()
    {
        lock (_lock)
        {
            var stored = TryLoadLocked();
            return stored == null || string.IsNullOrWhiteSpace(stored.EncryptedProxyUrl)
                ? ExplicitProxyView.Unconfigured
                : new ExplicitProxyView(true, stored.ProxyDisplay);
        }
    }

    public string? TryResolveProxyUrl()
    {
        lock (_lock)
        {
            var stored = TryLoadLocked();
            if (stored == null || string.IsNullOrWhiteSpace(stored.EncryptedProxyUrl))
            {
                return null;
            }

            try
            {
                var cipher = Convert.FromBase64String(stored.EncryptedProxyUrl);
                var plain = _protector.Unprotect(cipher, Entropy);
                return Encoding.UTF8.GetString(plain);
            }
            catch
            {
                return null;
            }
        }
    }

    public void Save(string normalizedProxyUrl, string proxyDisplay)
    {
        lock (_lock)
        {
            var cipher = _protector.Protect(Encoding.UTF8.GetBytes(normalizedProxyUrl), Entropy);
            var payload = new StoredProxyFile
            {
                Version = 1,
                EncryptedProxyUrl = Convert.ToBase64String(cipher),
                ProxyDisplay = proxyDisplay,
            };
            var json = JsonSerializer.Serialize(payload);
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

    public void Clear()
    {
        lock (_lock)
        {
            if (File.Exists(_configPath))
            {
                File.Delete(_configPath);
            }
        }
    }

    private StoredProxyFile? TryLoadLocked()
    {
        if (!File.Exists(_configPath))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<StoredProxyFile>(File.ReadAllText(_configPath));
        }
        catch
        {
            return null;
        }
    }
}
