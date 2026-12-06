using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy.Qq;

namespace Xiansi.Guard.Qq;

public sealed record QqConfigSnapshot
{
    public long BotQq { get; init; }
    public long OwnerQq { get; init; }
    public string WsUrl { get; init; } = string.Empty;
    public bool TokenConfigured { get; init; }
    public IReadOnlyList<long> AllowedGroups { get; init; } = [];
    public string FriendRequestPolicy { get; init; } = "card";

    public HashSet<long> AllowedGroupSet => [.. AllowedGroups];

    /// <summary>安全视图（绝不含 Token 明文）。</summary>
    public JsonObject ToSafeJson() => new()
    {
        ["bot_qq"] = BotQq,
        ["owner_qq"] = OwnerQq,
        ["ws_url"] = WsUrl,
        ["token_configured"] = TokenConfigured,
        ["allowed_groups"] = new JsonArray([.. AllowedGroups.Select(g => (JsonNode)g)]),
        ["friend_request_policy"] = FriendRequestPolicy,
    };
}

/// <summary>
/// QQ 渠道配置存储（放在 Guard 受保护配置目录下 qq.json）：
/// Token 使用 CurrentUser DPAPI 加密落盘，永不以明文落盘，永不通过 config_get/status/日志/审计回显。
/// </summary>
public sealed class QqConfigStore
{
    public const string DefaultFileName = "qq.json";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Xiansi.Guard.QqConfig.v1");
    private readonly string _configPath;
    private readonly IDpapiProtector _protector;
    private readonly object _lock = new();

    private sealed class StoredQqConfig
    {
        [JsonPropertyName("version")]
        public int Version { get; set; } = 1;

        [JsonPropertyName("bot_qq")]
        public long BotQq { get; set; }

        [JsonPropertyName("owner_qq")]
        public long OwnerQq { get; set; }

        [JsonPropertyName("ws_url")]
        public string WsUrl { get; set; } = string.Empty;

        [JsonPropertyName("encrypted_token")]
        public string? EncryptedToken { get; set; }

        [JsonPropertyName("allowed_groups")]
        public List<long> AllowedGroups { get; set; } = [];

        [JsonPropertyName("friend_request_policy")]
        public string FriendRequestPolicy { get; set; } = "card";
    }

    public QqConfigStore(string configPath, IDpapiProtector protector)
    {
        _configPath = configPath;
        _protector = protector;
    }

    public string ConfigPath => _configPath;

    public QqConfigSnapshot GetSnapshot()
    {
        lock (_lock)
        {
            var s = LoadOrDefaultLocked();
            return ToSnapshot(s);
        }
    }

    public string? TryResolveToken()
    {
        lock (_lock)
        {
            var s = LoadOrDefaultLocked();
            if (string.IsNullOrWhiteSpace(s.EncryptedToken))
            {
                return null;
            }

            try
            {
                var cipher = Convert.FromBase64String(s.EncryptedToken);
                var plain = _protector.Unprotect(cipher, Entropy);
                return Encoding.UTF8.GetString(plain);
            }
            catch
            {
                return null;
            }
        }
    }

    /// <summary>生成 32 字节强随机 Token（64 位十六进制），加密落盘并仅在本次返回一次。</summary>
    public string GenerateAndSaveToken()
    {
        var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        lock (_lock)
        {
            var s = LoadOrDefaultLocked();
            s.EncryptedToken = EncryptToken(token);
            SaveLocked(s);
        }

        return token;
    }

    public (bool Ok, string Code, QqConfigSnapshot? Snapshot) Update(
        long? botQq,
        long? ownerQq,
        string? wsUrl,
        string? token,
        IReadOnlyList<long>? allowedGroups,
        string? friendRequestPolicy)
    {
        if (wsUrl != null)
        {
            var urlCheck = QqInboundPolicy.ValidateWsUrl(wsUrl);
            if (!urlCheck.Allowed)
            {
                return (false, urlCheck.Code, null);
            }
        }

        if (friendRequestPolicy != null && friendRequestPolicy is not ("card" or "deny"))
        {
            return (false, "invalid_friend_request_policy", null);
        }

        if (botQq is <= 0)
        {
            return (false, "invalid_bot_qq", null);
        }

        if (ownerQq is <= 0)
        {
            return (false, "invalid_owner_qq", null);
        }

        if (allowedGroups != null && allowedGroups.Any(g => g <= 0))
        {
            return (false, "invalid_allowed_group", null);
        }

        lock (_lock)
        {
            var s = LoadOrDefaultLocked();
            if (botQq.HasValue)
            {
                s.BotQq = botQq.Value;
            }

            if (ownerQq.HasValue)
            {
                s.OwnerQq = ownerQq.Value;
            }

            if (wsUrl != null)
            {
                s.WsUrl = wsUrl.Trim();
            }

            if (token != null)
            {
                s.EncryptedToken = string.IsNullOrEmpty(token) ? null : EncryptToken(token);
            }

            if (allowedGroups != null)
            {
                s.AllowedGroups = [.. allowedGroups.Distinct()];
            }

            if (friendRequestPolicy != null)
            {
                s.FriendRequestPolicy = friendRequestPolicy;
            }

            SaveLocked(s);
            return (true, "ok", ToSnapshot(s));
        }
    }

    /// <summary>脱敏辅助：从任意异常或文本中抹除当前 Token 明文。</summary>
    public string RedactToken(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var token = TryResolveToken();
        if (string.IsNullOrEmpty(token))
        {
            return text;
        }

        return text.Replace(token, "[REDACTED]", StringComparison.Ordinal);
    }

    private string EncryptToken(string plain)
    {
        var cipher = _protector.Protect(Encoding.UTF8.GetBytes(plain), Entropy);
        return Convert.ToBase64String(cipher);
    }

    private StoredQqConfig LoadOrDefaultLocked()
    {
        if (!File.Exists(_configPath))
        {
            return new StoredQqConfig();
        }

        try
        {
            var json = File.ReadAllText(_configPath, Encoding.UTF8);
            return JsonSerializer.Deserialize<StoredQqConfig>(json) ?? new StoredQqConfig();
        }
        catch
        {
            return new StoredQqConfig();
        }
    }

    private void SaveLocked(StoredQqConfig s)
    {
        var dir = Path.GetDirectoryName(_configPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = _configPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(s, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        File.Move(tmp, _configPath, overwrite: true);
    }

    private static QqConfigSnapshot ToSnapshot(StoredQqConfig s) => new()
    {
        BotQq = s.BotQq,
        OwnerQq = s.OwnerQq,
        WsUrl = s.WsUrl,
        TokenConfigured = !string.IsNullOrWhiteSpace(s.EncryptedToken),
        AllowedGroups = [.. s.AllowedGroups],
        FriendRequestPolicy = s.FriendRequestPolicy is "card" or "deny" ? s.FriendRequestPolicy : "card",
    };
}
