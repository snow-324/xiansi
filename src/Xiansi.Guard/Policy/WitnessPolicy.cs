using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Xiansi.Guard.Policy;

/// <summary>审计链检查点（写入本机事件日志与可选机外 HTTPS 见证）。</summary>
public sealed record WitnessCheckpoint(
    long Seq,
    string HeadHash,
    string ConfigHash,
    string Mode,
    string Event,
    DateTimeOffset TimeUtc,
    string DataDirId,
    long Epoch,
    DateTimeOffset? ModeExpiresAt = null);

/// <summary>本机事件日志核验结果（先验 MAC 再对账，区分同用户伪造与真实链头失配）。</summary>
public sealed record WitnessVerificationResult(
    bool Ok,
    string? Reason,
    bool ForgedDetected,
    int ForgedCount,
    long HighestValidEpoch,
    long HighestValidSeq);

/// <summary>机外见证配置校验结果。</summary>
public sealed record WitnessConfigValidation(
    bool Ok,
    string? Error,
    string? NormalizedUrl = null,
    string? Host = null,
    string? Method = null,
    string? Body = null,
    string? NormalizedProxyUrl = null,
    string? ProxyDisplay = null);

/// <summary>
/// M7-2 策略核心：综合配置哈希、数据目录短指纹、检查点 HMAC-SHA256 签名与核验、
/// 伪造鉴别与代际重新锚定判定、机外推送 URL/代理校验、脱敏载荷构建与重试退避策略。
/// 纯逻辑、无 IO，要求 100% 行与分支覆盖。
/// </summary>
public static class WitnessPolicy
{
    public const string MessagePrefix = "XIANSI_WITNESS_V1";
    public const string RemotePrefix = "闲思审计";
    public const int MaxUrlLength = 2048;
    public const int PeriodicAuditInterval = 50;
    public static readonly TimeSpan FullAccessCheckpointInterval = TimeSpan.FromHours(1);
    public static readonly TimeSpan RemoteOutageAlertThreshold = TimeSpan.FromHours(24);

    /// <summary>综合配置哈希：覆盖 guard.json、reviewer.json、witness.json（不存在时以 &lt;missing&gt; 参与计算）。</summary>
    public static string ComputeCompositeConfigHash(string guardConfigHash, string? reviewerConfigHash, string? witnessConfigHash)
    {
        var canonical = string.Concat(
            "guard.json=", guardConfigHash.ToLowerInvariant(), "\n",
            "reviewer.json=", string.IsNullOrEmpty(reviewerConfigHash) ? "<missing>" : reviewerConfigHash.ToLowerInvariant(), "\n",
            "witness.json=", string.IsNullOrEmpty(witnessConfigHash) ? "<missing>" : witnessConfigHash.ToLowerInvariant());
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>规范化数据目录的 16 位短指纹（区分不同安装与测试夹具，绝不泄露真实路径）。</summary>
    public static string ComputeDataDirId(string dataDir)
    {
        var normalized = dataDir.Trim().TrimEnd('\\', '/').ToLowerInvariant();
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
    }

    /// <summary>取哈希前 16 位用于脱敏展示与机外推送。</summary>
    public static string ShortHash(string hash) => hash.Length <= 16 ? hash : hash[..16];

    /// <summary>构造带 Guard 独占密钥 HMAC-SHA256 的本机事件日志见证文本。</summary>
    public static string FormatEventMessage(WitnessCheckpoint cp, byte[] hmacKey)
    {
        var expPart = cp.ModeExpiresAt is { } exp
            ? "|exp=" + exp.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)
            : string.Empty;
        var payload = string.Concat(
            MessagePrefix,
            "|dir=", SanitizeToken(cp.DataDirId),
            "|epoch=", cp.Epoch.ToString(CultureInfo.InvariantCulture),
            "|seq=", cp.Seq.ToString(CultureInfo.InvariantCulture),
            "|head=", SanitizeToken(cp.HeadHash),
            "|cfg=", SanitizeToken(cp.ConfigHash),
            "|mode=", SanitizeToken(cp.Mode),
            "|event=", SanitizeToken(cp.Event),
            "|at=", cp.TimeUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
            expPart);
        var mac = ComputeHmacHex(hmacKey, payload);
        return payload + "|mac=" + mac;
    }

    /// <summary>
    /// 逐条解析并验签本机事件日志条目。
    /// 返回 <c>belongsToDir</c> 表示该条目是否指向本数据目录（无论 MAC 是否有效），以便精准识别针对本目录的同用户伪造。
    /// </summary>
    public static bool TryVerifyEventMessage(
        string message,
        byte[] hmacKey,
        string expectedDataDirId,
        out WitnessCheckpoint? checkpoint,
        out bool belongsToDir)
    {
        checkpoint = null;
        belongsToDir = false;
        if (string.IsNullOrWhiteSpace(message))
        {
            return false;
        }

        var trimmed = message.Trim();
        if (!trimmed.StartsWith(MessagePrefix + "|", StringComparison.Ordinal))
        {
            return false;
        }

        var macIdx = trimmed.LastIndexOf("|mac=", StringComparison.Ordinal);
        var payload = macIdx > 0 ? trimmed[..macIdx] : trimmed;
        var dir = ExtractField(payload, "dir");
        if (!string.Equals(dir, expectedDataDirId, StringComparison.Ordinal))
        {
            return false;
        }

        belongsToDir = true;
        if (macIdx <= 0)
        {
            return false;
        }

        var macHex = trimmed[(macIdx + 5)..].Trim();
        if (!VerifyHmacHex(hmacKey, payload, macHex))
        {
            return false;
        }

        if (!long.TryParse(ExtractField(payload, "epoch"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var epoch)
            || !long.TryParse(ExtractField(payload, "seq"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var seq)
            || !DateTimeOffset.TryParse(ExtractField(payload, "at"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var atUtc))
        {
            return false;
        }

        var head = ExtractField(payload, "head");
        var cfg = ExtractField(payload, "cfg");
        var mode = ExtractField(payload, "mode");
        var ev = ExtractField(payload, "event");
        if (string.IsNullOrEmpty(head) || string.IsNullOrEmpty(cfg) || string.IsNullOrEmpty(mode) || string.IsNullOrEmpty(ev))
        {
            return false;
        }

        DateTimeOffset? expUtc = null;
        var expRaw = ExtractField(payload, "exp");
        if (expRaw != null && DateTimeOffset.TryParse(expRaw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedExp))
        {
            expUtc = parsedExp;
        }

        checkpoint = new WitnessCheckpoint(seq, head, cfg, mode, ev, atUtc, expectedDataDirId, epoch, expUtc);
        return true;
    }

    /// <summary>
    /// 启动核验：对本数据目录对应的全部事件日志条目先验 MAC 再对账。
    /// - MAC 无效的同源伪造条目计入 ForgedCount 但不污染合法链头；
    /// - 仅核对最新有效代际（epoch）的检查点，避免重新锚定后旧代际自锁；
    /// - 若已有历史见证记录（expectExistingWitness=true）却在扫描窗口内找不到任何合法 MAC 锚点且存在同源伪造或扫描截断，
    ///   按失败即关闭判定 witness_flood_or_missing，防止同用户泛洪致盲；
    /// - 若有效代际高于当前库代际、数据库 seq 回退、数据库缺失或对应 seq 哈希不一致，判定 witness_mismatch。
    /// </summary>
    public static WitnessVerificationResult EvaluateWitnessLog(
        IEnumerable<string> rawMessages,
        byte[] hmacKey,
        string dataDirId,
        long currentEpoch,
        long dbLastSeq,
        Func<long, string?> lookupHashBySeq,
        bool expectExistingWitness = false,
        bool scanTruncated = false)
    {
        var valid = new List<WitnessCheckpoint>();
        var forgedCount = 0;

        foreach (var raw in rawMessages)
        {
            if (TryVerifyEventMessage(raw, hmacKey, dataDirId, out var cp, out var belongsToDir))
            {
                valid.Add(cp!);
            }
            else if (belongsToDir)
            {
                forgedCount++;
            }
        }

        if (valid.Count == 0)
        {
            if (expectExistingWitness && (forgedCount > 0 || scanTruncated))
            {
                return new WitnessVerificationResult(
                    Ok: false,
                    Reason: "witness_flood_or_missing",
                    ForgedDetected: forgedCount > 0,
                    ForgedCount: forgedCount,
                    HighestValidEpoch: 0,
                    HighestValidSeq: 0);
            }

            return new WitnessVerificationResult(
                Ok: true,
                Reason: null,
                ForgedDetected: forgedCount > 0,
                ForgedCount: forgedCount,
                HighestValidEpoch: 0,
                HighestValidSeq: 0);
        }

        var maxEpoch = valid.Max(c => c.Epoch);
        var active = valid.Where(c => c.Epoch == maxEpoch).ToList();
        var maxSeq = active.Max(c => c.Seq);

        if (maxEpoch > currentEpoch)
        {
            return new WitnessVerificationResult(false, "witness_mismatch", forgedCount > 0, forgedCount, maxEpoch, maxSeq);
        }

        if (dbLastSeq < maxSeq)
        {
            return new WitnessVerificationResult(false, "witness_mismatch", forgedCount > 0, forgedCount, maxEpoch, maxSeq);
        }

        foreach (var cp in active)
        {
            if (cp.Seq == 0)
            {
                continue;
            }

            var actualHash = lookupHashBySeq(cp.Seq);
            if (!string.Equals(actualHash, cp.HeadHash, StringComparison.OrdinalIgnoreCase))
            {
                return new WitnessVerificationResult(false, "witness_mismatch", forgedCount > 0, forgedCount, maxEpoch, maxSeq);
            }
        }

        return new WitnessVerificationResult(
            Ok: true,
            Reason: null,
            ForgedDetected: forgedCount > 0,
            ForgedCount: forgedCount,
            HighestValidEpoch: maxEpoch,
            HighestValidSeq: maxSeq);
    }

    /// <summary>校验机外见证推送配置（url、method、body、可选 proxy_url）。</summary>
    public static WitnessConfigValidation ValidateRemoteConfig(string? url, string? method, string? body, string? proxyUrl)
    {
        if (!TryValidateEndpointUrl(url, out var normalizedUrl, out var host, out _))
        {
            return new WitnessConfigValidation(false, "url must be https (or loopback http) without userinfo or fragment");
        }

        var normMethod = method?.Trim().ToUpperInvariant();
        if (normMethod is not ("GET" or "POST"))
        {
            return new WitnessConfigValidation(false, "method must be GET or POST");
        }

        var normBody = body?.Trim().ToLowerInvariant();
        if (normBody is not ("json" or "text"))
        {
            return new WitnessConfigValidation(false, "body must be json or text");
        }

        string? normalizedProxy = null;
        string? proxyDisplay = null;
        if (!string.IsNullOrEmpty(proxyUrl))
        {
            if (!TryValidateEndpointUrl(proxyUrl, out var np, out _, out var pd))
            {
                return new WitnessConfigValidation(false, "proxy_url must be https (or loopback http) without userinfo or fragment");
            }

            normalizedProxy = np;
            proxyDisplay = pd;
        }

        return new WitnessConfigValidation(true, null, normalizedUrl, host, normMethod, normBody, normalizedProxy, proxyDisplay);
    }

    /// <summary>校验 URL：仅允许 https 或本机回环 http；拒绝 userinfo、# 片段、控制/空白字符与超长。</summary>
    public static bool TryValidateEndpointUrl(string? raw, out string normalized, out string host, out string displayOrigin)
    {
        normalized = string.Empty;
        host = string.Empty;
        displayOrigin = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > MaxUrlLength || trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment)
            || string.IsNullOrEmpty(uri.Host)
            || uri.HostNameType == UriHostNameType.Unknown)
        {
            return false;
        }

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isLoopbackHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && IsLoopbackHost(uri);
        if (!isHttps && !isLoopbackHttp)
        {
            return false;
        }

        normalized = trimmed;
        host = uri.DnsSafeHost;
        displayOrigin = uri.IsDefaultPort
            ? $"{uri.Scheme.ToLowerInvariant()}://{uri.Host}"
            : $"{uri.Scheme.ToLowerInvariant()}://{uri.Host}:{uri.Port}";
        return true;
    }

    private static bool IsLoopbackHost(Uri uri)
    {
        var host = uri.DnsSafeHost;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip);
    }

    /// <summary>构造机外见证脱敏纯文本载荷（绝不含主机名、用户名、任何本地路径或卡片内容）。</summary>
    public static string FormatRemotePayloadText(WitnessCheckpoint cp) =>
        string.Concat(
            RemotePrefix,
            " | event=", SanitizeToken(cp.Event),
            " | seq=", cp.Seq.ToString(CultureInfo.InvariantCulture),
            " | head=", ShortHash(cp.HeadHash),
            " | cfg=", ShortHash(cp.ConfigHash),
            " | mode=", SanitizeToken(cp.Mode),
            " | at=", cp.TimeUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));

    private static readonly JsonSerializerOptions RemoteJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>构造机外见证脱敏 JSON 载荷（绝不含主机名、用户名、任何本地路径或卡片内容）。</summary>
    public static string FormatRemotePayloadJson(WitnessCheckpoint cp) =>
        JsonSerializer.Serialize(new
        {
            prefix = RemotePrefix,
            @event = SanitizeToken(cp.Event),
            seq = cp.Seq,
            head = ShortHash(cp.HeadHash),
            cfg = ShortHash(cp.ConfigHash),
            mode = SanitizeToken(cp.Mode),
            at = cp.TimeUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
        }, RemoteJsonOptions);

    /// <summary>构造 GET 推送目标 URL：若包含 {text} 占位符则 URL 编码替换，否则追加 ?text= / &amp;text=。</summary>
    public static string BuildGetUrl(string templateUrl, string payloadText)
    {
        var encoded = Uri.EscapeDataString(payloadText);
        if (templateUrl.Contains("{text}", StringComparison.Ordinal))
        {
            return templateUrl.Replace("{text}", encoded, StringComparison.Ordinal);
        }

        var sep = templateUrl.Contains('?', StringComparison.Ordinal) ? "&text=" : "?text=";
        return templateUrl + sep + encoded;
    }

    /// <summary>指数退避间隔：1m, 2m, 4m, 8m, 15m, 30m, 60m 上限。</summary>
    public static TimeSpan ComputeRetryDelay(int attempt) => attempt switch
    {
        <= 1 => TimeSpan.FromMinutes(1),
        2 => TimeSpan.FromMinutes(2),
        3 => TimeSpan.FromMinutes(4),
        4 => TimeSpan.FromMinutes(8),
        5 => TimeSpan.FromMinutes(15),
        6 => TimeSpan.FromMinutes(30),
        _ => TimeSpan.FromMinutes(60),
    };

    /// <summary>判定机外见证是否已连续 24 小时无法送达。</summary>
    public static bool IsRemoteOutageAlertDue(DateTimeOffset? firstFailingAt, DateTimeOffset now) =>
        firstFailingAt is { } start && (now - start) >= RemoteOutageAlertThreshold;

    /// <summary>判定给定事件是否属于高优先级紧急告警推送（完整性异常或事件日志伪造）。</summary>
    public static bool IsPriorityEvent(string eventName) =>
        eventName is "integrity_locked" or "forged_witness_detected";

    private static string ComputeHmacHex(byte[] key, string payload) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload)));

    private static bool VerifyHmacHex(byte[] key, string payload, string actualHex)
    {
        var expected = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload));
        byte[] actual;
        try
        {
            actual = Convert.FromHexString(actualHex);
        }
        catch (FormatException)
        {
            return false;
        }

        return actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    private static string? ExtractField(string payload, string fieldName)
    {
        var token = "|" + fieldName + "=";
        var start = payload.IndexOf(token, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        start += token.Length;
        var end = payload.IndexOf('|', start);
        return end < 0 ? payload[start..] : payload[start..end];
    }

    private static string SanitizeToken(string value) =>
        value.Replace('|', '_').Replace('\r', '_').Replace('\n', '_');
}
