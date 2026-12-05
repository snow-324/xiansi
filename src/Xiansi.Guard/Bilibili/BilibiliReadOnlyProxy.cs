using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Xiansi.Guard.Policy.Bilibili;

namespace Xiansi.Guard.Bilibili;

/// <summary>B 站免登只读代理接口（仅访问公开免登接口，如 /x/web-interface/view）。</summary>
public interface IBilibiliReadOnlyProxy
{
    Task<BilibiliVideoInfo> GetVideoAsync(string bvid, CancellationToken ct = default);
}

/// <summary>
/// 免登只读 HTTP 代理实现：
/// - 支持 /x/web-interface/view 等公开接口，绝不携带 Cookie/登录态；
/// - 内置 2-5 秒随机抖动与短 TTL 缓存（默认 60 秒）；
/// - 遇 -352 / -412 或 HTTP 412 自动触发熔断冷却，绝不死循环重试。
/// </summary>
public sealed class HttpBilibiliReadOnlyProxy : IBilibiliReadOnlyProxy, IDisposable
{
    private const string DefaultBaseUrl = "https://api.bilibili.com";
    private const int MaxCacheEntries = 256;

    private sealed record CacheEntry(BilibiliVideoInfo Info, DateTimeOffset ExpiresAt);

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly BilibiliCircuitBreaker _breaker;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _cacheTtl;
    private readonly int _jitterMinMs;
    private readonly int _jitterMaxMs;
    private readonly Func<int, int, int> _randomInt;
    private readonly Func<TimeSpan, CancellationToken, Task> _delayAsync;
    private readonly string _baseUrl;
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public HttpBilibiliReadOnlyProxy(
        BilibiliCircuitBreaker breaker,
        HttpMessageHandler? handler = null,
        TimeProvider? clock = null,
        TimeSpan? cacheTtl = null,
        int jitterMinMs = 2000,
        int jitterMaxMs = 5000,
        Func<int, int, int>? randomInt = null,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null,
        string baseUrl = DefaultBaseUrl)
    {
        _breaker = breaker ?? throw new ArgumentNullException(nameof(breaker));
        _clock = clock ?? TimeProvider.System;
        _cacheTtl = cacheTtl ?? TimeSpan.FromSeconds(60);
        _jitterMinMs = Math.Max(0, jitterMinMs);
        _jitterMaxMs = Math.Max(_jitterMinMs, jitterMaxMs);
        _randomInt = randomInt ?? ((min, max) => Random.Shared.Next(min, max + 1));
        _delayAsync = delayAsync ?? ((d, token) => d > TimeSpan.Zero ? Task.Delay(d, token) : Task.CompletedTask);
        _baseUrl = baseUrl.TrimEnd('/');

        if (handler != null)
        {
            _http = new HttpClient(handler, disposeHandler: false);
            _ownsHttp = true;
        }
        else
        {
            var sockets = new SocketsHttpHandler
            {
                UseCookies = false,
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            };
            _http = new HttpClient(sockets, disposeHandler: true);
            _ownsHttp = true;
        }

        _http.Timeout = TimeSpan.FromSeconds(15);
    }

    public async Task<BilibiliVideoInfo> GetVideoAsync(string bvid, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(bvid))
        {
            return new BilibiliVideoInfo(false, null, null, null, null, null, null, 0, 0, 0, false, "invalid_bvid", "bvid is required");
        }

        var normalizedBvid = bvid.Trim();
        var now = _clock.GetUtcNow();
        if (_cache.TryGetValue(normalizedBvid, out var cached) && now < cached.ExpiresAt)
        {
            return cached.Info with { FromCache = true };
        }

        var cooldown = _breaker.Check();
        if (cooldown.Blocked)
        {
            return new BilibiliVideoInfo(
                false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false,
                cooldown.Code,
                $"Bilibili read proxy is in risk-control cooldown ({Math.Ceiling(cooldown.Remaining.TotalSeconds)}s remaining)");
        }

        var jitterMs = _jitterMaxMs > _jitterMinMs ? _randomInt(_jitterMinMs, _jitterMaxMs) : _jitterMinMs;
        if (jitterMs > 0)
        {
            await _delayAsync(TimeSpan.FromMilliseconds(jitterMs), ct).ConfigureAwait(false);
        }

        var url = $"{_baseUrl}/x/web-interface/view?bvid={Uri.EscapeDataString(normalizedBvid)}";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.TryAddWithoutValidation("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
        req.Headers.TryAddWithoutValidation("Referer", "https://www.bilibili.com/");

        HttpResponseMessage resp;
        try
        {
            resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new BilibiliVideoInfo(false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false, "bili_http_error", ex.Message);
        }

        using (resp)
        {
            var statusCode = (int)resp.StatusCode;
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            if (BilibiliPolicy.IsRiskControlTriggered(0, statusCode, false))
            {
                _breaker.Trip($"http_{statusCode}", statusCode);
                return new BilibiliVideoInfo(false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false, "bili_risk_cooldown", $"HTTP {statusCode} risk control triggered", statusCode);
            }

            if (!resp.IsSuccessStatusCode)
            {
                return new BilibiliVideoInfo(false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false, "bili_http_status", $"HTTP {statusCode}", statusCode);
            }

            try
            {
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;
                var apiCode = root.TryGetProperty("code", out var codeEl) && codeEl.TryGetInt32(out var c) ? c : -1;
                var message = root.TryGetProperty("message", out var msgEl) ? msgEl.GetString() : null;

                if (BilibiliPolicy.IsRiskControlTriggered(apiCode, statusCode, false))
                {
                    _breaker.Trip($"api_code_{apiCode}", apiCode);
                    return new BilibiliVideoInfo(false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false, "bili_risk_cooldown", message ?? $"risk control code {apiCode}", apiCode);
                }

                if (apiCode != 0 || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object)
                {
                    return new BilibiliVideoInfo(false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false, "bili_api_error", message ?? $"api code {apiCode}", apiCode);
                }

                var info = ParseVideoData(normalizedBvid, data);
                if (_cache.Count >= MaxCacheEntries)
                {
                    _cache.Clear();
                }

                _cache[normalizedBvid] = new CacheEntry(info, _clock.GetUtcNow() + _cacheTtl);
                return info;
            }
            catch (JsonException ex)
            {
                return new BilibiliVideoInfo(false, normalizedBvid, null, null, null, null, null, 0, 0, 0, false, "bili_invalid_json", ex.Message);
            }
        }
    }

    private static BilibiliVideoInfo ParseVideoData(string fallbackBvid, JsonElement data)
    {
        var bvid = data.TryGetProperty("bvid", out var bv) && bv.ValueKind == JsonValueKind.String ? bv.GetString() : fallbackBvid;
        long? aid = data.TryGetProperty("aid", out var a) && a.TryGetInt64(out var aidVal) ? aidVal : null;
        var title = data.TryGetProperty("title", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : string.Empty;
        var desc = data.TryGetProperty("desc", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : string.Empty;
        var duration = data.TryGetProperty("duration", out var dur) && dur.TryGetInt32(out var durVal) ? durVal : 0;

        string? ownerName = null;
        long? ownerMid = null;
        if (data.TryGetProperty("owner", out var owner) && owner.ValueKind == JsonValueKind.Object)
        {
            if (owner.TryGetProperty("name", out var on) && on.ValueKind == JsonValueKind.String)
            {
                ownerName = on.GetString();
            }

            if (owner.TryGetProperty("mid", out var om) && om.TryGetInt64(out var omVal))
            {
                ownerMid = omVal;
            }
        }

        long views = 0;
        long likes = 0;
        if (data.TryGetProperty("stat", out var stat) && stat.ValueKind == JsonValueKind.Object)
        {
            if (stat.TryGetProperty("view", out var v) && v.TryGetInt64(out var vVal))
            {
                views = vVal;
            }

            if (stat.TryGetProperty("like", out var l) && l.TryGetInt64(out var lVal))
            {
                likes = lVal;
            }
        }

        return new BilibiliVideoInfo(
            Ok: true,
            Bvid: bvid,
            Aid: aid,
            Title: title,
            Description: desc,
            OwnerName: ownerName,
            OwnerMid: ownerMid,
            DurationSeconds: duration,
            ViewCount: views,
            LikeCount: likes,
            FromCache: false);
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
