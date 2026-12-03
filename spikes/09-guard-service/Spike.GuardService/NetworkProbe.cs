using System.Net;

namespace Spike.GuardService;

internal sealed record ProxyProbeSingleResult(
    bool Configured,
    string? ProxyUrl,
    string? ResolvedProxyUri,
    bool Ok,
    int? StatusCode,
    string? Error);

internal sealed record NetworkProbeReport(
    string TargetUrl,
    ProxyProbeSingleResult DefaultProxy,
    ProxyProbeSingleResult ExplicitProxy);

internal static class NetworkProbe
{
    public const string TargetUrl = "https://www.microsoft.com/";

    public static async Task<NetworkProbeReport> ProbeAsync(string? explicitProxyUrl, CancellationToken ct)
    {
        var defaultResult = await ProbeSingleAsync(useExplicit: false, explicitProxyUrl: null, ct).ConfigureAwait(false);
        var explicitResult = string.IsNullOrWhiteSpace(explicitProxyUrl)
            ? new ProxyProbeSingleResult(false, null, null, false, null, "not_configured (未通过 -Proxy 指定显式代理)")
            : await ProbeSingleAsync(useExplicit: true, explicitProxyUrl: explicitProxyUrl.Trim(), ct).ConfigureAwait(false);

        return new NetworkProbeReport(TargetUrl, defaultResult, explicitResult);
    }

    private static async Task<ProxyProbeSingleResult> ProbeSingleAsync(bool useExplicit, string? explicitProxyUrl, CancellationToken ct)
    {
        string? resolvedUri = null;
        try
        {
            using var handler = new HttpClientHandler
            {
                UseProxy = true,
                AllowAutoRedirect = false,
            };

            if (useExplicit && !string.IsNullOrWhiteSpace(explicitProxyUrl))
            {
                var proxy = new WebProxy(explicitProxyUrl);
                handler.Proxy = proxy;
                resolvedUri = proxy.GetProxy(new Uri(TargetUrl))?.ToString();
            }
            else
            {
                resolvedUri = HttpClient.DefaultProxy.GetProxy(new Uri(TargetUrl))?.ToString();
            }

            using var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(15),
            };
            using var req = new HttpRequestMessage(HttpMethod.Head, TargetUrl);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            return new ProxyProbeSingleResult(
                Configured: true,
                ProxyUrl: explicitProxyUrl,
                ResolvedProxyUri: resolvedUri,
                Ok: true,
                StatusCode: (int)resp.StatusCode,
                Error: null);
        }
        catch (Exception ex)
        {
            var detail = ex.InnerException != null
                ? $"{ex.GetType().Name}: {ex.Message} ({ex.InnerException.GetType().Name}: {ex.InnerException.Message})"
                : $"{ex.GetType().Name}: {ex.Message}";
            return new ProxyProbeSingleResult(
                Configured: true,
                ProxyUrl: explicitProxyUrl,
                ResolvedProxyUri: resolvedUri,
                Ok: false,
                StatusCode: null,
                Error: detail);
        }
    }
}
