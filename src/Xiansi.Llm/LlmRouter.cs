using System.ClientModel;
using System.ClientModel.Primitives;
using System.Globalization;
using System.Text.Json;
using Anthropic;
using Microsoft.Extensions.AI;
using OpenAI;

namespace Xiansi.Llm;

public sealed record LlmCallResult(
    bool Succeeded,
    ChatResponse? Response,
    string? ErrorCode,
    string? ErrorMessage,
    decimal CostCny,
    long InputTokens,
    long OutputTokens,
    bool UsedGatewayCost = false,
    string? ReasoningText = null);

/// <summary>单次 LLM HTTP 调用中从网关响应体（<c>usage.cost</c> 等）或响应头捕获的实计费用。</summary>
public sealed class GatewayBillingCapture
{
    private const decimal MaxReasonableSingleCallCostCny = 10_000m;

    public decimal? ActualCostCny { get; private set; }
    public string? Source { get; private set; }

    public void TryRecord(decimal costCny, string source)
    {
        if (costCny < 0m || costCny > MaxReasonableSingleCallCostCny)
        {
            return;
        }

        ActualCostCny = Math.Round(costCny, 6, MidpointRounding.AwayFromZero);
        Source = source;
    }
}

/// <summary>
/// 底层模型客户端工厂：基于 <c>Microsoft.Extensions.AI</c> 11.0.1 统一 OpenAI 兼容协议（OpenAI 2.15.0）与 Anthropic 协议（Anthropic 13.14.0）。
/// <b>绝不隐式读取环境变量中的 Key</b>：构造前必须拿到显式解析出的 Key，否则不构造任何客户端。
/// </summary>
public static class LlmClientFactory
{
    public static IChatClient CreateRawClient(
        ModelEndpointConfig endpoint,
        string explicitApiKey,
        Func<ModelEndpointConfig, HttpMessageHandler>? handlerFactory = null,
        GatewayBillingCapture? billingCapture = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (string.IsNullOrWhiteSpace(explicitApiKey))
        {
            throw new InvalidOperationException("Explicit API key is required; implicit environment fallback is forbidden.");
        }

        if (string.IsNullOrWhiteSpace(endpoint.BaseUrl))
        {
            throw new InvalidOperationException("Endpoint BaseUrl is required.");
        }

        if (string.IsNullOrWhiteSpace(endpoint.ModelName))
        {
            throw new InvalidOperationException("Endpoint ModelName is required.");
        }

        var httpClient = CreateHttpClient(endpoint, explicitApiKey, handlerFactory, billingCapture);

        return endpoint.Protocol switch
        {
            LlmProtocol.OpenAiCompatible => new OpenAI.Chat.ChatClient(
                endpoint.ModelName,
                new ApiKeyCredential(explicitApiKey),
                new OpenAIClientOptions
                {
                    Endpoint = new Uri(endpoint.BaseUrl),
                    Transport = new HttpClientPipelineTransport(httpClient),
                    NetworkTimeout = TimeSpan.FromSeconds(Math.Clamp(endpoint.TimeoutSeconds, 1, 600)),
                    RetryPolicy = new ClientRetryPolicy(Math.Max(0, endpoint.MaxRetries)),
                }).AsIChatClient(),

            LlmProtocol.Anthropic => new AnthropicClient
            {
                ApiKey = explicitApiKey,
                BaseUrl = endpoint.BaseUrl,
                HttpClient = httpClient,
                Timeout = TimeSpan.FromSeconds(Math.Clamp(endpoint.TimeoutSeconds, 1, 600)),
                MaxRetries = Math.Max(0, endpoint.MaxRetries),
            }.AsIChatClient(endpoint.ModelName, Math.Max(64, endpoint.MaxOutputTokens)),

            _ => throw new NotSupportedException($"Unsupported LLM protocol: {endpoint.Protocol}"),
        };
    }

    public static HttpClient CreateHttpClient(
        ModelEndpointConfig endpoint,
        string explicitApiKey,
        Func<ModelEndpointConfig, HttpMessageHandler>? handlerFactory = null,
        GatewayBillingCapture? billingCapture = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (string.IsNullOrWhiteSpace(explicitApiKey))
        {
            throw new InvalidOperationException("Explicit API key is required; implicit environment fallback is forbidden.");
        }

        var innerHandler = handlerFactory?.Invoke(endpoint) ?? new SocketsHttpHandler
        {
            UseProxy = endpoint.UseSystemProxy,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        HttpMessageHandler handler = NeedsVertexExpressKeyHeader(endpoint.BaseUrl, explicitApiKey)
            ? new VertexExpressKeyHandler(explicitApiKey, innerHandler)
            : innerHandler;
        if (billingCapture != null)
        {
            handler = new BillingMetadataCaptureHandler(billingCapture, handler);
        }

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(Math.Clamp(endpoint.TimeoutSeconds, 1, 600)),
        };
    }

    public static bool NeedsVertexExpressKeyHeader(string baseUrl, string apiKey)
    {
        if (string.IsNullOrWhiteSpace(baseUrl) || !apiKey.StartsWith("AQ.", StringComparison.Ordinal))
        {
            return false;
        }

        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri))
        {
            return false;
        }

        return uri.Host.Equals("aiplatform.googleapis.com", StringComparison.OrdinalIgnoreCase)
            || uri.Host.EndsWith(".aiplatform.googleapis.com", StringComparison.OrdinalIgnoreCase);
    }

    private sealed class VertexExpressKeyHandler(string apiKey, HttpMessageHandler innerHandler) : DelegatingHandler(innerHandler)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            request.Headers.Remove("Authorization");
            request.Headers.Remove("x-goog-api-key");
            request.Headers.TryAddWithoutValidation("x-goog-api-key", apiKey);
            return base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class BillingMetadataCaptureHandler(GatewayBillingCapture capture, HttpMessageHandler innerHandler) : DelegatingHandler(innerHandler)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return response;
            }

            try
            {
                // 1) 先检查响应头中的实计费用
                if (TryExtractCostFromHeaders(response, out var headerCostCny))
                {
                    capture.TryRecord(headerCostCny, "header");
                }

                // 2) 再检查 JSON 响应体 usage.cost / usage.cost_cny（优先于响应头）
                var mediaType = response.Content.Headers.ContentType?.MediaType;
                if (mediaType != null && mediaType.Contains("json", StringComparison.OrdinalIgnoreCase))
                {
                    await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
                    var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    if (TryExtractCostFromJsonBody(body, out var bodyCostCny))
                    {
                        capture.TryRecord(bodyCostCny, "usage");
                    }
                }
            }
            catch
            {
                // 费用元数据解析失败绝不影响主对话响应
            }

            return response;
        }

        private static bool TryExtractCostFromHeaders(HttpResponseMessage response, out decimal costCny)
        {
            costCny = 0m;
            if (TryReadHeaderDecimal(response, "x-cost-cny", out var cny)
                || TryReadHeaderDecimal(response, "x-usage-cost-cny", out cny)
                || TryReadHeaderDecimal(response, "x-xiansi-cost-cny", out cny))
            {
                costCny = cny;
                return true;
            }

            if (TryReadHeaderDecimal(response, "x-openrouter-cost", out var usd)
                || TryReadHeaderDecimal(response, "x-cost-usd", out usd))
            {
                costCny = usd * ModelPricingCatalog.DefaultUsdToCnyRate;
                return true;
            }

            if (TryReadHeaderDecimal(response, "x-usage-cost", out var generic)
                || TryReadHeaderDecimal(response, "x-billing-cost", out generic))
            {
                var curr = ReadHeaderString(response, "x-billing-currency") ?? ReadHeaderString(response, "x-cost-currency");
                var rate = string.Equals(curr, "CNY", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(curr, "RMB", StringComparison.OrdinalIgnoreCase)
                    ? 1m
                    : ModelPricingCatalog.DefaultUsdToCnyRate;
                costCny = generic * rate;
                return true;
            }

            return false;
        }

        private static bool TryExtractCostFromJsonBody(string body, out decimal costCny)
        {
            costCny = 0m;
            if (string.IsNullOrWhiteSpace(body))
            {
                return false;
            }

            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("usage", out var usage)
                || usage.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (TryReadJsonNonNegativeDecimal(usage, "cost_cny", out var directCny)
                || TryReadJsonNonNegativeDecimal(usage, "actual_cost_cny", out directCny))
            {
                costCny = directCny;
                return true;
            }

            if (TryReadJsonNonNegativeDecimal(usage, "cost", out var rawCost)
                || TryReadJsonNonNegativeDecimal(usage, "total_cost", out rawCost))
            {
                var curr = ReadJsonString(usage, "cost_currency") ?? ReadJsonString(usage, "currency");
                var rate = string.Equals(curr, "CNY", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(curr, "RMB", StringComparison.OrdinalIgnoreCase)
                    ? 1m
                    : ModelPricingCatalog.DefaultUsdToCnyRate;
                costCny = rawCost * rate;
                return true;
            }

            return false;
        }

        private static bool TryReadHeaderDecimal(HttpResponseMessage response, string headerName, out decimal value)
        {
            value = 0m;
            var raw = ReadHeaderString(response, headerName);
            return !string.IsNullOrWhiteSpace(raw)
                && decimal.TryParse(raw.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out value)
                && value >= 0m;
        }

        private static string? ReadHeaderString(HttpResponseMessage response, string headerName)
        {
            if (response.Headers.TryGetValues(headerName, out var vals))
            {
                return vals.FirstOrDefault();
            }

            if (response.Content.Headers.TryGetValues(headerName, out var cVals))
            {
                return cVals.FirstOrDefault();
            }

            return null;
        }

        private static bool TryReadJsonNonNegativeDecimal(JsonElement obj, string propName, out decimal value)
        {
            value = 0m;
            if (!obj.TryGetProperty(propName, out var el))
            {
                return false;
            }

            if (el.ValueKind == JsonValueKind.Number)
            {
                if (el.TryGetDecimal(out var dec) && dec >= 0m)
                {
                    value = dec;
                    return true;
                }

                if (el.TryGetDouble(out var dbl) && double.IsFinite(dbl) && dbl >= 0d && dbl <= (double)decimal.MaxValue)
                {
                    value = (decimal)dbl;
                    return true;
                }
            }
            else if (el.ValueKind == JsonValueKind.String
                && decimal.TryParse(el.GetString()?.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed)
                && parsed >= 0m)
            {
                value = parsed;
                return true;
            }

            return false;
        }

        private static string? ReadJsonString(JsonElement obj, string propName)
        {
            return obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.String
                ? el.GetString()?.Trim()
                : null;
        }
    }
}

/// <summary>
/// 大模型路由器（总方案第 13 节、ADR-005）：
/// - 按 triage / main / deep 路由端点；单端点自动共用；
/// - 首次启动未配置或无显式 Key 时，不发出任何请求，直接提示降级到规则引擎；
/// - 中间件流水线：隐私外发过滤 → 用量与花费账本记录 → 底层 IChatClient；
/// - 调用超时、网络异常或服务端报错时，返回失败结果，由大脑降级为规则引擎。
/// </summary>
public sealed class LlmRouter
{
    private readonly LlmConfigStore _configStore;
    private readonly BudgetController _budget;
    private readonly PrivacyFilter _privacy;
    private readonly Func<ModelEndpointConfig, HttpMessageHandler>? _handlerFactory;
    private readonly TimeProvider _clock;
    private readonly object _sync = new();
    private LlmRouterConfig _config;

    public LlmRouter(
        LlmConfigStore configStore,
        BudgetController budget,
        PrivacyFilter? privacy = null,
        Func<ModelEndpointConfig, HttpMessageHandler>? handlerFactory = null,
        TimeProvider? clock = null)
    {
        _configStore = configStore;
        _budget = budget;
        _config = configStore.Load();
        _privacy = privacy ?? new PrivacyFilter(_config.Privacy);
        _handlerFactory = handlerFactory;
        _clock = clock ?? TimeProvider.System;
        _budget.UpdateConfig(_config.Budget);
    }

    public BudgetController Budget => _budget;

    public PrivacyFilter Privacy => _privacy;

    public LlmRouterConfig CurrentConfig
    {
        get
        {
            lock (_sync)
            {
                return _config;
            }
        }
    }

    public void ReloadConfig()
    {
        var loaded = _configStore.Load();
        lock (_sync)
        {
            _config = loaded;
        }

        _budget.UpdateConfig(loaded.Budget);
    }

    public void UpdateConfig(LlmRouterConfig config, bool persist = true)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (persist)
        {
            _configStore.Save(config);
        }

        lock (_sync)
        {
            _config = config;
        }

        _budget.UpdateConfig(config.Budget);
    }

    /// <summary>某个档位是否已具备有效端点与显式 Key。</summary>
    public bool IsConfigured(ModelTier tier = ModelTier.Main)
    {
        var cfg = CurrentConfig;
        var ep = cfg.ResolveTier(tier);
        return ep != null && _configStore.ResolveApiKey(ep) != null;
    }

    /// <summary>
    /// 向指定档位发起一次模型对话请求（经隐私过滤与花费账本中间件）。
    /// 失败或未配置时不抛异常，返回 <see cref="LlmCallResult.Succeeded"/> = false 供调用方降级规则引擎。
    /// </summary>
    public async Task<LlmCallResult> CompleteAsync(
        ModelTier tier,
        IReadOnlyList<ChatMessage> messages,
        ChatOptions? options = null,
        string? cycleId = null,
        string costSource = BudgetController.SourceCore,
        CancellationToken ct = default)
    {
        var cfg = CurrentConfig;
        var ep = cfg.ResolveTier(tier);
        if (ep == null)
        {
            return new LlmCallResult(false, null, "not_configured", "no model endpoint configured", 0m, 0, 0);
        }

        var apiKey = _configStore.ResolveApiKey(ep);
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new LlmCallResult(false, null, "missing_api_key", $"endpoint '{ep.Id}' has no explicit key", 0m, 0, 0);
        }

        // 出站前对所有发往云端的文本内容强制执行隐私遮盖（防御遗漏）
        var sanitized = SanitizeMessages(messages);

        long inTok = 0, outTok = 0;
        decimal cost = 0m;
        var usedGatewayCost = false;
        var billingCapture = new GatewayBillingCapture();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(ep.TimeoutSeconds, 1, 600)));

        try
        {
            using var raw = LlmClientFactory.CreateRawClient(ep, apiKey, _handlerFactory, billingCapture);
            using var pipeline = new ChatClientBuilder(raw)
                .Use(getResponseFunc: async (msgs, opts, innerClient, token) =>
                {
                    var resp = await innerClient.GetResponseAsync(msgs, opts, token).ConfigureAwait(false);
                    if (resp.Usage is { } u)
                    {
                        inTok = u.InputTokenCount ?? 0;
                        outTok = u.OutputTokenCount ?? 0;
                        var cachedTok = ReadAdditionalCount(u, "CachedInputTokenCount", "InputTokenDetails.CachedTokenCount", "cached_tokens", "cache_read_input_tokens");
                        var reasonTok = ReadAdditionalCount(u, "ReasoningTokenCount", "OutputTokenDetails.ReasoningTokenCount", "reasoning_tokens", "thoughts_token_count");
                        if (billingCapture.ActualCostCny is { } gatewayCost)
                        {
                            cost = gatewayCost;
                            usedGatewayCost = true;
                        }
                        else
                        {
                            cost = ep.CalculateCostCny(inTok, outTok, cachedTok, reasonTok, _clock.GetUtcNow());
                        }

                        _budget.RecordUsage(costSource, tier, ep.ModelName, inTok, outTok, cost, cycleId);
                    }
                    else if (billingCapture.ActualCostCny is { } gatewayOnlyCost)
                    {
                        cost = gatewayOnlyCost;
                        usedGatewayCost = true;
                        _budget.RecordUsage(costSource, tier, ep.ModelName, 0, 0, cost, cycleId);
                    }

                    return resp;
                }, getStreamingResponseFunc: null)
                .Build();

            var effectiveOpts = options?.Clone() ?? new ChatOptions();
            effectiveOpts.ModelId ??= ep.ModelName;
            effectiveOpts.MaxOutputTokens ??= ep.MaxOutputTokens;
            ApplyThinkingEffort(effectiveOpts, ep);

            var response = await pipeline.GetResponseAsync(sanitized, effectiveOpts, timeoutCts.Token).ConfigureAwait(false);
            return new LlmCallResult(true, response, null, null, cost, inTok, outTok, usedGatewayCost);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new LlmCallResult(false, null, "timeout", $"llm call timed out after {ep.TimeoutSeconds}s", cost, inTok, outTok, usedGatewayCost);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new LlmCallResult(false, null, "llm_error:" + ex.GetType().Name, ex.Message, cost, inTok, outTok, usedGatewayCost);
        }
    }

    /// <summary>
    /// 流式（SSE）模型对话入口：实时透出思考链增量（Reasoning）与正文增量（Text），
    /// 兼容 DeepSeek <c>reasoning_content</c>、OpenAI 兼容 <c>reasoning</c> 以及 Gemini 思考链与 Anthropic 思考流。
    /// 若服务端返回非流式 JSON（如测试替身），自动平滑兼容。
    /// </summary>
    public async Task<LlmCallResult> CompleteStreamingAsync(
        ModelTier tier,
        IReadOnlyList<ChatMessage> messages,
        ChatOptions? options = null,
        Action<LlmStreamChunk>? onChunk = null,
        string? cycleId = null,
        string costSource = BudgetController.SourceCore,
        CancellationToken ct = default)
    {
        var cfg = CurrentConfig;
        var ep = cfg.ResolveTier(tier);
        if (ep == null)
        {
            return new LlmCallResult(false, null, "not_configured", "no model endpoint configured", 0m, 0, 0);
        }

        var apiKey = _configStore.ResolveApiKey(ep);
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new LlmCallResult(false, null, "missing_api_key", $"endpoint '{ep.Id}' has no explicit key", 0m, 0, 0);
        }

        var sanitized = SanitizeMessages(messages);
        var effectiveOpts = options?.Clone() ?? new ChatOptions();
        effectiveOpts.ModelId ??= ep.ModelName;
        effectiveOpts.MaxOutputTokens ??= ep.MaxOutputTokens;
        ApplyThinkingEffort(effectiveOpts, ep);

        long inTok = 0, outTok = 0;
        decimal cost = 0m;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(ep.TimeoutSeconds, 1, 600)));

        try
        {
            if (ep.Protocol == LlmProtocol.OpenAiCompatible)
            {
                using var httpClient = LlmClientFactory.CreateHttpClient(ep, apiKey, _handlerFactory);
                var (response, reasoningText, usage) = await OpenAiCompatibleStreamClient.SendStreamingAsync(
                    httpClient,
                    ep,
                    apiKey,
                    sanitized,
                    effectiveOpts,
                    onChunk,
                    timeoutCts.Token).ConfigureAwait(false);

                if (usage != null)
                {
                    inTok = usage.InputTokens;
                    outTok = usage.OutputTokens;
                    cost = ep.CalculateCostCny(inTok, outTok, usage.CachedInputTokens, usage.ReasoningTokens, _clock.GetUtcNow());
                    _budget.RecordUsage(costSource, tier, ep.ModelName, inTok, outTok, cost, cycleId);
                }

                return new LlmCallResult(true, response, null, null, cost, inTok, outTok, UsedGatewayCost: false, ReasoningText: reasoningText);
            }

            // Anthropic 协议：经 M.E.AI 流式 API 实时消费 TextReasoningContent 与 TextContent
            using var raw = LlmClientFactory.CreateRawClient(ep, apiKey, _handlerFactory);
            var updates = new List<ChatResponseUpdate>();
            var reasoningSb = new System.Text.StringBuilder();
            await foreach (var update in raw.GetStreamingResponseAsync(sanitized, effectiveOpts, timeoutCts.Token).ConfigureAwait(false))
            {
                updates.Add(update);
                foreach (var content in update.Contents)
                {
                    switch (content)
                    {
                        case TextReasoningContent rc when !string.IsNullOrEmpty(rc.Text):
                            reasoningSb.Append(rc.Text);
                            onChunk?.Invoke(new LlmStreamChunk(LlmStreamChunkKind.Reasoning, rc.Text));
                            break;
                        case TextContent tc when !string.IsNullOrEmpty(tc.Text):
                            onChunk?.Invoke(new LlmStreamChunk(LlmStreamChunkKind.Text, tc.Text));
                            break;
                    }
                }
            }

            var assembled = updates.ToChatResponse();
            if (assembled.Usage is { } u)
            {
                inTok = u.InputTokenCount ?? 0;
                outTok = u.OutputTokenCount ?? 0;
                var cachedTok = ReadAdditionalCount(u, "CachedInputTokenCount", "InputTokenDetails.CachedTokenCount", "cached_tokens", "cache_read_input_tokens");
                var reasonTok = ReadAdditionalCount(u, "ReasoningTokenCount", "OutputTokenDetails.ReasoningTokenCount", "reasoning_tokens", "thoughts_token_count");
                cost = ep.CalculateCostCny(inTok, outTok, cachedTok, reasonTok, _clock.GetUtcNow());
                _budget.RecordUsage(costSource, tier, ep.ModelName, inTok, outTok, cost, cycleId);
            }

            var reasoning = reasoningSb.Length > 0 ? reasoningSb.ToString() : null;
            return new LlmCallResult(true, assembled, null, null, cost, inTok, outTok, UsedGatewayCost: false, ReasoningText: reasoning);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new LlmCallResult(false, null, "timeout", $"llm call timed out after {ep.TimeoutSeconds}s", cost, inTok, outTok);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new LlmCallResult(false, null, "llm_error:" + ex.GetType().Name, ex.Message, cost, inTok, outTok);
        }
    }

    private static long ReadAdditionalCount(UsageDetails usage, params string[] keys)
    {
        if (usage.AdditionalCounts is null || usage.AdditionalCounts.Count == 0)
        {
            return 0;
        }

        foreach (var k in keys)
        {
            if (usage.AdditionalCounts.TryGetValue(k, out var val) && val > 0)
            {
                return val;
            }
        }

        return 0;
    }

    private static void ApplyThinkingEffort(ChatOptions opts, ModelEndpointConfig ep)
    {
        var effort = ep.ThinkingEffort?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(effort) || effort == "default")
        {
            return;
        }

        opts.AdditionalProperties ??= new AdditionalPropertiesDictionary();
        if (ep.Protocol == LlmProtocol.OpenAiCompatible && effort is "none" or "low" or "medium" or "high")
        {
            opts.AdditionalProperties["reasoning_effort"] = effort;
        }
    }

    private List<ChatMessage> SanitizeMessages(IReadOnlyList<ChatMessage> messages)
    {
        var result = new List<ChatMessage>(messages.Count);
        foreach (var m in messages)
        {
            var contents = new List<AIContent>(m.Contents.Count);
            foreach (var c in m.Contents)
            {
                switch (c)
                {
                    case TextContent tc:
                        var (redText, _) = PrivacyFilter.RedactSecrets(tc.Text);
                        contents.Add(new TextContent(redText));
                        break;
                    case FunctionResultContent frc when frc.Result is string s:
                        var (redRes, _) = PrivacyFilter.RedactSecrets(s);
                        contents.Add(new FunctionResultContent(frc.CallId, redRes));
                        break;
                    default:
                        contents.Add(c);
                        break;
                }
            }

            result.Add(new ChatMessage(m.Role, contents) { AuthorName = m.AuthorName });
        }

        return result;
    }
}
