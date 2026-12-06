using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.AI;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.M3.Tests;

public sealed class SmartBillingPricingTests : IDisposable
{
    private readonly M3Temp _t = new("smart-billing");

    public void Dispose() => _t.Dispose();

    [Fact]
    public void ModelPricingCatalog_parses_openrouter_gateway_pricing_and_converts_usd_to_cny()
    {
        using var doc = JsonDocument.Parse("""
            {
              "id": "openai/gpt-4.1",
              "pricing": {
                "prompt": "0.000002",
                "completion": "0.000008",
                "input_cache_read": "0.0000005",
                "internal_reasoning": "0.000010"
              }
            }
            """);

        var suggestion = ModelPricingCatalog.ResolveForModelItem(doc.RootElement, "openai/gpt-4.1", usdToCnyRate: 7.25m);
        Assert.NotNull(suggestion);
        Assert.Equal(ModelPricingCatalog.SourceGateway, suggestion!.Source);
        Assert.Equal(14.5m, suggestion.InputPerMtokCny);
        Assert.Equal(58.0m, suggestion.OutputPerMtokCny);
        Assert.Equal(3.625m, suggestion.CachedInputPerMtokCny);
        Assert.Equal(72.5m, suggestion.ReasoningOutputPerMtokCny);
    }

    [Fact]
    public void ModelPricingCatalog_falls_back_to_builtin_for_missing_or_negative_gateway_pricing()
    {
        using var negDoc = JsonDocument.Parse("""
            {
              "id": "deepseek/deepseek-reasoner",
              "pricing": { "prompt": "-1", "completion": "-1" }
            }
            """);

        var suggestion = ModelPricingCatalog.ResolveForModelItem(negDoc.RootElement, "deepseek/deepseek-reasoner");
        Assert.NotNull(suggestion);
        Assert.Equal(ModelPricingCatalog.SourceBuiltin, suggestion!.Source);
        Assert.Equal(2.0m, suggestion.InputPerMtokCny);
        Assert.Equal(3.0m, suggestion.OutputPerMtokCny);
        Assert.Equal(0.2m, suggestion.CachedInputPerMtokCny);
        Assert.Equal(3.0m, suggestion.ReasoningOutputPerMtokCny);

        var geminiLite = ModelPricingCatalog.TryLookupBuiltinPricing("google/gemini-2.5-flash-lite-preview");
        Assert.NotNull(geminiLite);
        Assert.Equal(0.73m, geminiLite!.InputPerMtokCny);
        Assert.Equal(2.9m, geminiLite.OutputPerMtokCny);

        var freeModel = ModelPricingCatalog.TryLookupBuiltinPricing("deepseek/deepseek-r1:free");
        Assert.NotNull(freeModel);
        Assert.Equal(0m, freeModel!.InputPerMtokCny);
        Assert.Equal(0m, freeModel.OutputPerMtokCny);
    }

    [Theory]
    // DeepSeek 官方默认北京时间 00:30–08:30 低谷半价（UTC+8）
    [InlineData("2026-12-06T00:29:59+08:00", 1.0)]
    [InlineData("2026-12-06T00:30:00+08:00", 0.5)]
    [InlineData("2026-12-06T04:15:00+08:00", 0.5)]
    [InlineData("2026-12-06T08:29:59+08:00", 0.5)]
    [InlineData("2026-12-06T08:30:00+08:00", 1.0)]
    [InlineData("2026-12-06T14:00:00+08:00", 1.0)]
    public void DeepSeek_time_of_day_discount_applies_exact_beijing_time_boundaries(string isoBjt, double expectedMultiplier)
    {
        var ep = new ModelEndpointConfig
        {
            Id = "ds",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "https://api.deepseek.com/v1",
            ModelName = "deepseek-chat",
            InputPricePerMillionCny = 2m,
            OutputPricePerMillionCny = 8m,
            TimeOfDayDiscount = TimeOfDayDiscountConfig.DeepSeekDefault,
        };

        var atUtc = DateTimeOffset.Parse(isoBjt).ToUniversalTime();
        // 1M input (2 元) + 1M output (8 元) = 10 元基准价
        var cost = ep.CalculateCostCny(1_000_000, 1_000_000, atUtc: atUtc);
        Assert.Equal(10m * (decimal)expectedMultiplier, cost);
    }

    [Theory]
    // 跨午夜低谷区间：北京时间 22:00–06:00 低谷 0.4 倍，高峰 1.2 倍
    [InlineData("2026-12-06T21:59:59+08:00", 1.2)]
    [InlineData("2026-12-06T22:00:00+08:00", 0.4)]
    [InlineData("2026-12-06T23:59:59+08:00", 0.4)]
    [InlineData("2026-12-07T00:00:00+08:00", 0.4)]
    [InlineData("2026-12-07T05:59:59+08:00", 0.4)]
    [InlineData("2026-12-07T06:00:00+08:00", 1.2)]
    public void Cross_midnight_time_of_day_discount_handles_midnight_wrap_accurately(string isoBjt, double expectedMultiplier)
    {
        var rule = new TimeOfDayDiscountConfig
        {
            Enabled = true,
            OffPeakStartBjt = "22:00",
            OffPeakEndBjt = "06:00",
            OffPeakMultiplier = 0.4m,
            PeakMultiplier = 1.2m,
        };

        var atUtc = DateTimeOffset.Parse(isoBjt).ToUniversalTime();
        Assert.Equal((decimal)expectedMultiplier, rule.GetMultiplier(atUtc));
    }

    private const string TestEnvVar = "XIANSI_SMART_BILLING_TEST_KEY";

    private static string? FakeEnvLookup(string name) =>
        name == TestEnvVar ? "sk-mock-smart-billing-NOT-A-REAL-KEY" : null;

    [Fact]
    public async Task LlmRouter_prioritizes_gateway_actual_cost_from_usage_json_and_headers()
    {
        var store = new LlmConfigStore(_t.File("gw-cost\\llm.json"), envLookup: FakeEnvLookup);
        store.Save(new LlmRouterConfig
        {
            Endpoints =
            [
                new ModelEndpointConfig
                {
                    Id = "main",
                    Protocol = LlmProtocol.OpenAiCompatible,
                    BaseUrl = "http://127.0.0.1:1/v1",
                    ModelName = "mock-openrouter",
                    ApiKeyEnvVar = TestEnvVar,
                    InputPricePerMillionCny = 100m,
                    OutputPricePerMillionCny = 200m,
                    TimeOfDayDiscount = TimeOfDayDiscountConfig.DeepSeekDefault,
                },
            ],
            MainEndpointId = "main",
        });

        var clock = new ManualTimeProvider(DateTimeOffset.Parse("2026-12-06T02:00:00+08:00").ToUniversalTime());
        using var costStore = new SqliteCostStore(_t.File("gw-cost\\cost.db"));
        var budget = new BudgetController(costStore, clock);

        // 1) usage.cost (USD 0.01 → ¥0.0725)，压过本地 100/200 元单价与低谷折扣
        var usdHandler = new StaticJsonResponseHandler(
            """
            {"id":"c1","object":"chat.completion","created":1796520000,"model":"mock-openrouter",
             "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":10000,"completion_tokens":5000,"total_tokens":15000,"cost":0.01}}
            """);
        var router1 = new LlmRouter(store, budget, handlerFactory: _ => usdHandler, clock: clock);
        var r1 = await router1.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "hi")], ct: TestContext.Current.CancellationToken);
        Assert.True(r1.Succeeded, r1.ErrorMessage);
        Assert.True(r1.UsedGatewayCost);
        Assert.Equal(0.0725m, r1.CostCny);

        // 2) 响应头 x-cost-cny（当 usage 中没有 cost 字段时生效）
        var headerHandler = new StaticJsonResponseHandler(
            """
            {"id":"c2","object":"chat.completion","created":1796520005,"model":"mock-openrouter",
             "choices":[{"index":0,"message":{"role":"assistant","content":"ok2"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":10000,"completion_tokens":5000,"total_tokens":15000}}
            """,
            ("x-cost-cny", "0.1234"));
        var router2 = new LlmRouter(store, budget, handlerFactory: _ => headerHandler, clock: clock);
        var r2 = await router2.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "hi2")], ct: TestContext.Current.CancellationToken);
        Assert.True(r2.Succeeded, r2.ErrorMessage);
        Assert.True(r2.UsedGatewayCost);
        Assert.Equal(0.1234m, r2.CostCny);
        Assert.Equal(0.0725m + 0.1234m, budget.GetSnapshot().DailySpentCny);
    }

    [Fact]
    public async Task LlmRouter_applies_deepseek_offpeak_discount_in_ledger_when_gateway_cost_absent()
    {
        var store = new LlmConfigStore(_t.File("tod-router\\llm.json"), envLookup: FakeEnvLookup);
        store.Save(new LlmRouterConfig
        {
            Endpoints =
            [
                new ModelEndpointConfig
                {
                    Id = "main",
                    Protocol = LlmProtocol.OpenAiCompatible,
                    BaseUrl = "http://127.0.0.1:1/v1",
                    ModelName = "deepseek-chat",
                    ApiKeyEnvVar = TestEnvVar,
                    InputPricePerMillionCny = 200m,
                    OutputPricePerMillionCny = 400m,
                    TimeOfDayDiscount = TimeOfDayDiscountConfig.DeepSeekDefault,
                },
            ],
            MainEndpointId = "main",
        });

        // 1000 input + 500 output → 基准费用 = 0.2 + 0.2 = 0.4 元；低谷半价 = 0.2 元
        var responseJson = """
            {"id":"c-tod","object":"chat.completion","created":1796520000,"model":"deepseek-chat",
             "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":1000,"completion_tokens":500,"total_tokens":1500}}
            """;

        var offPeakClock = new ManualTimeProvider(DateTimeOffset.Parse("2026-12-06T03:00:00+08:00").ToUniversalTime());
        using var offPeakStore = new SqliteCostStore(_t.File("tod-router\\offpeak.db"));
        var offPeakBudget = new BudgetController(offPeakStore, offPeakClock);
        var offPeakRouter = new LlmRouter(store, offPeakBudget, handlerFactory: _ => new StaticJsonResponseHandler(responseJson), clock: offPeakClock);
        var offRes = await offPeakRouter.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "hi")], ct: TestContext.Current.CancellationToken);
        Assert.True(offRes.Succeeded, offRes.ErrorMessage);
        Assert.False(offRes.UsedGatewayCost);
        Assert.Equal(0.2m, offRes.CostCny);
        Assert.Equal(0.2m, offPeakBudget.GetSnapshot().DailySpentCny);

        var peakClock = new ManualTimeProvider(DateTimeOffset.Parse("2026-12-06T15:00:00+08:00").ToUniversalTime());
        using var peakStore = new SqliteCostStore(_t.File("tod-router\\peak.db"));
        var peakBudget = new BudgetController(peakStore, peakClock);
        var peakRouter = new LlmRouter(store, peakBudget, handlerFactory: _ => new StaticJsonResponseHandler(responseJson), clock: peakClock);
        var peakRes = await peakRouter.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "hi")], ct: TestContext.Current.CancellationToken);
        Assert.True(peakRes.Succeeded, peakRes.ErrorMessage);
        Assert.Equal(0.4m, peakRes.CostCny);
        Assert.Equal(0.4m, peakBudget.GetSnapshot().DailySpentCny);
    }

    private sealed class StaticJsonResponseHandler(string jsonBody, params (string Name, string Value)[] headers) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(jsonBody, Encoding.UTF8, "application/json"),
            };
            foreach (var (name, value) in headers)
            {
                resp.Headers.TryAddWithoutValidation(name, value);
            }

            return Task.FromResult(resp);
        }
    }
}
