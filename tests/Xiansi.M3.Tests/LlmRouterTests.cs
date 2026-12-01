using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.M3.Tests;

public sealed class LlmRouterTests : IDisposable
{
    private readonly M3Temp _t = new("llm");

    public void Dispose() => _t.Dispose();

    [Fact]
    public async Task First_start_with_no_config_never_reads_deepseek_or_default_env_keys_and_makes_zero_requests()
    {
        // 即使环境里存在 DEEPSEEK_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY，首次启动无配置时绝不读取、绝不发请求
        Func<string, string?> envWithForbiddenDefaults = name => name switch
        {
            "DEEPSEEK_API_KEY" => "sk-should-never-be-read-1234567890",
            "OPENAI_API_KEY" => "sk-should-never-be-read-1234567890",
            "ANTHROPIC_API_KEY" => "sk-ant-should-never-be-read-1234567890",
            _ => null,
        };

        var store = new LlmConfigStore(_t.File("core\\llm.json"), envLookup: envWithForbiddenDefaults);
        using var costStore = new SqliteCostStore(_t.File("core\\cost.db"));
        var budget = new BudgetController(costStore, new ManualTimeProvider());
        var mock = new MockLlmHandler();
        var router = new LlmRouter(store, budget, handlerFactory: _ => mock);

        Assert.False(router.IsConfigured(ModelTier.Triage));
        Assert.False(router.IsConfigured(ModelTier.Main));
        Assert.False(router.IsConfigured(ModelTier.Deep));

        var res = await router.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "hi")], ct: TestContext.Current.CancellationToken);
        Assert.False(res.Succeeded);
        Assert.Equal("not_configured", res.ErrorCode);
        Assert.Empty(mock.CapturedRequests);
    }

    [Fact]
    public void Dpapi_encrypts_api_key_on_disk_and_never_persists_plaintext()
    {
        const string fakeKey = "sk-mock-dpapi-secret-9876543210";
        var store = new LlmConfigStore(_t.File("core\\llm.json"), envLookup: _ => null);
        var ep = new ModelEndpointConfig
        {
            Id = "primary",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "http://127.0.0.1:1/oai/v1",
            ModelName = "mock-gpt",
            InputPricePerMillionCny = 2m,
            OutputPricePerMillionCny = 8m,
        };
        var protectedEp = store.WithProtectedKey(ep, fakeKey);
        store.Save(new LlmRouterConfig { Endpoints = [protectedEp] });

        var rawFile = File.ReadAllText(store.ConfigPath);
        Assert.DoesNotContain(fakeKey, rawFile, StringComparison.Ordinal);

        var loaded = store.Load();
        // 单模型配置时，triage / main / deep 全部共用该模型
        Assert.Equal("primary", loaded.ResolveTier(ModelTier.Triage)!.Id);
        Assert.Equal("primary", loaded.ResolveTier(ModelTier.Main)!.Id);
        Assert.Equal("primary", loaded.ResolveTier(ModelTier.Deep)!.Id);
        Assert.Equal(fakeKey, store.ResolveApiKey(loaded.ResolveTier(ModelTier.Main)!));
    }

    [Theory]
    [InlineData(LlmProtocol.OpenAiCompatible)]
    [InlineData(LlmProtocol.Anthropic)]
    public async Task Both_OpenAi_and_Anthropic_protocols_support_tool_calls_usage_and_explicit_fake_key(LlmProtocol protocol)
    {
        var store = new LlmConfigStore(_t.File($"core-{protocol}\\llm.json"), envLookup: MockLlmHandler.FakeEnv());
        store.Save(MockLlmHandler.SingleEndpointConfig(protocol, inputPricePerMillion: 100m, outputPricePerMillion: 200m));
        using var costStore = new SqliteCostStore(_t.File($"core-{protocol}\\cost.db"));
        var budget = new BudgetController(costStore, new ManualTimeProvider());
        var mock = new MockLlmHandler([
            new MockLlmStep(
                ToolCalls: [new MockToolCall("call_1", "guard_status", new JsonObject())],
                InputTokens: 1000,
                OutputTokens: 500),
        ]);

        var router = new LlmRouter(store, budget, handlerFactory: _ => mock);
        Assert.True(router.IsConfigured(ModelTier.Main));

        var tool = AIFunctionFactory.Create(() => "ok", "guard_status", "check status");
        var res = await router.CompleteAsync(
            ModelTier.Main,
            [new ChatMessage(ChatRole.User, "检查状态")],
            new ChatOptions { Tools = [tool] },
            cycleId: "C1",
            ct: TestContext.Current.CancellationToken);

        Assert.True(res.Succeeded, res.ErrorMessage);
        var fc = Assert.Single(res.Response!.Messages.SelectMany(m => m.Contents).OfType<FunctionCallContent>());
        Assert.Equal("guard_status", fc.Name);
        Assert.Equal(1000, res.InputTokens);
        Assert.Equal(500, res.OutputTokens);
        // 1000/1e6 * 100 + 500/1e6 * 200 = 0.1 + 0.1 = 0.2 元
        Assert.Equal(0.2m, res.CostCny);
        Assert.Equal(0.2m, budget.GetSnapshot().DailySpentCny);

        var req = Assert.Single(mock.CapturedRequests);
        Assert.Contains("NOT-A-REAL-KEY", req.AuthorizationHeader ?? string.Empty);
    }

    [Fact]
    public async Task Timeout_and_server_errors_return_failure_for_rule_engine_degradation()
    {
        var store = new LlmConfigStore(_t.File("core\\llm.json"), envLookup: MockLlmHandler.FakeEnv());
        store.Save(MockLlmHandler.SingleEndpointConfig(timeoutSeconds: 1));
        using var costStore = new SqliteCostStore(_t.File("core\\cost.db"));
        var budget = new BudgetController(costStore, new ManualTimeProvider());
        var mock = new MockLlmHandler([
            new MockLlmStep(StatusCode: HttpStatusCode.TooManyRequests, ErrorBody: "{\"error\":\"quota_exceeded\"}"),
            new MockLlmStep(Delay: TimeSpan.FromSeconds(5), Text: "too late"),
        ]);

        var router = new LlmRouter(store, budget, handlerFactory: _ => mock);

        var r1 = await router.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "a")], ct: TestContext.Current.CancellationToken);
        Assert.False(r1.Succeeded);
        Assert.StartsWith("llm_error:", r1.ErrorCode);

        var r2 = await router.CompleteAsync(ModelTier.Main, [new ChatMessage(ChatRole.User, "b")], ct: TestContext.Current.CancellationToken);
        Assert.False(r2.Succeeded);
        Assert.Equal("timeout", r2.ErrorCode);
    }

    [Fact]
    public void Multi_tier_routing_and_explicit_env_var_only_resolve_declared_endpoints()
    {
        Func<string, string?> env = name => name switch
        {
            "MY_TRIAGE_KEY" => "sk-mock-triage-111111111111",
            "MY_DEEP_KEY" => "sk-mock-deep-222222222222",
            "DEEPSEEK_API_KEY" => "sk-forbidden-default-999999",
            _ => null,
        };

        var store = new LlmConfigStore(_t.File("multi\\llm.json"), envLookup: env);
        var cfg = new LlmRouterConfig
        {
            Endpoints =
            [
                new ModelEndpointConfig { Id = "t", Protocol = LlmProtocol.OpenAiCompatible, BaseUrl = "http://127.0.0.1:1/oai/v1", ModelName = "fast-triage", ApiKeyEnvVar = "MY_TRIAGE_KEY", UseSystemProxy = false },
                new ModelEndpointConfig { Id = "m", Protocol = LlmProtocol.OpenAiCompatible, BaseUrl = "http://127.0.0.1:1/oai/v1", ModelName = "no-key-main" },
                new ModelEndpointConfig { Id = "d", Protocol = LlmProtocol.Anthropic, BaseUrl = "http://127.0.0.1:1/ant", ModelName = "deep-claude", ApiKeyEnvVar = "MY_DEEP_KEY", UseSystemProxy = true },
            ],
            TriageEndpointId = "t",
            MainEndpointId = "m",
            DeepEndpointId = "d",
        };
        store.Save(cfg);
        var loaded = store.Load();

        Assert.Equal("fast-triage", loaded.ResolveTier(ModelTier.Triage)!.ModelName);
        Assert.Equal("sk-mock-triage-111111111111", store.ResolveApiKey(loaded.ResolveTier(ModelTier.Triage)!));
        // 未声明 ApiKeyEnvVar 且未填 EncryptedApiKey 时，绝不回退读 DEEPSEEK_API_KEY
        Assert.Null(store.ResolveApiKey(loaded.ResolveTier(ModelTier.Main)!));
        Assert.Equal("deep-claude", loaded.ResolveTier(ModelTier.Deep)!.ModelName);
        Assert.True(loaded.ResolveTier(ModelTier.Deep)!.UseSystemProxy);
        Assert.Equal("sk-mock-deep-222222222222", store.ResolveApiKey(loaded.ResolveTier(ModelTier.Deep)!));
    }
}
