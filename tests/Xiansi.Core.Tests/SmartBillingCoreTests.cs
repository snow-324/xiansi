using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Core.Cycles;
using Xiansi.Core.Host;
using Xiansi.Core.Storage;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

public sealed class SmartBillingCoreTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "smart-billing-core-" + Guid.NewGuid().ToString("N")[..8]);

    public SmartBillingCoreTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (!Directory.Exists(_root))
        {
            return;
        }

        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public void ModelsFetch_returns_gateway_and_builtin_pricing_without_echoing_api_key()
    {
        const string fakeKey = "sk-test-never-echo-fetch-0001";
        var mockHttp = new ScriptedMockHttpHandler((uri, auth) =>
        {
            if (uri.AbsolutePath == "/v1/models" && auth == "Bearer " + fakeKey)
            {
                return (HttpStatusCode.OK, """
                    {
                      "data": [
                        {
                          "id": "openrouter/custom-pro",
                          "pricing": {
                            "prompt": "0.000001",
                            "completion": "0.000004",
                            "input_cache_read": "0.00000025",
                            "internal_reasoning": "0.000006"
                          }
                        },
                        { "id": "deepseek-chat" },
                        { "id": "my-unknown-local-model" }
                      ]
                    }
                    """, null);
            }

            return (HttpStatusCode.NotFound, "{}", null);
        });

        using var env = CreateHandler("fetch", mockHttp);
        var res = env.Handler.Handle("models.fetch", new JsonObject
        {
            ["protocol"] = "openai_compatible",
            ["base_url"] = "https://mock-gateway.example/v1",
            ["api_key"] = fakeKey,
            ["use_system_proxy"] = false,
        });

        Assert.True(res.Ok);
        var jsonText = res.Result!.ToJsonString();
        Assert.DoesNotContain(fakeKey, jsonText, StringComparison.Ordinal);

        Assert.True(res.Result["ok"]!.GetValue<bool>());
        var pricing = res.Result["pricing"]!.AsObject();

        var gwPrice = pricing["openrouter/custom-pro"]!.AsObject();
        Assert.Equal("gateway", gwPrice["source"]!.GetValue<string>());
        Assert.Equal(7.25m, gwPrice["input_per_mtok_cny"]!.GetValue<decimal>());
        Assert.Equal(29.0m, gwPrice["output_per_mtok_cny"]!.GetValue<decimal>());
        Assert.Equal(1.8125m, gwPrice["cached_input_per_mtok_cny"]!.GetValue<decimal>());
        Assert.Equal(43.5m, gwPrice["reasoning_output_per_mtok_cny"]!.GetValue<decimal>());

        var dsPrice = pricing["deepseek-chat"]!.AsObject();
        Assert.Equal("builtin", dsPrice["source"]!.GetValue<string>());
        Assert.Equal(2.0m, dsPrice["input_per_mtok_cny"]!.GetValue<decimal>());
        Assert.Equal(3.0m, dsPrice["output_per_mtok_cny"]!.GetValue<decimal>());

        Assert.False(pricing.ContainsKey("my-unknown-local-model"));
    }

    [Fact]
    public void ModelsSet_and_ModelsGet_roundtrip_time_of_day_discount_and_reject_invalid_values()
    {
        using var env = CreateHandler("tod");
        var setRes = env.Handler.Handle("models.set", new JsonObject
        {
            ["tier"] = "main",
            ["config"] = new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://api.deepseek.com/v1",
                ["model"] = "deepseek-chat",
                ["key"] = new JsonObject { ["action"] = "env", ["env_var"] = "MY_DS_KEY" },
                ["price"] = new JsonObject
                {
                    ["input_per_mtok_cny"] = 2m,
                    ["output_per_mtok_cny"] = 3m,
                    ["cached_input_per_mtok_cny"] = 0.2m,
                    ["reasoning_output_per_mtok_cny"] = null,
                },
                ["use_system_proxy"] = false,
                ["thinking_effort"] = "default",
                ["time_of_day_discount"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["off_peak_start_bjt"] = "00:30",
                    ["off_peak_end_bjt"] = "08:30",
                    ["off_peak_multiplier"] = 0.5m,
                    ["peak_multiplier"] = 1.0m,
                },
            },
        });

        Assert.True(setRes.Ok, setRes.ErrorMessage);
        var mainTier = setRes.Result!["tiers"]!["main"]!.AsObject();
        var tod = mainTier["time_of_day_discount"]!.AsObject();
        Assert.True(tod["enabled"]!.GetValue<bool>());
        Assert.Equal("00:30", tod["off_peak_start_bjt"]!.GetValue<string>());
        Assert.Equal("08:30", tod["off_peak_end_bjt"]!.GetValue<string>());
        Assert.Equal(0.5m, tod["off_peak_multiplier"]!.GetValue<decimal>());

        // 非法时间格式拒绝
        var badRes = env.Handler.Handle("models.set", new JsonObject
        {
            ["tier"] = "main",
            ["config"] = new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://api.deepseek.com/v1",
                ["model"] = "deepseek-chat",
                ["key"] = new JsonObject { ["action"] = "keep" },
                ["price"] = new JsonObject { ["input_per_mtok_cny"] = 2m, ["output_per_mtok_cny"] = 3m },
                ["use_system_proxy"] = false,
                ["time_of_day_discount"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["off_peak_start_bjt"] = "25:99",
                    ["off_peak_end_bjt"] = "08:30",
                },
            },
        });
        Assert.False(badRes.Ok);
        Assert.Equal("invalid_params", badRes.ErrorCode);
    }

    [Fact]
    public void ModelsBalance_supports_deepseek_openrouter_and_gracefully_degrades_for_unsupported_gateway()
    {
        const string fakeKey = "sk-test-balance-secret-9999";

        // 1) DeepSeek /user/balance
        var dsMock = new ScriptedMockHttpHandler((uri, auth) =>
        {
            if (uri.AbsolutePath == "/user/balance" && auth == "Bearer " + fakeKey)
            {
                return (HttpStatusCode.OK, """
                    {
                      "is_available": true,
                      "balance_infos": [
                        { "currency": "CNY", "total_balance": "88.50", "granted_balance": "10.00", "topped_up_balance": "78.50" }
                      ]
                    }
                    """, null);
            }

            return (HttpStatusCode.NotFound, "{}", null);
        });
        using (var env = CreateHandler("bal-ds", dsMock))
        {
            var res = env.Handler.Handle("models.balance", new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://api.deepseek.com/v1",
                ["api_key"] = fakeKey,
                ["use_system_proxy"] = false,
            });

            Assert.True(res.Ok);
            Assert.DoesNotContain(fakeKey, res.Result!.ToJsonString(), StringComparison.Ordinal);
            Assert.True(res.Result["ok"]!.GetValue<bool>());
            Assert.True(res.Result["supported"]!.GetValue<bool>());
            Assert.Equal("deepseek", res.Result["provider"]!.GetValue<string>());
            Assert.Equal("CNY", res.Result["currency"]!.GetValue<string>());
            Assert.Equal(88.5m, res.Result["balance"]!.GetValue<decimal>());
            Assert.Equal(88.5m, res.Result["balance_cny"]!.GetValue<decimal>());
        }

        // 2) OpenRouter /api/v1/credits
        var orMock = new ScriptedMockHttpHandler((uri, auth) =>
        {
            if (uri.AbsolutePath == "/api/v1/credits" && auth == "Bearer " + fakeKey)
            {
                return (HttpStatusCode.OK, """{ "data": { "total_credits": 10.0, "total_usage": 2.5 } }""", null);
            }

            return (HttpStatusCode.NotFound, "{}", null);
        });
        using (var env = CreateHandler("bal-or", orMock))
        {
            var res = env.Handler.Handle("models.balance", new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://openrouter.ai/api/v1",
                ["api_key"] = fakeKey,
                ["use_system_proxy"] = false,
            });

            Assert.True(res.Ok);
            Assert.True(res.Result!["ok"]!.GetValue<bool>());
            Assert.Equal("openrouter", res.Result["provider"]!.GetValue<string>());
            Assert.Equal("USD", res.Result["currency"]!.GetValue<string>());
            Assert.Equal(7.5m, res.Result["balance"]!.GetValue<decimal>());
            Assert.Equal(54.38m, res.Result["balance_cny"]!.GetValue<decimal>());
        }

        // 3) 不支持余额接口的网关：优雅降级，不报错
        var noBalMock = new ScriptedMockHttpHandler((_, _) => (HttpStatusCode.NotFound, """{"error":"not found"}""", null));
        using (var env = CreateHandler("bal-none", noBalMock))
        {
            var res = env.Handler.Handle("models.balance", new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://no-balance.example/v1",
                ["api_key"] = fakeKey,
                ["use_system_proxy"] = false,
            });

            Assert.True(res.Ok);
            Assert.False(res.Result!["ok"]!.GetValue<bool>());
            Assert.False(res.Result["supported"]!.GetValue<bool>());
            Assert.Equal("该网关未提供余额接口", res.Result["message"]!.GetValue<string>());
        }
    }

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data")]
    [InlineData("http://10.0.0.1:8080/v1")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("http://localhost@evil.example/v1")]
    public void ModelsBalance_rejects_ssrf_urls_with_zero_outbound_requests(string badUrl)
    {
        var requested = new List<Uri>();
        var guardMock = new ScriptedMockHttpHandler((uri, _) =>
        {
            requested.Add(uri);
            return (HttpStatusCode.OK, "{}", null);
        });
        using var env = CreateHandler("ssrf-" + Guid.NewGuid().ToString("N")[..6], guardMock);
        var res = env.Handler.Handle("models.balance", new JsonObject
        {
            ["protocol"] = "openai_compatible",
            ["base_url"] = badUrl,
            ["api_key"] = "sk-test-ssrf-0001",
            ["use_system_proxy"] = false,
        });

        Assert.False(res.Ok);
        Assert.Equal("invalid_params", res.ErrorCode);
        Assert.Empty(requested);
    }

    [Fact]
    public void ModelsBalance_does_not_follow_302_redirect_to_other_host()
    {
        var requestedHosts = new List<string>();
        var redirectMock = new ScriptedMockHttpHandler((uri, _) =>
        {
            requestedHosts.Add(uri.Host);
            return (HttpStatusCode.Found, "", "http://169.254.169.254/latest/meta-data");
        });
        using var env = CreateHandler("ssrf-302", redirectMock);
        var res = env.Handler.Handle("models.balance", new JsonObject
        {
            ["protocol"] = "openai_compatible",
            ["base_url"] = "https://redirect-test.example/v1",
            ["api_key"] = "sk-test-redirect-0001",
            ["use_system_proxy"] = false,
        });

        Assert.True(res.Ok);
        Assert.False(res.Result!["ok"]!.GetValue<bool>());
        Assert.False(res.Result["supported"]!.GetValue<bool>());
        Assert.All(requestedHosts, h => Assert.Equal("redirect-test.example", h));
    }

    private HandlerEnv CreateHandler(string name, HttpMessageHandler? mockHttp = null)
    {
        var dir = Path.Combine(_root, name);
        Directory.CreateDirectory(dir);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 5, 30, 0, TimeSpan.Zero));
        var db = new CoreDb(Path.Combine(dir, "core.db"));
        var cycles = new CycleStore(db, clock);
        var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(dir);
        var llm = new LlmRouter(cfgStore, budget, clock: clock);
        var handler = new CoreRequestHandler(
            cycles,
            budget,
            llm,
            cfgStore,
            clock: clock,
            httpHandlerFactory: mockHttp != null ? _ => mockHttp : null);
        return new HandlerEnv(db, costStore, handler);
    }

    private sealed class HandlerEnv(CoreDb db, SqliteCostStore costStore, CoreRequestHandler handler) : IDisposable
    {
        public CoreRequestHandler Handler { get; } = handler;

        public void Dispose()
        {
            costStore.Dispose();
            db.Dispose();
        }
    }

    private sealed class ScriptedMockHttpHandler(Func<Uri, string?, (HttpStatusCode Status, string Body, string? Location)> responder) : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var (status, body, location) = responder(request.RequestUri!, request.Headers.Authorization?.ToString());
            var resp = new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
            if (!string.IsNullOrEmpty(location))
            {
                resp.Headers.TryAddWithoutValidation("Location", location);
            }

            return resp;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }
}
