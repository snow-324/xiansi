using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Core.Alarms;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Host;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

/// <summary>
/// P2 体验修复与思考链按需翻译（Core 侧）单测：
/// 1) BrainDecider 多轮工具调用中，中间短句只记入 THOUGHT 过程流，绝不重复拼接进最终 Reply；
/// 2) CoreRequestHandler 的 translate.text：脱敏防 Key 外泄、中文为主免请求、Mock Google 翻译与缓存命中、限流/网络异常优雅降级。
/// </summary>
public sealed class TranslateAndReplyTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "p2-translate-" + Guid.NewGuid().ToString("N")[..8]);

    public TranslateAndReplyTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (!Directory.Exists(_root))
        {
            return;
        }

        try
        {
            foreach (var f in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task BrainDecider_does_not_duplicate_intermediate_thoughts_into_final_reply()
    {
        var dir = Path.Combine(_root, "reply-dedup");
        Directory.CreateDirectory(dir);
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 6, 0, 0, TimeSpan.Zero));

        using var db = new CoreDb(Path.Combine(dir, "core.db"));
        var alarms = new AlarmStore(db, clock, AlarmPolicy.Default);
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var configStore = LlmConfigStore.ForCoreDataDir(dir);

        var ep = configStore.WithProtectedKey(new ModelEndpointConfig
        {
            Id = "tier_main",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "https://mock.local/v1",
            ModelName = "mock-model",
            InputPricePerMillionCny = 1m,
            OutputPricePerMillionCny = 2m,
        }, "sk-test-p2-" + Guid.NewGuid().ToString("N"));
        configStore.Save(new LlmRouterConfig { Endpoints = [ep], MainEndpointId = ep.Id });

        var llmHandler = new ScriptedOpenAiHandler(
            // Turn 0: 中间过渡句 + 调用 list_dir
            """
            {"id":"chatcmpl-1","object":"chat.completion","created":1796536800,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"我先去看看 `index.html` 和目录。","reasoning_content":"Step 1: check directory.",
               "tool_calls":[{"id":"c1","type":"function","function":{"name":"list_dir","arguments":"{\"path\":\"D:\\\\Xiansi\\\\playground\"}"}}]},
               "finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":80,"completion_tokens":30,"total_tokens":110}}
            """,
            // Turn 1: 最终面向主人的干净总结回复（无工具调用）
            """
            {"id":"chatcmpl-2","object":"chat.completion","created":1796536805,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"整理完成：目录里一切正常。"},
               "finish_reason":"stop"}],
             "usage":{"prompt_tokens":120,"completion_tokens":20,"total_tokens":140}}
            """);

        var llm = new LlmRouter(configStore, budget, handlerFactory: _ => llmHandler);
        using var embedder = new OllamaEmbeddingProvider(timeout: TimeSpan.FromMilliseconds(10));
        var search = new MemorySearchEngine(db, embedder, clock);
        var coreMemory = new CoreMemoryGitStore(Path.Combine(dir, "memory"));
        var memory = new MemoryStore(db, clock, search, coreMemory);
        var cards = new CardTracker(db, clock);
        var brain = new BrainDecider(llm, memory, coreMemory, cards);
        var runner = new CycleRunner(cycles, alarms, brain, new StubToolInvoker(), () => GameVerdict.NotGaming, new NoActiveWork(), clock);

        var runRes = await runner.RunAsync(
            new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, LightOnly: false, CommandId: "CMD-1", CommandText: "帮我看看目录"),
            "local",
            TestContext.Current.CancellationToken);

        Assert.Equal(CycleStatus.Completed, runRes.Status);
        // 最终回复只保留最后一轮面向主人的总结，绝不包含第一轮的中间短句
        Assert.Equal("整理完成：目录里一切正常。", brain.LastReply);
        Assert.DoesNotContain("我先去看看", brain.LastReply ?? string.Empty, StringComparison.Ordinal);

        // 中间短句仍完整记在 THOUGHT 步骤中，Reply 步骤只保留最终总结
        var steps = cycles.StepsWithTime(runRes.CycleId);
        Assert.Contains(steps, s => s.Step == "THOUGHT" && (s.Detail?.Contains("index.html", StringComparison.Ordinal) ?? false));
        Assert.Contains(steps, s => string.Equals(s.Step, "REPLY", StringComparison.OrdinalIgnoreCase) && s.Detail == "整理完成：目录里一切正常。");
    }

    [Fact]
    public void TranslateText_redacts_secrets_caches_result_and_skips_chinese()
    {
        var dir = Path.Combine(_root, "translate-ok");
        Directory.CreateDirectory(dir);
        var requestedUrls = new List<string>();
        var mockHandler = new FuncHttpHandler(req =>
        {
            requestedUrls.Add(req.RequestUri!.ToString());
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """[[["先检查密钥 [REDACTED:API_KEY] 再继续。","Check key [REDACTED:API_KEY] first.",null,null,1]],null,"en"]""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });

        using var fx = new RpcFixture(dir, _ => mockHandler);

        // 1) 中文为主文本直接原样返回，零外网请求
        var zhRes = fx.Handler.Handle("translate.text", new JsonObject
        {
            ["text"] = "先检查一下 `OverviewPage.tsx` 里的状态再回复主人。",
            ["target_lang"] = "zh-CN",
        });
        Assert.True(zhRes.Ok);
        Assert.True(zhRes.Result!["ok"]!.GetValue<bool>());
        Assert.True(zhRes.Result["skipped"]!.GetValue<bool>());
        Assert.Empty(requestedUrls);

        // 2) 英文含 API Key：先经 PrivacyFilter.RedactSecrets 脱敏，绝不把明文 Key 发往 Google 翻译
        var enText = "Check key sk-secret1234567890abcdef first.";
        var first = fx.Handler.Handle("translate.text", new JsonObject { ["text"] = enText });
        Assert.True(first.Ok);
        Assert.True(first.Result!["ok"]!.GetValue<bool>());
        Assert.False(first.Result["cached"]!.GetValue<bool>());
        Assert.True(first.Result["redacted"]!.GetValue<bool>());
        Assert.Equal("先检查密钥 [REDACTED:API_KEY] 再继续。", first.Result["translated"]!.GetValue<string>());
        Assert.Single(requestedUrls);
        Assert.DoesNotContain("sk-secret1234567890abcdef", Uri.UnescapeDataString(requestedUrls[0]), StringComparison.Ordinal);
        Assert.Contains("[REDACTED:API_KEY]", Uri.UnescapeDataString(requestedUrls[0]), StringComparison.Ordinal);

        // 3) 相同文本二次调用命中内存缓存，不再发第二次 HTTP 请求
        var second = fx.Handler.Handle("translate.text", new JsonObject { ["text"] = enText });
        Assert.True(second.Ok);
        Assert.True(second.Result!["ok"]!.GetValue<bool>());
        Assert.True(second.Result["cached"]!.GetValue<bool>());
        Assert.Equal("先检查密钥 [REDACTED:API_KEY] 再继续。", second.Result["translated"]!.GetValue<string>());
        Assert.Single(requestedUrls);
    }

    [Fact]
    public void TranslateText_returns_graceful_fallback_on_rate_limit_or_network_error()
    {
        var dir1 = Path.Combine(_root, "translate-429");
        Directory.CreateDirectory(dir1);
        using var fx429 = new RpcFixture(dir1, _ => new FuncHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests)));

        var res429 = fx429.Handler.Handle("translate.text", new JsonObject { ["text"] = "Rate limited reasoning text." });
        Assert.True(res429.Ok);
        Assert.False(res429.Result!["ok"]!.GetValue<bool>());
        Assert.True(res429.Result["fallback"]!.GetValue<bool>());
        Assert.Contains("429", res429.Result["message"]!.GetValue<string>(), StringComparison.Ordinal);

        var dir2 = Path.Combine(_root, "translate-neterr");
        Directory.CreateDirectory(dir2);
        using var fxNet = new RpcFixture(dir2, _ => new FuncHttpHandler(_ => throw new HttpRequestException("offline")));

        var resNet = fxNet.Handler.Handle("translate.text", new JsonObject { ["text"] = "Offline reasoning text." });
        Assert.True(resNet.Ok);
        Assert.False(resNet.Result!["ok"]!.GetValue<bool>());
        Assert.True(resNet.Result["fallback"]!.GetValue<bool>());
        Assert.False(string.IsNullOrWhiteSpace(resNet.Result["message"]!.GetValue<string>()));
    }

    private sealed class RpcFixture : IDisposable
    {
        public ManualTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 12, 6, 3, 0, 0, TimeSpan.Zero));
        public CoreDb Db { get; }
        public CycleStore Cycles { get; }
        public SqliteCostStore CostStore { get; }
        public BudgetController Budget { get; }
        public LlmConfigStore ConfigStore { get; }
        public LlmRouter Llm { get; }
        public CoreRequestHandler Handler { get; }

        public RpcFixture(string dir, Func<bool, HttpMessageHandler> httpFactory)
        {
            Db = new CoreDb(Path.Combine(dir, "core.db"));
            Cycles = new CycleStore(Db, Clock);
            CostStore = new SqliteCostStore(Db.Connection, Db.SyncLock);
            Budget = new BudgetController(CostStore, Clock);
            ConfigStore = LlmConfigStore.ForCoreDataDir(dir);
            Llm = new LlmRouter(ConfigStore, Budget);
            Handler = new CoreRequestHandler(
                Cycles,
                Budget,
                Llm,
                ConfigStore,
                clock: Clock,
                httpHandlerFactory: httpFactory);
        }

        public void Dispose()
        {
            CostStore.Dispose();
            Db.Dispose();
        }
    }

    private sealed class FuncHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(fn(request));
    }

    private sealed class ScriptedOpenAiHandler(params string[] responses) : HttpMessageHandler
    {
        private int _index;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var idx = Math.Min(_index, responses.Length - 1);
            _index++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responses[idx], Encoding.UTF8, "application/json"),
            });
        }
    }

    private sealed class StubToolInvoker : IToolInvoker
    {
        public Task<ToolResult> CallAsync(string name, JsonObject? args, CancellationToken ct) =>
            Task.FromResult(new ToolResult(true, """{"ok":true,"zone":"Z3Free","items":["index.html"]}"""));
    }
}
