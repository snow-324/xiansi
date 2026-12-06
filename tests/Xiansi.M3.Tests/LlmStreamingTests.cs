using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;
using Xiansi.Core.Cycles;
using Xiansi.Core.Storage;
using Xiansi.Llm;

namespace Xiansi.M3.Tests;

public sealed class LlmStreamingTests : IDisposable
{
    private readonly string _dir;

    public LlmStreamingTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "xiansi-llm-stream-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private sealed class SseMockHandler(string sseBody, string contentType = "text/event-stream") : HttpMessageHandler
    {
        public string? LastRequestBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequestBody = request.Content != null ? await request.Content.ReadAsStringAsync(cancellationToken) : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(sseBody, Encoding.UTF8, contentType),
            };
        }
    }

    private (LlmRouter Router, BudgetController Budget) BuildRouter(HttpMessageHandler handler)
    {
        var db = new CoreDb(Path.Combine(_dir, "core.db"));
        var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, TimeProvider.System);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_dir);
        var ep = cfgStore.WithProtectedKey(new ModelEndpointConfig
        {
            Id = "stream-test",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "https://mock.local/v1",
            ModelName = "deepseek-reasoner",
            InputPricePerMillionCny = 2m,
            OutputPricePerMillionCny = 8m,
            TimeoutSeconds = 30,
        }, "sk-test-dummy-not-real");
        cfgStore.Save(new LlmRouterConfig { Endpoints = [ep], MainEndpointId = ep.Id });
        return (new LlmRouter(cfgStore, budget, handlerFactory: _ => handler), budget);
    }

    [Fact]
    public async Task DeepSeek_SseStreaming_ParsesReasoningContent_Text_And_Usage()
    {
        var sse = string.Join("\n",
            """data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"先检查"}}]}""",
            """data: {"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"目录状态。"}}]}""",
            """data: {"id":"c1","choices":[{"index":0,"delta":{"content":"你好，"}}]}""",
            """data: {"id":"c1","choices":[{"index":0,"delta":{"content":"一切正常。"}}]}""",
            """data: {"id":"c1","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":50,"completion_tokens_details":{"reasoning_tokens":20}}}""",
            "data: [DONE]",
            "");

        var handler = new SseMockHandler(sse);
        var (router, budget) = BuildRouter(handler);
        var chunks = new List<LlmStreamChunk>();

        var res = await router.CompleteStreamingAsync(
            ModelTier.Main,
            [new ChatMessage(ChatRole.User, "检查状态")],
            onChunk: c => chunks.Add(c),
            cycleId: "C-STREAM-1",
            ct: TestContext.Current.CancellationToken);

        Assert.True(res.Succeeded);
        Assert.NotNull(res.Response);
        Assert.Equal("先检查目录状态。", res.ReasoningText);
        Assert.Equal("你好，一切正常。", res.Response.Text);
        Assert.Equal(100, res.InputTokens);
        Assert.Equal(50, res.OutputTokens);
        Assert.Equal(
            [
                new LlmStreamChunk(LlmStreamChunkKind.Reasoning, "先检查"),
                new LlmStreamChunk(LlmStreamChunkKind.Reasoning, "目录状态。"),
                new LlmStreamChunk(LlmStreamChunkKind.Text, "你好，"),
                new LlmStreamChunk(LlmStreamChunkKind.Text, "一切正常。"),
            ],
            chunks);
        Assert.True(res.CostCny > 0m);
        Assert.Contains("\"stream\":true", handler.LastRequestBody ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Gemini_NativeAndCompatThinking_SseStreaming_ZeroModCompatibility()
    {
        // 同时覆盖 Gemini 原生 candidates[].content.parts[].thought=true 以及 OpenAI-compat extra_content.google.thought
        var sse = string.Join("\n",
            """data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"思考第一段。"}]}}]}""",
            """data: {"choices":[{"index":0,"delta":{"extra_content":{"google":{"thought":"思考第二段。"}}}}]}""",
            """data: {"candidates":[{"content":{"parts":[{"text":"最终结论。"}]}}],"usageMetadata":{"promptTokenCount":80,"candidatesTokenCount":40,"thoughtsTokenCount":15}}""",
            "data: [DONE]",
            "");

        var handler = new SseMockHandler(sse);
        var (router, _) = BuildRouter(handler);
        var chunks = new List<LlmStreamChunk>();

        var res = await router.CompleteStreamingAsync(
            ModelTier.Main,
            [new ChatMessage(ChatRole.User, "测试 Gemini 思考链")],
            onChunk: c => chunks.Add(c),
            cycleId: "C-GEMINI-1",
            ct: TestContext.Current.CancellationToken);

        Assert.True(res.Succeeded);
        Assert.Equal("思考第一段。思考第二段。", res.ReasoningText);
        Assert.Equal("最终结论。", res.Response?.Text);
        Assert.Equal(80, res.InputTokens);
        Assert.Equal(40, res.OutputTokens);
        Assert.Equal(3, chunks.Count);
        Assert.Equal(LlmStreamChunkKind.Reasoning, chunks[0].Kind);
        Assert.Equal(LlmStreamChunkKind.Reasoning, chunks[1].Kind);
        Assert.Equal(LlmStreamChunkKind.Text, chunks[2].Kind);
    }

    [Fact]
    public async Task OpenAiCompat_SseStreaming_ReassemblesToolCallsAndReasoning()
    {
        var sse = string.Join("\n",
            """data: {"choices":[{"index":0,"delta":{"reasoning":"需要先读文件"}}]}""",
            """data: {"choices":[{"index":0,"delta":{"content":"我先帮你看看文件。"}}]}""",
            """data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_text","arguments":"{\"path\":"}}]}}]}""",
            """data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"D:/Xiansi/playground/闲思.md\"}"}}]}}]}""",
            "data: [DONE]",
            "");

        var handler = new SseMockHandler(sse);
        var (router, _) = BuildRouter(handler);

        var res = await router.CompleteStreamingAsync(
            ModelTier.Main,
            [new ChatMessage(ChatRole.User, "读一下文件")],
            ct: TestContext.Current.CancellationToken);

        Assert.True(res.Succeeded);
        Assert.Equal("需要先读文件", res.ReasoningText);
        Assert.Equal("我先帮你看看文件。", res.Response?.Text);
        var fc = res.Response!.Messages.SelectMany(m => m.Contents).OfType<FunctionCallContent>().Single();
        Assert.Equal("call_1", fc.CallId);
        Assert.Equal("read_text", fc.Name);
        Assert.Equal("D:/Xiansi/playground/闲思.md", fc.Arguments?["path"]?.ToString());
    }

    [Fact]
    public void CycleStreamThrottler_CoalescesTokens_PreservesCausalOrderWithTools()
    {
        var emitted = new List<CycleStreamPacket>();
        using (var throttler = new CycleStreamThrottler(emitted.Add, flushInterval: TimeSpan.FromSeconds(5), coalesceChars: 128))
        {
            throttler.Push(new CycleStreamPacket("C1", 0, "reasoning", Delta: "思"));
            throttler.Push(new CycleStreamPacket("C1", 0, "reasoning", Delta: "考"));
            throttler.Push(new CycleStreamPacket("C1", 0, "reasoning", Delta: "中"));
            // 工具事件触发立即冲刷前序思考缓冲，保证因果顺序
            throttler.Push(new CycleStreamPacket("C1", 0, "tool_start", Delta: "读取 手册.md", Tool: "read_text"));
            throttler.Push(new CycleStreamPacket("C1", 0, "tool_end", Delta: "读取 手册.md", Tool: "read_text", Ok: true));
            throttler.Push(new CycleStreamPacket("C1", 0, "text", Delta: "你"));
            throttler.Push(new CycleStreamPacket("C1", 0, "text", Delta: "好"));
            throttler.Push(new CycleStreamPacket("C1", 0, "done"));
        }

        Assert.Equal(5, emitted.Count);
        Assert.Equal("reasoning", emitted[0].Kind);
        Assert.Equal("思考中", emitted[0].Delta);
        Assert.Equal("tool_start", emitted[1].Kind);
        Assert.Equal("tool_end", emitted[2].Kind);
        Assert.Equal("text", emitted[3].Kind);
        Assert.Equal("你好", emitted[3].Delta);
        Assert.Equal("done", emitted[4].Kind);
        // 序号严格单调递增
        for (var i = 1; i < emitted.Count; i++)
        {
            Assert.True(emitted[i].Seq > emitted[i - 1].Seq);
        }
    }
}
