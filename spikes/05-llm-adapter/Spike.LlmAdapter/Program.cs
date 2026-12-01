using System.ClientModel;
using System.ComponentModel;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Anthropic;
using Microsoft.Extensions.AI;
using OpenAI;

// M0 spike：用 Microsoft.Extensions.AI 统一 OpenAI 兼容协议与 Anthropic 协议的工具调用与结构化输出。
// 只连本机模拟服务（127.0.0.1），只用假 Key；进程以清理过的环境启动（不含任何 *_API_KEY）。
Console.OutputEncoding = System.Text.Encoding.UTF8;
const string FakeOai = "sk-mock-NOT-A-REAL-KEY";
const string FakeAnt = "sk-ant-mock-NOT-A-REAL-KEY";
var results = @"D:\ai work\闲思\spikes\05-llm-adapter\results";
Directory.CreateDirectory(results);
var reqLog = new List<string>();
var authSeen = new HashSet<string>();
int pass = 0, fail = 0;
void Check(string n, bool ok, string d) { if (ok) pass++; else fail++; Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {n}: {d}"); }

// ---------------- 模拟服务 ----------------
var builder = WebApplication.CreateSlimBuilder();
builder.WebHost.UseKestrel(o => o.Listen(IPAddress.Loopback, 0));
builder.Logging.ClearProviders();
var app = builder.Build();

app.MapPost("/oai/v1/chat/completions", async (HttpRequest r) =>
{
    var body = JsonNode.Parse(await new StreamReader(r.Body).ReadToEndAsync())!;
    lock (reqLog) { reqLog.Add("OPENAI " + body.ToJsonString()); authSeen.Add("openai:" + r.Headers.Authorization); }
    var msgs = body["messages"]!.AsArray();
    var last = msgs[^1]!;
    JsonObject message;
    string finish;
    if (body["response_format"]?["type"]?.GetValue<string>() == "json_schema")
    {
        message = new JsonObject { ["role"] = "assistant", ["content"] = DecisionJson("openai") };
        finish = "stop";
    }
    else if (last["role"]!.GetValue<string>() == "tool")
    {
        message = new JsonObject { ["role"] = "assistant", ["content"] = "根据工具结果：" + last["content"]!.ToString() };
        finish = "stop";
    }
    else if (body["tools"] is JsonArray { Count: > 0 })
    {
        message = new JsonObject
        {
            ["role"] = "assistant", ["content"] = null,
            ["tool_calls"] = new JsonArray(new JsonObject
            {
                ["id"] = "call_1", ["type"] = "function",
                ["function"] = new JsonObject { ["name"] = "get_weather", ["arguments"] = """{"city":"北京"}""" },
            }),
        };
        finish = "tool_calls";
    }
    else { message = new JsonObject { ["role"] = "assistant", ["content"] = "你好" }; finish = "stop"; }
    return Results.Json(new JsonObject
    {
        ["id"] = "chatcmpl-mock", ["object"] = "chat.completion", ["created"] = 1764500000, ["model"] = body["model"]!.GetValue<string>(),
        ["choices"] = new JsonArray(new JsonObject { ["index"] = 0, ["message"] = message, ["finish_reason"] = finish }),
        ["usage"] = new JsonObject { ["prompt_tokens"] = 120, ["completion_tokens"] = 30, ["total_tokens"] = 150 },
    });
});

app.MapPost("/ant/v1/messages", async (HttpRequest r) =>
{
    var body = JsonNode.Parse(await new StreamReader(r.Body).ReadToEndAsync())!;
    lock (reqLog) { reqLog.Add("ANTHROPIC " + body.ToJsonString()); authSeen.Add("anthropic:x-api-key=" + r.Headers["x-api-key"] + " auth=" + r.Headers.Authorization); }
    var msgs = body["messages"]!.AsArray();
    var last = msgs[^1]!;
    bool lastIsToolResult = last["content"] is JsonArray arr && arr.Any(b => b?["type"]?.GetValue<string>() == "tool_result");
    JsonArray content; string stop;
    bool wantsJson = body["output_format"] != null || body["output_config"] != null
        || (body["system"]?.ToJsonString().Contains("JSON", StringComparison.OrdinalIgnoreCase) ?? false)
        || msgs.ToJsonString().Contains("schema", StringComparison.OrdinalIgnoreCase);
    if (lastIsToolResult)
    {
        var tr = ((JsonArray)last["content"]!).First(b => b?["type"]?.GetValue<string>() == "tool_result")!;
        content = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = "根据工具结果：" + (tr["content"] is JsonValue v ? v.GetValue<string>() : string.Concat(tr["content"]!.AsArray().Select(b => b?["text"]?.GetValue<string>()))) });
        stop = "end_turn";
    }
    else if (body["tools"] is JsonArray { Count: > 0 } && !wantsJson)
    {
        content = new JsonArray(new JsonObject { ["type"] = "tool_use", ["id"] = "toolu_1", ["name"] = "get_weather", ["input"] = new JsonObject { ["city"] = "北京" } });
        stop = "tool_use";
    }
    else if (wantsJson)
    {
        content = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = DecisionJson("anthropic") });
        stop = "end_turn";
    }
    else { content = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = "你好" }); stop = "end_turn"; }
    return Results.Json(new JsonObject
    {
        ["id"] = "msg_mock", ["type"] = "message", ["role"] = "assistant", ["model"] = body["model"]!.GetValue<string>(),
        ["content"] = content, ["stop_reason"] = stop, ["stop_sequence"] = null,
        ["usage"] = new JsonObject { ["input_tokens"] = 110, ["output_tokens"] = 25 },
    });
});

static string DecisionJson(string who) => JsonSerializer.Serialize(new
{
    intent = "tidy_downloads",
    reason = $"下载目录积压（{who} 模拟）",
    plan = new[] { "list_dir 下载", "request_delete_file 旧安装包" },
    monologue = "先看看下载目录。",
    alarms = new[] { new { at = "2026-12-01T09:00:00+08:00", why = "明早复查" } },
});

await app.StartAsync();
var baseUrl = app.Urls.First();
Console.WriteLine("mock at " + baseUrl);

// ---------------- 两种协议 → 同一个 IChatClient 抽象 ----------------
IChatClient oaiInner = new OpenAI.Chat.ChatClient("mock-gpt", new ApiKeyCredential(FakeOai),
    new OpenAIClientOptions { Endpoint = new Uri(baseUrl + "/oai/v1") }).AsIChatClient();
IChatClient antInner = new AnthropicClient { ApiKey = FakeAnt, BaseUrl = baseUrl + "/ant" }.AsIChatClient("claude-mock", 1024);

var weather = AIFunctionFactory.Create(([Description("城市")] string city) => $"{city}：晴，22°C", "get_weather", "查询城市天气");
var toolCalls = new List<string>();
foreach (var (name, inner) in new[] { ("OpenAI 兼容", oaiInner), ("Anthropic", antInner) })
{
    var client = new ChatClientBuilder(inner)
        .Use(async (msgs, opts, next, ct) => { await next(msgs, opts, ct); }) // 中间件位置：将来放隐私过滤、花费账本
        .UseFunctionInvocation()
        .Build();

    // 1) 工具调用往返
    var r = await client.GetResponseAsync("北京天气怎么样？", new ChatOptions { Tools = [weather] });
    Check($"{name} 工具调用往返", r.Text.Contains("22°C"), r.Text.Replace("\n", " "));
    var calls = r.Messages.SelectMany(m => m.Contents).OfType<FunctionCallContent>().Select(c => $"{c.Name}({JsonSerializer.Serialize(c.Arguments)})").ToList();
    Check($"{name} 产生 FunctionCallContent", calls.Count == 1, string.Join(";", calls));

    // 2) 结构化输出（Cycle 的 DECIDE 输出）
    var d = await client.GetResponseAsync<CycleDecision>("你醒了，决定这个周期做什么。");
    Check($"{name} 结构化输出", d.TryGetResult(out var dec) && dec!.Intent == "tidy_downloads" && dec.Plan.Length == 2 && dec.Alarms.Length == 1,
        dec is null ? d.Text : $"intent={dec.Intent} plan={dec.Plan.Length} alarms={dec.Alarms.Length}");

    // 3) 用量（花费账本需要）
    Check($"{name} 返回用量", d.Usage?.InputTokenCount > 0 && d.Usage?.OutputTokenCount > 0, $"in={d.Usage?.InputTokenCount} out={d.Usage?.OutputTokenCount}");
}

Check("服务端只收到假 Key", authSeen.All(a => a.Contains("NOT-A-REAL-KEY")), string.Join(" | ", authSeen));
File.WriteAllLines(Path.Combine(results, "mock-requests.log"), reqLog);
Console.WriteLine($"结果：{pass} 通过，{fail} 失败；请求体已存 mock-requests.log");
await app.StopAsync();
return fail == 0 ? 0 : 1;

public sealed record Alarm(string At, string Why);
public sealed record CycleDecision(string Intent, string Reason, string[] Plan, string Monologue, Alarm[] Alarms);
