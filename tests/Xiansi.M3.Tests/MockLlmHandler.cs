using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Llm;

namespace Xiansi.M3.Tests;

public sealed record CapturedLlmRequest(
    string Url,
    string? AuthorizationHeader,
    string RawBody,
    JsonObject BodyJson);

public sealed record MockToolCall(string Id, string Name, JsonObject Arguments);

public sealed record MockLlmStep(
    string? Text = null,
    IReadOnlyList<MockToolCall>? ToolCalls = null,
    long InputTokens = 120,
    long OutputTokens = 30,
    HttpStatusCode StatusCode = HttpStatusCode.OK,
    string? ErrorBody = null,
    TimeSpan? Delay = null);

/// <summary>
/// 进程内零端口模拟模型服务（遵循 XS0003：不监听任何 TCP 端口，同时完整覆盖真实 OpenAI SDK 2.15 与 Anthropic SDK 13.14 的 HTTP/JSON 线协议）。
/// 支持按脚本返回工具调用、最终文本、超时、HTTP 500/429 错误，并记录所有出站请求体与认证头供安全/隐私断言。
/// </summary>
public sealed class MockLlmHandler : HttpMessageHandler
{
    private readonly ConcurrentQueue<MockLlmStep> _script = new();
    private readonly Func<CapturedLlmRequest, MockLlmStep>? _dynamic;
    private readonly ConcurrentQueue<CapturedLlmRequest> _captured = new();

    public MockLlmHandler(IEnumerable<MockLlmStep>? steps = null, Func<CapturedLlmRequest, MockLlmStep>? dynamicResponder = null)
    {
        if (steps != null)
        {
            foreach (var s in steps)
            {
                _script.Enqueue(s);
            }
        }

        _dynamic = dynamicResponder;
    }

    public IReadOnlyList<CapturedLlmRequest> CapturedRequests => [.. _captured];

    public void Enqueue(params MockLlmStep[] steps)
    {
        foreach (var s in steps)
        {
            _script.Enqueue(s);
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var rawBody = request.Content != null ? await request.Content.ReadAsStringAsync(cancellationToken) : "{}";
        var json = JsonNode.Parse(rawBody) as JsonObject ?? new JsonObject();
        var auth = request.Headers.Authorization?.ToString();
        var captured = new CapturedLlmRequest(request.RequestUri?.ToString() ?? string.Empty, auth, rawBody, json);
        _captured.Enqueue(captured);

        MockLlmStep step;
        if (_script.TryDequeue(out var scripted))
        {
            step = scripted;
        }
        else if (_dynamic != null)
        {
            step = _dynamic(captured);
        }
        else
        {
            step = new MockLlmStep(Text: "ok");
        }

        if (step.Delay is { } d && d > TimeSpan.Zero)
        {
            await Task.Delay(d, cancellationToken);
        }

        if (step.StatusCode != HttpStatusCode.OK)
        {
            return new HttpResponseMessage(step.StatusCode)
            {
                Content = new StringContent(step.ErrorBody ?? "{\"error\":{\"message\":\"mock error\"}}", Encoding.UTF8, "application/json"),
            };
        }

        var isAnthropic = captured.Url.Contains("/messages", StringComparison.OrdinalIgnoreCase);
        var model = json["model"]?.GetValue<string>() ?? "mock-model";
        var payload = isAnthropic ? BuildAnthropicResponse(model, step) : BuildOpenAiResponse(model, step);
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json"),
        };
    }

    private static JsonObject BuildOpenAiResponse(string model, MockLlmStep step)
    {
        var msg = new JsonObject { ["role"] = "assistant" };
        string finish;
        if (step.ToolCalls is { Count: > 0 })
        {
            msg["content"] = step.Text;
            var arr = new JsonArray();
            foreach (var tc in step.ToolCalls)
            {
                arr.Add(new JsonObject
                {
                    ["id"] = tc.Id,
                    ["type"] = "function",
                    ["function"] = new JsonObject
                    {
                        ["name"] = tc.Name,
                        ["arguments"] = tc.Arguments.ToJsonString(),
                    },
                });
            }

            msg["tool_calls"] = arr;
            finish = "tool_calls";
        }
        else
        {
            msg["content"] = step.Text ?? string.Empty;
            finish = "stop";
        }

        return new JsonObject
        {
            ["id"] = "chatcmpl-mock-" + Guid.NewGuid().ToString("N")[..8],
            ["object"] = "chat.completion",
            ["created"] = 1764600000,
            ["model"] = model,
            ["choices"] = new JsonArray(new JsonObject
            {
                ["index"] = 0,
                ["message"] = msg,
                ["finish_reason"] = finish,
            }),
            ["usage"] = new JsonObject
            {
                ["prompt_tokens"] = step.InputTokens,
                ["completion_tokens"] = step.OutputTokens,
                ["total_tokens"] = step.InputTokens + step.OutputTokens,
            },
        };
    }

    private static JsonObject BuildAnthropicResponse(string model, MockLlmStep step)
    {
        var content = new JsonArray();
        string stopReason;
        if (!string.IsNullOrEmpty(step.Text))
        {
            content.Add(new JsonObject { ["type"] = "text", ["text"] = step.Text });
        }

        if (step.ToolCalls is { Count: > 0 })
        {
            foreach (var tc in step.ToolCalls)
            {
                content.Add(new JsonObject
                {
                    ["type"] = "tool_use",
                    ["id"] = tc.Id,
                    ["name"] = tc.Name,
                    ["input"] = tc.Arguments.DeepClone(),
                });
            }

            stopReason = "tool_use";
        }
        else
        {
            if (content.Count == 0)
            {
                content.Add(new JsonObject { ["type"] = "text", ["text"] = string.Empty });
            }

            stopReason = "end_turn";
        }

        return new JsonObject
        {
            ["id"] = "msg_mock_" + Guid.NewGuid().ToString("N")[..8],
            ["type"] = "message",
            ["role"] = "assistant",
            ["model"] = model,
            ["content"] = content,
            ["stop_reason"] = stopReason,
            ["stop_sequence"] = null,
            ["usage"] = new JsonObject
            {
                ["input_tokens"] = step.InputTokens,
                ["output_tokens"] = step.OutputTokens,
            },
        };
    }

    public static LlmRouterConfig SingleEndpointConfig(
        LlmProtocol protocol = LlmProtocol.OpenAiCompatible,
        decimal inputPricePerMillion = 1000m,
        decimal outputPricePerMillion = 2000m,
        int timeoutSeconds = 10,
        BudgetConfig? budget = null,
        PrivacyConfig? privacy = null,
        string envVarName = "XIANSI_TEST_MOCK_KEY") => new()
        {
            Endpoints =
            [
                new ModelEndpointConfig
                {
                    Id = "mock-ep",
                    Protocol = protocol,
                    BaseUrl = protocol == LlmProtocol.Anthropic ? "http://127.0.0.1:1/ant" : "http://127.0.0.1:1/oai/v1",
                    ModelName = protocol == LlmProtocol.Anthropic ? "claude-mock" : "mock-gpt",
                    ApiKeyEnvVar = envVarName,
                    InputPricePerMillionCny = inputPricePerMillion,
                    OutputPricePerMillionCny = outputPricePerMillion,
                    TimeoutSeconds = timeoutSeconds,
                },
            ],
            Budget = budget ?? new BudgetConfig(),
            Privacy = privacy ?? new PrivacyConfig(),
        };

    public static Func<string, string?> FakeEnv(string keyName = "XIANSI_TEST_MOCK_KEY", string value = "sk-mock-NOT-A-REAL-KEY-123456") =>
        name => string.Equals(name, keyName, StringComparison.Ordinal) ? value : null;
}

/// <summary>M3 临时目录夹具：严格限定在 D:\Xiansi\_spike\m3-tests\ 下，测试结束自动清理。</summary>
public sealed class M3Temp : IDisposable
{
    public string Root { get; }

    public M3Temp(string tag)
    {
        Root = Path.Combine(@"D:\Xiansi\_spike\m3-tests", $"{tag}-{Guid.NewGuid().ToString("N")[..8]}");
        Directory.CreateDirectory(Root);
    }

    public string Dir(string rel)
    {
        var p = Path.Combine(Root, rel);
        Directory.CreateDirectory(p);
        return p;
    }

    public string File(string rel)
    {
        var p = Path.Combine(Root, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        return p;
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Root))
            {
                // git 对象目录在 Windows 上可能带只读属性，先清属性再删
                foreach (var f in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
                {
                    System.IO.File.SetAttributes(f, FileAttributes.Normal);
                }

                Directory.Delete(Root, recursive: true);
            }
        }
        catch
        {
        }
    }
}
