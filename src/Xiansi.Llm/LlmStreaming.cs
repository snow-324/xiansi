using System.Net.Http.Headers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.AI;

namespace Xiansi.Llm;

public enum LlmStreamChunkKind
{
    Reasoning,
    Text,
}

public sealed record LlmStreamChunk(LlmStreamChunkKind Kind, string Delta);

public sealed record ParsedStreamFrame(
    string? ReasoningDelta,
    string? TextDelta,
    IReadOnlyList<StreamToolCallDelta> ToolCallDeltas,
    StreamUsageSnapshot? Usage);

public sealed record StreamToolCallDelta(
    int Index,
    string? Id,
    string? Name,
    string? ArgumentsFragment);

public sealed record StreamUsageSnapshot(
    long InputTokens,
    long OutputTokens,
    long CachedInputTokens,
    long ReasoningTokens);

/// <summary>
/// OpenAI 兼容协议 + DeepSeek + Gemini 通用流式（SSE）客户端与解析器：
/// - 支持标准 SSE (`text/event-stream`) 逐块实时解析；
/// - 兼容返回单包 JSON (`application/json`) 的端点与进程内模拟服务；
/// - 统一解析 DeepSeek (`delta.reasoning_content`)、OpenAI 兼容 (`delta.reasoning` / `delta.thinking` / `delta.thought`)、
///   以及 Gemini 原生/兼容思考段 (`candidates[0].content.parts[].thought == true` / `extra_content.google.thought`)。
/// </summary>
public static class OpenAiCompatibleStreamClient
{
    internal static readonly JsonSerializerOptions RelaxedJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static JsonObject BuildChatCompletionsRequest(
        IReadOnlyList<ChatMessage> messages,
        ChatOptions opts,
        ModelEndpointConfig ep,
        bool stream)
    {
        var req = new JsonObject
        {
            ["model"] = opts.ModelId ?? ep.ModelName,
            ["stream"] = stream,
        };

        if (stream)
        {
            req["stream_options"] = new JsonObject { ["include_usage"] = true };
        }

        if (opts.MaxOutputTokens is { } maxTok and > 0)
        {
            req["max_tokens"] = maxTok;
        }

        if (opts.Temperature is { } temp)
        {
            req["temperature"] = temp;
        }

        if (opts.AdditionalProperties != null
            && opts.AdditionalProperties.TryGetValue("reasoning_effort", out var effortObj)
            && effortObj is string effortStr
            && !string.IsNullOrWhiteSpace(effortStr))
        {
            req["reasoning_effort"] = effortStr;
        }

        var msgArr = new JsonArray();
        foreach (var m in messages)
        {
            var role = m.Role == ChatRole.System ? "system"
                : m.Role == ChatRole.Assistant ? "assistant"
                : m.Role == ChatRole.Tool ? "tool"
                : "user";

            if (m.Role == ChatRole.Tool)
            {
                foreach (var frc in m.Contents.OfType<FunctionResultContent>())
                {
                    var resultText = frc.Result switch
                    {
                        null => string.Empty,
                        string s => s,
                        JsonNode jn => jn.ToJsonString(RelaxedJsonOptions),
                        JsonElement je => je.GetRawText(),
                        _ => JsonSerializer.Serialize(frc.Result, RelaxedJsonOptions),
                    };
                    msgArr.Add(new JsonObject
                    {
                        ["role"] = "tool",
                        ["tool_call_id"] = frc.CallId,
                        ["content"] = resultText,
                    });
                }

                continue;
            }

            var textParts = m.Contents.OfType<TextContent>().Select(t => t.Text).Where(s => !string.IsNullOrEmpty(s)).ToList();
            var toolCalls = m.Contents.OfType<FunctionCallContent>().ToList();
            var obj = new JsonObject
            {
                ["role"] = role,
                ["content"] = textParts.Count > 0 ? string.Concat(textParts) : (toolCalls.Count > 0 ? null : string.Empty),
            };

            if (m.Role == ChatRole.Assistant
                && m.AdditionalProperties != null
                && m.AdditionalProperties.TryGetValue("reasoning_content", out var rcObj)
                && rcObj is string rcStr
                && !string.IsNullOrEmpty(rcStr))
            {
                obj["reasoning_content"] = rcStr;
            }

            if (toolCalls.Count > 0)
            {
                var tcArr = new JsonArray();
                foreach (var fc in toolCalls)
                {
                    var argsJson = fc.Arguments is { Count: > 0 }
                        ? JsonSerializer.Serialize(fc.Arguments, RelaxedJsonOptions)
                        : "{}";
                    tcArr.Add(new JsonObject
                    {
                        ["id"] = string.IsNullOrWhiteSpace(fc.CallId) ? "call_" + Guid.NewGuid().ToString("N")[..8] : fc.CallId,
                        ["type"] = "function",
                        ["function"] = new JsonObject
                        {
                            ["name"] = fc.Name,
                            ["arguments"] = argsJson,
                        },
                    });
                }

                obj["tool_calls"] = tcArr;
            }

            msgArr.Add(obj);
        }

        req["messages"] = msgArr;

        if (opts.Tools is { Count: > 0 })
        {
            var toolsArr = new JsonArray();
            foreach (var t in opts.Tools)
            {
                if (t is AIFunctionDeclaration fn)
                {
                    var fnObj = new JsonObject
                    {
                        ["name"] = fn.Name,
                        ["description"] = fn.Description ?? string.Empty,
                    };
                    if (fn.JsonSchema.ValueKind == JsonValueKind.Object)
                    {
                        fnObj["parameters"] = JsonNode.Parse(fn.JsonSchema.GetRawText());
                    }
                    else
                    {
                        fnObj["parameters"] = new JsonObject
                        {
                            ["type"] = "object",
                            ["properties"] = new JsonObject(),
                        };
                    }

                    toolsArr.Add(new JsonObject
                    {
                        ["type"] = "function",
                        ["function"] = fnObj,
                    });
                }
            }

            if (toolsArr.Count > 0)
            {
                req["tools"] = toolsArr;
            }
        }

        return req;
    }

    public static ParsedStreamFrame ParseChunkJson(JsonObject root)
    {
        var reasoningSb = new StringBuilder();
        var textSb = new StringBuilder();
        var toolDeltas = new List<StreamToolCallDelta>();

        // 1) OpenAI / DeepSeek / OpenRouter / Gemini OpenAI-compat 格式
        if (root["choices"] is JsonArray choices && choices.Count > 0 && choices[0] is JsonObject choice)
        {
            var container = choice["delta"] as JsonObject ?? choice["message"] as JsonObject;
            if (container != null)
            {
                ExtractOpenAiMessageOrDelta(container, reasoningSb, textSb, toolDeltas);
            }
        }

        // 2) Gemini 原生 candidates[0].content.parts[] 格式（支持后续零改造直切 Gemini）
        if (root["candidates"] is JsonArray candidates && candidates.Count > 0 && candidates[0] is JsonObject cand)
        {
            if (cand["content"] is JsonObject content && content["parts"] is JsonArray parts)
            {
                var fnIdx = 0;
                foreach (var pNode in parts)
                {
                    if (pNode is not JsonObject part)
                    {
                        continue;
                    }

                    var isThought = part["thought"] is JsonValue tv && tv.TryGetValue<bool>(out var tb) && tb;
                    if (part["text"] is JsonValue txtVal && txtVal.TryGetValue<string>(out var txt) && !string.IsNullOrEmpty(txt))
                    {
                        if (isThought)
                        {
                            reasoningSb.Append(txt);
                        }
                        else
                        {
                            textSb.Append(txt);
                        }
                    }

                    if (part["functionCall"] is JsonObject fcObj)
                    {
                        var name = fcObj["name"]?.GetValue<string>();
                        var argsStr = fcObj["args"]?.ToJsonString(RelaxedJsonOptions) ?? "{}";
                        var callId = fcObj["id"]?.GetValue<string>() ?? $"gemini_call_{fnIdx}";
                        toolDeltas.Add(new StreamToolCallDelta(fnIdx, callId, name, argsStr));
                        fnIdx++;
                    }
                }
            }
        }

        var usage = ExtractUsage(root);
        return new ParsedStreamFrame(
            reasoningSb.Length > 0 ? reasoningSb.ToString() : null,
            textSb.Length > 0 ? textSb.ToString() : null,
            toolDeltas,
            usage);
    }

    private static void ExtractOpenAiMessageOrDelta(
        JsonObject container,
        StringBuilder reasoningSb,
        StringBuilder textSb,
        List<StreamToolCallDelta> toolDeltas)
    {
        // DeepSeek: reasoning_content；通用 OpenAI 兼容: reasoning / thinking / thought
        AppendIfString(container["reasoning_content"], reasoningSb);
        AppendIfString(container["reasoning"], reasoningSb);
        AppendIfString(container["thinking"], reasoningSb);
        AppendIfString(container["thought"], reasoningSb);

        // Gemini OpenAI-compat 扩展字段：extra_content.google.thought / google.thought
        if (container["extra_content"] is JsonObject extra && extra["google"] is JsonObject gObj)
        {
            AppendIfString(gObj["thought"], reasoningSb);
            AppendIfString(gObj["thinking"], reasoningSb);
        }

        var contentNode = container["content"];
        if (contentNode is JsonValue cv && cv.TryGetValue<string>(out var contentStr) && !string.IsNullOrEmpty(contentStr))
        {
            textSb.Append(contentStr);
        }
        else if (contentNode is JsonArray contentArr)
        {
            foreach (var item in contentArr)
            {
                if (item is not JsonObject part)
                {
                    continue;
                }

                var partType = part["type"]?.GetValue<string>()?.ToLowerInvariant();
                var isThoughtFlag = part["thought"] is JsonValue tv && tv.TryGetValue<bool>(out var tb) && tb;
                if (isThoughtFlag || partType is "thinking" or "reasoning" or "thought")
                {
                    AppendIfString(part["text"] ?? part["thinking"] ?? part["reasoning"] ?? part["content"], reasoningSb);
                }
                else
                {
                    AppendIfString(part["text"] ?? part["content"], textSb);
                }
            }
        }

        if (container["tool_calls"] is JsonArray tcArr)
        {
            for (var i = 0; i < tcArr.Count; i++)
            {
                if (tcArr[i] is not JsonObject tc)
                {
                    continue;
                }

                var idx = tc["index"] is JsonValue iv && iv.TryGetValue<int>(out var parsedIdx) ? parsedIdx : i;
                var id = tc["id"] is JsonValue idv && idv.TryGetValue<string>(out var idStr) ? idStr : null;
                string? name = null;
                string? argsFrag = null;
                if (tc["function"] is JsonObject fn)
                {
                    if (fn["name"] is JsonValue nv && nv.TryGetValue<string>(out var nStr))
                    {
                        name = nStr;
                    }

                    if (fn["arguments"] is JsonValue av && av.TryGetValue<string>(out var aStr))
                    {
                        argsFrag = aStr;
                    }
                }

                toolDeltas.Add(new StreamToolCallDelta(idx, id, name, argsFrag));
            }
        }
    }

    private static StreamUsageSnapshot? ExtractUsage(JsonObject root)
    {
        if (root["usage"] is JsonObject u)
        {
            var inTok = ReadLong(u, "prompt_tokens") ?? ReadLong(u, "input_tokens") ?? 0;
            var outTok = ReadLong(u, "completion_tokens") ?? ReadLong(u, "output_tokens") ?? 0;
            long cached = 0;
            if (u["prompt_tokens_details"] is JsonObject ptd)
            {
                cached = ReadLong(ptd, "cached_tokens") ?? 0;
            }
            else if (ReadLong(u, "prompt_cache_hit_tokens") is { } hit)
            {
                cached = hit;
            }

            long reasonTok = 0;
            if (u["completion_tokens_details"] is JsonObject ctd)
            {
                reasonTok = ReadLong(ctd, "reasoning_tokens") ?? 0;
            }

            if (inTok > 0 || outTok > 0 || cached > 0 || reasonTok > 0)
            {
                return new StreamUsageSnapshot(inTok, outTok, cached, reasonTok);
            }
        }

        if (root["usageMetadata"] is JsonObject gm)
        {
            var inTok = ReadLong(gm, "promptTokenCount") ?? 0;
            var outTok = ReadLong(gm, "candidatesTokenCount") ?? 0;
            var cached = ReadLong(gm, "cachedContentTokenCount") ?? 0;
            var reasonTok = ReadLong(gm, "thoughtsTokenCount") ?? 0;
            if (inTok > 0 || outTok > 0 || cached > 0 || reasonTok > 0)
            {
                return new StreamUsageSnapshot(inTok, outTok, cached, reasonTok);
            }
        }

        return null;
    }

    private static long? ReadLong(JsonObject obj, string key)
    {
        if (obj[key] is JsonValue v && v.TryGetValue<long>(out var val))
        {
            return val;
        }

        return null;
    }

    private static void AppendIfString(JsonNode? node, StringBuilder sb)
    {
        if (node is JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrEmpty(s))
        {
            sb.Append(s);
        }
    }

    internal static async Task<(ChatResponse Response, string? ReasoningText, StreamUsageSnapshot? Usage)> SendStreamingAsync(
        HttpClient httpClient,
        ModelEndpointConfig ep,
        string apiKey,
        IReadOnlyList<ChatMessage> messages,
        ChatOptions opts,
        Action<LlmStreamChunk>? onChunk,
        CancellationToken ct)
    {
        var baseUrl = ep.BaseUrl.TrimEnd('/');
        var url = baseUrl.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase)
            ? baseUrl
            : baseUrl + "/chat/completions";

        var payload = BuildChatCompletionsRequest(messages, opts, ep, stream: true);
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(payload.ToJsonString(RelaxedJsonOptions), Encoding.UTF8, "application/json"),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var errBody = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var snippet = errBody.Length <= 400 ? errBody : errBody[..400] + "…";
            throw new HttpRequestException($"HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}): {snippet}", null, resp.StatusCode);
        }

        var mediaType = resp.Content.Headers.ContentType?.MediaType ?? string.Empty;
        var isSse = mediaType.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase);

        var textSb = new StringBuilder();
        var reasoningSb = new StringBuilder();
        var toolAcc = new SortedDictionary<int, ToolCallAccumulator>();
        StreamUsageSnapshot? usage = null;

        void ApplyFrame(ParsedStreamFrame frame)
        {
            if (!string.IsNullOrEmpty(frame.ReasoningDelta))
            {
                reasoningSb.Append(frame.ReasoningDelta);
                onChunk?.Invoke(new LlmStreamChunk(LlmStreamChunkKind.Reasoning, frame.ReasoningDelta));
            }

            if (!string.IsNullOrEmpty(frame.TextDelta))
            {
                textSb.Append(frame.TextDelta);
                onChunk?.Invoke(new LlmStreamChunk(LlmStreamChunkKind.Text, frame.TextDelta));
            }

            foreach (var td in frame.ToolCallDeltas)
            {
                if (!toolAcc.TryGetValue(td.Index, out var acc))
                {
                    acc = new ToolCallAccumulator();
                    toolAcc[td.Index] = acc;
                }

                if (!string.IsNullOrEmpty(td.Id))
                {
                    acc.Id = td.Id;
                }

                if (!string.IsNullOrEmpty(td.Name))
                {
                    acc.Name += td.Name;
                }

                if (!string.IsNullOrEmpty(td.ArgumentsFragment))
                {
                    acc.Arguments.Append(td.ArgumentsFragment);
                }
            }

            if (frame.Usage != null)
            {
                usage = frame.Usage;
            }
        }

        if (isSse)
        {
            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                var trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith(':'))
                {
                    continue;
                }

                if (!trimmed.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var data = trimmed[5..].Trim();
                if (string.Equals(data, "[DONE]", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                if (data.Length == 0)
                {
                    continue;
                }

                try
                {
                    if (JsonNode.Parse(data) is JsonObject obj)
                    {
                        ApplyFrame(ParseChunkJson(obj));
                    }
                }
                catch (JsonException)
                {
                    // 忽略畸形单帧，继续消费后续合法 SSE 块
                }
            }
        }
        else
        {
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(body) && JsonNode.Parse(body) is JsonObject obj)
            {
                ApplyFrame(ParseChunkJson(obj));
            }
        }

        var contents = new List<AIContent>();
        if (textSb.Length > 0)
        {
            contents.Add(new TextContent(textSb.ToString()));
        }

        foreach (var (idx, acc) in toolAcc)
        {
            if (string.IsNullOrWhiteSpace(acc.Name))
            {
                continue;
            }

            var callId = string.IsNullOrWhiteSpace(acc.Id) ? $"call_{idx}" : acc.Id;
            var argsDict = ParseToolArguments(acc.Arguments.ToString());
            contents.Add(new FunctionCallContent(callId, acc.Name, argsDict));
        }

        var assistantMsg = new ChatMessage(ChatRole.Assistant, contents);
        if (reasoningSb.Length > 0)
        {
            assistantMsg.AdditionalProperties = new AdditionalPropertiesDictionary
            {
                ["reasoning_content"] = reasoningSb.ToString(),
            };
        }

        var chatResponse = new ChatResponse(assistantMsg)
        {
            ModelId = opts.ModelId ?? ep.ModelName,
        };
        if (usage != null)
        {
            var ud = new UsageDetails
            {
                InputTokenCount = usage.InputTokens,
                OutputTokenCount = usage.OutputTokens,
                TotalTokenCount = usage.InputTokens + usage.OutputTokens,
            };
            if (usage.CachedInputTokens > 0 || usage.ReasoningTokens > 0)
            {
                ud.AdditionalCounts = new AdditionalPropertiesDictionary<long>();
                if (usage.CachedInputTokens > 0)
                {
                    ud.AdditionalCounts["cached_tokens"] = usage.CachedInputTokens;
                }

                if (usage.ReasoningTokens > 0)
                {
                    ud.AdditionalCounts["reasoning_tokens"] = usage.ReasoningTokens;
                }
            }

            chatResponse.Usage = ud;
        }

        var reasoningText = reasoningSb.Length > 0 ? reasoningSb.ToString() : null;
        return (chatResponse, reasoningText, usage);
    }

    private static IDictionary<string, object?>? ParseToolArguments(string rawArgs)
    {
        if (string.IsNullOrWhiteSpace(rawArgs))
        {
            return new Dictionary<string, object?>(StringComparer.Ordinal);
        }

        try
        {
            using var doc = JsonDocument.Parse(rawArgs);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new Dictionary<string, object?>(StringComparer.Ordinal);
            }

            var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                dict[prop.Name] = prop.Value.Clone();
            }

            return dict;
        }
        catch (JsonException)
        {
            return new Dictionary<string, object?>(StringComparer.Ordinal);
        }
    }

    private sealed class ToolCallAccumulator
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public StringBuilder Arguments { get; } = new();
    }
}
