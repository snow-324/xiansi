using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Deliverables;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Skills;
using Xiansi.Llm;

namespace Xiansi.Core.Host;

public sealed record CoreRequestOutcome(bool Ok, JsonObject? Result, string? ErrorCode, string? ErrorMessage)
{
    public static CoreRequestOutcome Success(JsonObject result) => new(true, result, null, null);

    public static CoreRequestOutcome Failure(string code, string? message = null) => new(false, null, code, message);
}

/// <summary>
/// 处理来自控制台（经 Shell → Supervisor 转发）的 <c>core_request</c> 线路消息：
/// <c>journal.list</c>、<c>spend.*</c>、<c>models.get</c> / <c>models.set</c>。
/// <para>安全硬要求：Key 只随 <c>models.set</c> 经过内存一次，立刻用 DPAPI 加密落盘；
/// 任何返回值、错误消息或日志中绝不出现明文 Key 或密文。</para>
/// </summary>
public sealed partial class CoreRequestHandler
{
    private static readonly Regex EnvVarRx = EnvVarRegex();
    private static readonly Regex ToolLogRx = ToolLogRegex();

    private readonly CycleStore _cycles;
    private readonly BudgetController _budget;
    private readonly LlmRouter _llm;
    private readonly LlmConfigStore _configStore;
    private readonly SkillStore? _skills;
    private readonly DeliverableStore? _deliverables;
    private readonly MemoryStore? _memory;
    private readonly CoreMemoryGitStore? _coreMemory;
    private readonly PublicPersonaStore? _publicPersona;
    private readonly GameListStore? _gameList;
    private readonly Func<int>? _builtinGameCount;
    private readonly Func<string?>? _activeGameProvider;
    private readonly TimeProvider _clock;
    private readonly Func<bool, HttpMessageHandler>? _httpHandlerFactory;
    private readonly ConcurrentDictionary<string, string> _translateCache = new(StringComparer.Ordinal);

    public CoreRequestHandler(
        CycleStore cycles,
        BudgetController budget,
        LlmRouter llm,
        LlmConfigStore configStore,
        SkillStore? skills = null,
        DeliverableStore? deliverables = null,
        MemoryStore? memory = null,
        CoreMemoryGitStore? coreMemory = null,
        GameListStore? gameList = null,
        Func<int>? builtinGameCount = null,
        Func<string?>? activeGameProvider = null,
        TimeProvider? clock = null,
        PublicPersonaStore? publicPersona = null,
        Func<bool, HttpMessageHandler>? httpHandlerFactory = null)
    {
        _cycles = cycles;
        _budget = budget;
        _llm = llm;
        _configStore = configStore;
        _skills = skills;
        _deliverables = deliverables;
        _memory = memory;
        _coreMemory = coreMemory ?? memory?.CoreMemory;
        _gameList = gameList;
        _builtinGameCount = builtinGameCount;
        _activeGameProvider = activeGameProvider;
        _clock = clock ?? TimeProvider.System;
        _httpHandlerFactory = httpHandlerFactory;
        _publicPersona = publicPersona ?? (_coreMemory != null
            ? new PublicPersonaStore(_coreMemory, userPromptPath: null, _clock, BrainDecider.DefaultUserPrompt)
            : null);
    }

    public CoreRequestOutcome Handle(string method, JsonObject? args)
    {
        var p = args ?? new JsonObject();
        try
        {
            return method switch
            {
                "journal.list" => HandleJournalList(p),
                "spend.get" => CoreRequestOutcome.Success(BuildSpendStatus()),
                "spend.set_limits" => HandleSpendSetLimits(p),
                "spend.grant_override" => HandleSpendGrantOverride(p),
                "spend.revoke_override" => HandleSpendRevokeOverride(),
                "models.get" => CoreRequestOutcome.Success(BuildModelSettings()),
                "models.set" => HandleModelsSet(p),
                "models.fetch" => HandleModelsFetch(p),
                "models.balance" => HandleModelsBalance(p),
                "skills.list" => HandleSkillsList(p),
                "skills.get" => HandleSkillsGet(p),
                "skills.approve" => HandleSkillsApprove(p),
                "skills.reject" => HandleSkillsReject(p),
                "skills.archive" => HandleSkillsArchive(p),
                "skills.ledger" => HandleSkillsLedger(p),
                "deliverables.list" => HandleDeliverablesList(p),
                "deliverables.get" => HandleDeliverablesGet(p),
                "deliverables.approve" => HandleDeliverablesApprove(p),
                "deliverables.reject" => HandleDeliverablesReject(p),
                "memory.list" => HandleMemoryList(p),
                "memory.history" => HandleMemoryHistory(p),
                "memory.rollback" => HandleMemoryRollback(p),
                "memory.staged.list" => HandleMemoryStagedList(p),
                "memory.staged.approve" => HandleMemoryStagedApprove(p),
                "memory.staged.reject" => HandleMemoryStagedReject(p),
                "persona.public.get" => HandlePersonaPublicGet(),
                "persona.public.set" => HandlePersonaPublicSet(p),
                "games.list" => HandleGamesList(p),
                "games.set" => HandleGamesSet(p),
                "translate.text" => HandleTranslateText(p),
                _ => CoreRequestOutcome.Failure("unknown_method", method),
            };
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FormatException or JsonException)
        {
            // 不回传可能包含输入片段的原始异常消息，防止意外泄漏敏感字段
            return CoreRequestOutcome.Failure("invalid_params", "参数处理失败");
        }
        catch (Exception)
        {
            return CoreRequestOutcome.Failure("internal_error", "Core 内部错误");
        }
    }

    // ------------------------------------------------------------------ journal.list

    private CoreRequestOutcome HandleJournalList(JsonObject p)
    {
        string? dbStatus = null;
        if (p["status"] is { } stNode)
        {
            if (!TryGetString(stNode, out var statusStr))
            {
                return CoreRequestOutcome.Failure("invalid_params", "status 必须是字符串");
            }

            dbStatus = statusStr switch
            {
                "running" => "running",
                "completed" => "completed",
                "interrupted" => "interrupted",
                "yielded" => "paused_game",
                "failed" => "aborted",
                _ => null,
            };
            if (dbStatus == null)
            {
                return CoreRequestOutcome.Failure("invalid_params", "不支持的 status 值");
            }
        }

        var limit = 20;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 100)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–100 的整数");
            }

            limit = l;
        }

        string? before = null;
        if (p["before"] is { } bNode)
        {
            if (!TryGetString(bNode, out var bStr) || string.IsNullOrWhiteSpace(bStr))
            {
                return CoreRequestOutcome.Failure("invalid_params", "before 必须是非空字符串");
            }

            before = bStr;
        }

        var (rows, hasMore) = _cycles.ListForJournal(dbStatus, limit, before);
        var arr = new JsonArray();
        foreach (var row in rows)
        {
            arr.Add(BuildCycleJson(row));
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["cycles"] = arr,
            ["has_more"] = hasMore,
        });
    }

    private JsonObject BuildCycleJson(CycleJournalRow row)
    {
        var steps = new JsonArray();
        foreach (var (step, at, detail) in _cycles.StepsWithTime(row.CycleId))
        {
            var stepObj = new JsonObject
            {
                ["at"] = at,
                ["phase"] = MapPhase(step),
                ["summary"] = detail ?? step,
            };
            if (string.Equals(step, "REASONING", StringComparison.OrdinalIgnoreCase))
            {
                stepObj["step_kind"] = "reasoning";
            }
            else if (string.Equals(step, "THOUGHT", StringComparison.OrdinalIgnoreCase))
            {
                stepObj["step_kind"] = "thought";
            }
            else if (string.Equals(step, "TOOL", StringComparison.OrdinalIgnoreCase) && detail != null)
            {
                stepObj["step_kind"] = "tool";
                if (TryParseToolCall(detail) is { } tc)
                {
                    stepObj["tool_call"] = tc;
                }
            }

            steps.Add(stepObj);
        }

        JsonObject? alarmObj = null;
        if (_cycles.AlarmSetByCycle(row.CycleId) is { } alarm)
        {
            alarmObj = new JsonObject
            {
                ["at"] = alarm.At,
                ["set_at"] = alarm.SetAt,
                ["reason"] = alarm.Reason,
                ["cycle_id"] = alarm.CycleId ?? row.CycleId,
            };
        }

        var cost = Math.Round(_cycles.CostForCycle(row.CycleId), 6);
        return new JsonObject
        {
            ["cycle_id"] = row.CycleId,
            ["wake_source"] = MapWakeSource(row.Source),
            ["wake_detail"] = row.WakeDetail,
            ["started_at"] = row.StartedAt,
            ["ended_at"] = row.EndedAt,
            ["status"] = MapCycleStatus(row.Status),
            ["steps"] = steps,
            ["alarm_set"] = alarmObj,
            ["cost_cny"] = cost,
            ["tool_calls"] = row.ToolCalls,
        };
    }

    private static string MapWakeSource(string dbSource) => dbSource switch
    {
        "Alarm" => "alarm",
        "UserCommand" => "user_command",
        "Boot" => "boot",
        "Resume" => "resume",
        _ => "alarm",
    };

    private static string MapCycleStatus(string dbStatus) => dbStatus switch
    {
        "running" => "running",
        "completed" => "completed",
        "interrupted" => "interrupted",
        "paused_game" => "yielded",
        "aborted" => "failed",
        _ => "failed",
    };

    internal static string MapPhase(string step)
    {
        var normalized = step.Trim();
        if (normalized.Length > 0 && !char.IsAsciiDigit(normalized[0]) && normalized[0] != '-'
            && Enum.TryParse<CycleState>(normalized, ignoreCase: true, out var state)
            && Enum.IsDefined(state))
        {
            return CycleStore.ToPhase(state);
        }

        return normalized.ToUpperInvariant() switch
        {
            "DECISION" or "THOUGHT" or "REASONING" => "decide",
            "TOOL" or "LIMIT" or "YIELD" or "RESUME" or "SET_ALARM_TOOL" or "TOOL_DENIED" or "LLM_FALLBACK" => "act",
            "SET_ALARM" or "ALARM_FALLBACK" => "set_alarm",
            _ => "sleep",
        };
    }

    private static JsonObject? TryParseToolCall(string detail)
    {
        var m = ToolLogRx.Match(detail);
        if (!m.Success)
        {
            return null;
        }

        var tool = m.Groups["tool"].Value;
        var ok = string.Equals(m.Groups["ok"].Value, "True", StringComparison.OrdinalIgnoreCase);
        var argsSummary = m.Groups["args"].Success ? m.Groups["args"].Value.Trim() : string.Empty;
        var rest = m.Groups["rest"].Success ? m.Groups["rest"].Value.Trim() : string.Empty;
        var resultCode = ok ? "ok" : "error";
        string? cardId = null;

        if (rest.StartsWith('{'))
        {
            try
            {
                if (JsonNode.Parse(rest) is JsonObject parsed)
                {
                    if (parsed["code"] is JsonValue cv && cv.TryGetValue<string>(out var codeStr) && !string.IsNullOrWhiteSpace(codeStr))
                    {
                        resultCode = codeStr;
                    }

                    if (parsed["card_id"] is JsonValue cidv && cidv.TryGetValue<string>(out var cidStr) && !string.IsNullOrWhiteSpace(cidStr))
                    {
                        cardId = cidStr;
                    }
                }
            }
            catch (JsonException)
            {
            }
        }

        var tc = new JsonObject
        {
            ["tool"] = tool,
            ["args_summary"] = argsSummary,
            ["ok"] = ok,
            ["result_code"] = resultCode,
        };
        if (!string.IsNullOrEmpty(rest))
        {
            tc["result_summary"] = rest;
        }

        if (cardId != null)
        {
            tc["card_id"] = cardId;
        }

        return tc;
    }

    // ------------------------------------------------------------------ spend.*

    public JsonObject BuildSpendStatus()
    {
        var snap = _budget.GetSnapshot();
        var capped = new JsonArray();
        foreach (var b in snap.BreachedThresholds)
        {
            var mapped = b switch
            {
                "daily_limit" => "daily",
                "monthly_limit" => "monthly",
                "hourly_spike" => "hourly",
                _ => null,
            };
            if (mapped != null)
            {
                capped.Add(mapped);
            }
        }

        JsonObject? ovObj = null;
        if (snap.ActiveOverride is { } ov)
        {
            ovObj = new JsonObject
            {
                ["reason"] = ov.Reason,
                ["granted_at"] = ov.GrantedAtUtc.ToString("O"),
                ["expires_at"] = ov.ExpiresAtUtc?.ToString("O"),
                ["extra_cny"] = ov.ExtraCny,
            };
        }

        return new JsonObject
        {
            ["limits"] = new JsonObject
            {
                ["daily"] = new JsonObject { ["enabled"] = snap.Config.DailyEnabled, ["limit_cny"] = snap.Config.DailyLimitCny },
                ["monthly"] = new JsonObject { ["enabled"] = snap.Config.MonthlyEnabled, ["limit_cny"] = snap.Config.MonthlyLimitCny },
                ["hourly"] = new JsonObject { ["enabled"] = snap.Config.HourlySpikeEnabled, ["limit_cny"] = snap.Config.HourlySpikeLimitCny },
            },
            ["used"] = new JsonObject
            {
                ["today_cny"] = Math.Round(snap.DailySpentCny, 4),
                ["month_cny"] = Math.Round(snap.MonthlySpentCny, 4),
                ["last_hour_cny"] = Math.Round(snap.HourlySpentCny, 4),
            },
            ["guard_review_month_cny"] = Math.Round(snap.GuardReviewCostCny, 4),
            ["capped"] = capped,
            ["autonomous_paused"] = snap.AutonomousPaused,
            ["override"] = ovObj,
        };
    }

    private CoreRequestOutcome HandleSpendSetLimits(JsonObject p)
    {
        if (p["limits"] is not JsonObject limObj)
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 limits 对象");
        }

        if (!TryReadThreshold(limObj["daily"], out var dailyEnabled, out var dailyLimit)
            || !TryReadThreshold(limObj["monthly"], out var monthlyEnabled, out var monthlyLimit)
            || !TryReadThreshold(limObj["hourly"], out var hourlyEnabled, out var hourlyLimit))
        {
            return CoreRequestOutcome.Failure("invalid_params", "花费阈值格式不正确");
        }

        var nextBudget = new BudgetConfig
        {
            DailyEnabled = dailyEnabled,
            DailyLimitCny = dailyLimit,
            MonthlyEnabled = monthlyEnabled,
            MonthlyLimitCny = monthlyLimit,
            HourlySpikeEnabled = hourlyEnabled,
            HourlySpikeLimitCny = hourlyLimit,
        };

        var updated = _llm.CurrentConfig with { Budget = nextBudget };
        _llm.UpdateConfig(updated, persist: true);
        return CoreRequestOutcome.Success(BuildSpendStatus());
    }

    private CoreRequestOutcome HandleSpendGrantOverride(JsonObject p)
    {
        if (!TryGetString(p["reason"], out var reason) || string.IsNullOrWhiteSpace(reason) || reason.Length > 500)
        {
            return CoreRequestOutcome.Failure("invalid_params", "临时放行必须填写理由");
        }

        TimeSpan? duration = null;
        if (p["hours"] is { } hNode)
        {
            if (!TryGetDecimal(hNode, out var h) || h <= 0m || h > 720m)
            {
                return CoreRequestOutcome.Failure("invalid_params", "hours 必须是大于 0 且不超过 720 的数字");
            }

            duration = TimeSpan.FromHours((double)h);
        }

        decimal? extraCny = null;
        if (p["extra_cny"] is { } eNode)
        {
            if (!TryGetDecimal(eNode, out var e) || e <= 0m || e > 100_000m)
            {
                return CoreRequestOutcome.Failure("invalid_params", "extra_cny 必须是大于 0 且不超过 100000 的数字");
            }

            extraCny = e;
        }

        if (duration == null && extraCny == null)
        {
            return CoreRequestOutcome.Failure("invalid_params", "hours 和 extra_cny 至少给一个");
        }

        _budget.GrantTemporaryOverride(reason.Trim(), duration, extraCny);
        return CoreRequestOutcome.Success(BuildSpendStatus());
    }

    private CoreRequestOutcome HandleSpendRevokeOverride()
    {
        _budget.RevokeTemporaryOverride();
        return CoreRequestOutcome.Success(BuildSpendStatus());
    }

    // ------------------------------------------------------------------ models.get / models.set

    public JsonObject BuildModelSettings()
    {
        var cfg = _llm.CurrentConfig;
        var triageEp = FindTierEndpoint(cfg, ModelTier.Triage);
        var mainEp = FindTierEndpoint(cfg, ModelTier.Main);
        var deepEp = FindTierEndpoint(cfg, ModelTier.Deep);

        // 兼容仅有单个端点但未写明 *EndpointId 的历史配置：展示在 main 档
        if (triageEp == null && mainEp == null && deepEp == null && cfg.Endpoints.Count == 1)
        {
            mainEp = cfg.Endpoints[0];
        }

        return new JsonObject
        {
            ["tiers"] = new JsonObject
            {
                ["triage"] = triageEp != null ? BuildTierConfigJson(triageEp) : null,
                ["main"] = mainEp != null ? BuildTierConfigJson(mainEp) : null,
                ["deep"] = deepEp != null ? BuildTierConfigJson(deepEp) : null,
            },

        };
    }

    private CoreRequestOutcome HandleModelsSet(JsonObject p)
    {
        if (!TryGetString(p["tier"], out var tierStr))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 tier");
        }

        var tier = tierStr switch
        {
            "triage" => (ModelTier?)ModelTier.Triage,
            "main" => ModelTier.Main,
            "deep" => ModelTier.Deep,
            _ => null,
        };
        if (tier is not { } targetTier)
        {
            return CoreRequestOutcome.Failure("invalid_params", "不支持的 tier");
        }

        if (!p.ContainsKey("config"))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 config");
        }

        var cfg = _llm.CurrentConfig;
        var configNode = p["config"];

        if (configNode is null)
        {
            var cleared = ClearTier(cfg, targetTier);
            _llm.UpdateConfig(cleared, persist: true);
            return CoreRequestOutcome.Success(BuildModelSettings());
        }

        if (configNode is not JsonObject inputObj)
        {
            return CoreRequestOutcome.Failure("invalid_params", "config 必须是对象或 null");
        }

        if (!TryGetString(inputObj["protocol"], out var protoStr))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 protocol");
        }

        var protocol = protoStr switch
        {
            "openai_compatible" => (LlmProtocol?)LlmProtocol.OpenAiCompatible,
            "anthropic" => LlmProtocol.Anthropic,
            _ => null,
        };
        if (protocol is not { } parsedProto)
        {
            return CoreRequestOutcome.Failure("invalid_params", "不支持的 protocol");
        }

        if (!TryGetString(inputObj["base_url"], out var baseUrl) || !IsAllowedModelBaseUrl(baseUrl))
        {
            return CoreRequestOutcome.Failure("invalid_params", "base_url 只允许 https://，或本机回环地址（127.0.0.1、::1、localhost）的 http://");
        }

        if (!TryGetString(inputObj["model"], out var modelName) || string.IsNullOrWhiteSpace(modelName))
        {
            return CoreRequestOutcome.Failure("invalid_params", "model 不能为空");
        }

        if (inputObj["price"] is not JsonObject priceObj
            || !TryGetDecimal(priceObj["input_per_mtok_cny"], out var inPrice) || inPrice < 0m || inPrice > 100_000m
            || !TryGetDecimal(priceObj["output_per_mtok_cny"], out var outPrice) || outPrice < 0m || outPrice > 100_000m)
        {
            return CoreRequestOutcome.Failure("invalid_params", "price 格式不正确");
        }

        decimal? cachedInPrice = null;
        if (priceObj["cached_input_per_mtok_cny"] is { } cachedNode)
        {
            if (!TryGetDecimal(cachedNode, out var cp) || cp < 0m || cp > 100_000m)
            {
                return CoreRequestOutcome.Failure("invalid_params", "cached_input_per_mtok_cny 必须是 0–100000 的数字");
            }

            cachedInPrice = cp;
        }

        decimal? reasoningOutPrice = null;
        if (priceObj["reasoning_output_per_mtok_cny"] is { } reasonNode)
        {
            if (!TryGetDecimal(reasonNode, out var rp) || rp < 0m || rp > 100_000m)
            {
                return CoreRequestOutcome.Failure("invalid_params", "reasoning_output_per_mtok_cny 必须是 0–100000 的数字");
            }

            reasoningOutPrice = rp;
        }

        var thinkingEffort = "default";
        if (inputObj["thinking_effort"] is { } teNode)
        {
            if (!TryGetString(teNode, out var teStr)
                || teStr is not ("default" or "none" or "low" or "medium" or "high"))
            {
                return CoreRequestOutcome.Failure("invalid_params", "thinking_effort 必须是 default / none / low / medium / high");
            }

            thinkingEffort = teStr;
        }

        TimeOfDayDiscountConfig? todDiscount = null;
        if (inputObj["time_of_day_discount"] is { } todNode)
        {
            if (todNode is not JsonObject todObj)
            {
                return CoreRequestOutcome.Failure("invalid_params", "time_of_day_discount 必须是对象或 null");
            }

            if (todObj["enabled"] is not JsonValue enVal || !enVal.TryGetValue<bool>(out var todEnabled))
            {
                return CoreRequestOutcome.Failure("invalid_params", "time_of_day_discount.enabled 必须是布尔值");
            }

            var startStr = "00:30";
            if (todObj["off_peak_start_bjt"] is { } stNode)
            {
                if (!TryGetString(stNode, out var s) || !TimeOfDayDiscountConfig.TryParseHhMm(s, out _))
                {
                    return CoreRequestOutcome.Failure("invalid_params", "off_peak_start_bjt 必须是 HH:mm 格式");
                }

                startStr = s.Trim();
            }

            var endStr = "08:30";
            if (todObj["off_peak_end_bjt"] is { } endNode)
            {
                if (!TryGetString(endNode, out var e) || !TimeOfDayDiscountConfig.TryParseHhMm(e, out _))
                {
                    return CoreRequestOutcome.Failure("invalid_params", "off_peak_end_bjt 必须是 HH:mm 格式");
                }

                endStr = e.Trim();
            }

            var offPeakMult = 0.5m;
            if (todObj["off_peak_multiplier"] is { } offNode)
            {
                if (!TryGetDecimal(offNode, out var om) || om < 0.01m || om > 2.0m)
                {
                    return CoreRequestOutcome.Failure("invalid_params", "off_peak_multiplier 必须是 0.01–2.0 的数字");
                }

                offPeakMult = om;
            }

            var peakMult = 1.0m;
            if (todObj["peak_multiplier"] is { } peakNode)
            {
                if (!TryGetDecimal(peakNode, out var pm) || pm < 0.01m || pm > 2.0m)
                {
                    return CoreRequestOutcome.Failure("invalid_params", "peak_multiplier 必须是 0.01–2.0 的数字");
                }

                peakMult = pm;
            }

            todDiscount = new TimeOfDayDiscountConfig
            {
                Enabled = todEnabled,
                OffPeakStartBjt = startStr,
                OffPeakEndBjt = endStr,
                OffPeakMultiplier = offPeakMult,
                PeakMultiplier = peakMult,
            };
        }

        if (inputObj["use_system_proxy"] is not JsonValue proxyVal || !proxyVal.TryGetValue<bool>(out var useProxy))
        {
            return CoreRequestOutcome.Failure("invalid_params", "use_system_proxy 必须是布尔值");
        }

        if (inputObj["key"] is not JsonObject keyObj || !TryGetString(keyObj["action"], out var keyAction))
        {
            return CoreRequestOutcome.Failure("invalid_params", "key.action 必填");
        }

        var prev = FindTierEndpoint(cfg, targetTier);
        var endpointId = prev?.Id ?? DefaultEndpointId(targetTier);
        var ep = new ModelEndpointConfig
        {
            Id = endpointId,
            Protocol = parsedProto,
            BaseUrl = baseUrl.Trim(),
            ModelName = modelName.Trim(),
            EncryptedApiKey = prev?.EncryptedApiKey,
            ApiKeyEnvVar = prev?.ApiKeyEnvVar,
            InputPricePerMillionCny = inPrice,
            OutputPricePerMillionCny = outPrice,
            CachedInputPricePerMillionCny = cachedInPrice,
            ReasoningPricePerMillionCny = reasoningOutPrice,
            TimeOfDayDiscount = todDiscount,
            ThinkingEffort = thinkingEffort,
            UseSystemProxy = useProxy,
            StructuredOutput = prev?.StructuredOutput ?? StructuredOutputMode.JsonSchema,
            MaxOutputTokens = prev?.MaxOutputTokens ?? 2048,
            TimeoutSeconds = prev?.TimeoutSeconds ?? 60,
            MaxRetries = prev?.MaxRetries ?? 0,
        };

        switch (keyAction)
        {
            case "keep":
                break;
            case "clear":
                ep = ep with { EncryptedApiKey = null, ApiKeyEnvVar = null };
                break;
            case "set":
                if (!TryGetString(keyObj["value"], out var plainKey) || string.IsNullOrWhiteSpace(plainKey))
                {
                    return CoreRequestOutcome.Failure("invalid_params", "Key 不能为空");
                }

                // 立刻用 DPAPI 加密，明文绝不落盘、绝不写日志
                ep = _configStore.WithProtectedKey(ep, plainKey);
                break;
            case "env":
                if (!TryGetString(keyObj["env_var"], out var envVar) || !EnvVarRx.IsMatch(envVar))
                {
                    return CoreRequestOutcome.Failure("invalid_params", "环境变量名格式不正确");
                }

                // 只保存变量名，绝不读取其值
                ep = ep with { EncryptedApiKey = null, ApiKeyEnvVar = envVar };
                break;
            default:
                return CoreRequestOutcome.Failure("invalid_params", "不支持的 key.action");
        }

        var nextCfg = UpsertTier(cfg, targetTier, ep);
        _llm.UpdateConfig(nextCfg, persist: true);
        return CoreRequestOutcome.Success(BuildModelSettings());
    }

    private static ModelEndpointConfig? FindTierEndpoint(LlmRouterConfig cfg, ModelTier tier)
    {
        var id = tier switch
        {
            ModelTier.Triage => cfg.TriageEndpointId,
            ModelTier.Main => cfg.MainEndpointId,
            ModelTier.Deep => cfg.DeepEndpointId,
            _ => null,
        };
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        return cfg.Endpoints.FirstOrDefault(e => string.Equals(e.Id, id, StringComparison.Ordinal));
    }

    private static string DefaultEndpointId(ModelTier tier) => tier switch
    {
        ModelTier.Triage => "tier_triage",
        ModelTier.Main => "tier_main",
        ModelTier.Deep => "tier_deep",
        _ => "tier_main",
    };

    private static LlmRouterConfig UpsertTier(LlmRouterConfig cfg, ModelTier tier, ModelEndpointConfig ep)
    {
        var list = cfg.Endpoints.Where(e => !string.Equals(e.Id, ep.Id, StringComparison.Ordinal)).ToList();
        list.Add(ep);
        var updated = tier switch
        {
            ModelTier.Triage => cfg with { Endpoints = list, TriageEndpointId = ep.Id },
            ModelTier.Main => cfg with { Endpoints = list, MainEndpointId = ep.Id },
            ModelTier.Deep => cfg with { Endpoints = list, DeepEndpointId = ep.Id },
            _ => cfg with { Endpoints = list, MainEndpointId = ep.Id },
        };
        return PruneUnreferencedEndpoints(updated);
    }

    private static LlmRouterConfig ClearTier(LlmRouterConfig cfg, ModelTier tier)
    {
        var updated = tier switch
        {
            ModelTier.Triage => cfg with { TriageEndpointId = null },
            ModelTier.Main => cfg with { MainEndpointId = null },
            ModelTier.Deep => cfg with { DeepEndpointId = null },
            _ => cfg with { MainEndpointId = null },
        };
        return PruneUnreferencedEndpoints(updated);
    }

    private static LlmRouterConfig PruneUnreferencedEndpoints(LlmRouterConfig cfg)
    {
        var referenced = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(cfg.TriageEndpointId))
        {
            referenced.Add(cfg.TriageEndpointId);
        }

        if (!string.IsNullOrWhiteSpace(cfg.MainEndpointId))
        {
            referenced.Add(cfg.MainEndpointId);
        }

        if (!string.IsNullOrWhiteSpace(cfg.DeepEndpointId))
        {
            referenced.Add(cfg.DeepEndpointId);
        }

        var kept = cfg.Endpoints.Where(e => referenced.Contains(e.Id)).ToList();
        return cfg with { Endpoints = kept };
    }

    private static JsonObject BuildTierConfigJson(ModelEndpointConfig ep)
    {
        var keyStatus = !string.IsNullOrWhiteSpace(ep.EncryptedApiKey) ? "stored"
            : !string.IsNullOrWhiteSpace(ep.ApiKeyEnvVar) ? "env"
            : "none";
        return new JsonObject
        {
            ["protocol"] = ep.Protocol == LlmProtocol.Anthropic ? "anthropic" : "openai_compatible",
            ["base_url"] = ep.BaseUrl,
            ["model"] = ep.ModelName,
            ["key_status"] = keyStatus,
            ["key_env_var"] = keyStatus == "env" ? ep.ApiKeyEnvVar : null,
            ["price"] = new JsonObject
            {
                ["input_per_mtok_cny"] = ep.InputPricePerMillionCny,
                ["output_per_mtok_cny"] = ep.OutputPricePerMillionCny,
                ["cached_input_per_mtok_cny"] = ep.CachedInputPricePerMillionCny,
                ["reasoning_output_per_mtok_cny"] = ep.ReasoningPricePerMillionCny,
            },
            ["use_system_proxy"] = ep.UseSystemProxy,
            ["thinking_effort"] = string.IsNullOrWhiteSpace(ep.ThinkingEffort) ? "default" : ep.ThinkingEffort,
            ["time_of_day_discount"] = ep.TimeOfDayDiscount is { } tod
                ? new JsonObject
                {
                    ["enabled"] = tod.Enabled,
                    ["off_peak_start_bjt"] = tod.OffPeakStartBjt,
                    ["off_peak_end_bjt"] = tod.OffPeakEndBjt,
                    ["off_peak_multiplier"] = tod.OffPeakMultiplier,
                    ["peak_multiplier"] = tod.PeakMultiplier,
                }
                : null,
        };
    }

    private CoreRequestOutcome HandleModelsFetch(JsonObject p)
    {
        if (!TryGetString(p["protocol"], out var protoStr) || protoStr is not ("openai_compatible" or "anthropic"))
        {
            return CoreRequestOutcome.Failure("invalid_params", "protocol 必须是 openai_compatible 或 anthropic");
        }

        if (!TryGetString(p["base_url"], out var baseUrl) || !IsAllowedModelBaseUrl(baseUrl))
        {
            return CoreRequestOutcome.Failure("invalid_params", "base_url 只允许 https://，或本机回环地址的 http://");
        }

        var useProxy = p["use_system_proxy"] is JsonValue pv && pv.TryGetValue<bool>(out var up) && up;
        string? apiKey = null;
        if (p["api_key"] is { } keyNode && TryGetString(keyNode, out var k) && !string.IsNullOrWhiteSpace(k))
        {
            apiKey = k.Trim();
        }
        else if (p["tier"] is { } tierNode && TryGetString(tierNode, out var tierStr))
        {
            var tier = tierStr switch
            {
                "triage" => (ModelTier?)ModelTier.Triage,
                "main" => ModelTier.Main,
                "deep" => ModelTier.Deep,
                _ => null,
            };
            if (tier is { } t)
            {
                var ep = FindTierEndpoint(_llm.CurrentConfig, t);
                if (ep != null)
                {
                    apiKey = _configStore.ResolveApiKey(ep);
                }
            }
        }

        var trimmedBase = baseUrl.Trim().TrimEnd('/');
        var url = protoStr == "anthropic"
            ? (trimmedBase.EndsWith("/v1", StringComparison.OrdinalIgnoreCase) ? $"{trimmedBase}/models" : $"{trimmedBase}/v1/models")
            : $"{trimmedBase}/models";

        try
        {
            using var handler = _httpHandlerFactory?.Invoke(useProxy)
                ?? new SocketsHttpHandler { UseProxy = useProxy, AllowAutoRedirect = false };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            if (!string.IsNullOrWhiteSpace(apiKey))
            {
                if (protoStr == "anthropic")
                {
                    req.Headers.TryAddWithoutValidation("x-api-key", apiKey);
                    req.Headers.TryAddWithoutValidation("anthropic-version", "2023-06-01");
                }
                else if (LlmClientFactory.NeedsVertexExpressKeyHeader(trimmedBase, apiKey))
                {
                    req.Headers.TryAddWithoutValidation("x-goog-api-key", apiKey);
                }
                else
                {
                    req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + apiKey);
                }
            }

            using var resp = http.Send(req);
            var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (!resp.IsSuccessStatusCode)
            {
                return CoreRequestOutcome.Success(new JsonObject
                {
                    ["ok"] = false,
                    ["models"] = new JsonArray(),
                    ["pricing"] = new JsonObject(),
                    ["error"] = $"HTTP {(int)resp.StatusCode}",
                });
            }

            var models = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var pricingMap = new Dictionary<string, ModelPricingSuggestion>(StringComparer.OrdinalIgnoreCase);
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("data", out var dataArr)
                && dataArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in dataArr.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Object
                        && item.TryGetProperty("id", out var idEl)
                        && idEl.ValueKind == JsonValueKind.String
                        && idEl.GetString() is { Length: > 0 } id)
                    {
                        models.Add(id);
                        if (ModelPricingCatalog.ResolveForModelItem(item, id) is { } suggestion)
                        {
                            pricingMap[id] = suggestion;
                        }
                    }
                }
            }

            var outArr = new JsonArray();
            var pricingObj = new JsonObject();
            foreach (var m in models.Take(200))
            {
                outArr.Add(m);
                if (pricingMap.TryGetValue(m, out var suggestion))
                {
                    pricingObj[m] = suggestion.ToJson();
                }
            }

            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = true,
                ["models"] = outArr,
                ["pricing"] = pricingObj,
                ["error"] = null,
            });
        }
        catch (Exception ex)
        {
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = false,
                ["models"] = new JsonArray(),
                ["pricing"] = new JsonObject(),
                ["error"] = ex.GetType().Name,
            });
        }
    }

    private CoreRequestOutcome HandleModelsBalance(JsonObject p)
    {
        ModelEndpointConfig? tierEndpoint = null;
        if (p["tier"] is { } tierNode && TryGetString(tierNode, out var tierStr))
        {
            var tier = tierStr switch
            {
                "triage" => (ModelTier?)ModelTier.Triage,
                "main" => ModelTier.Main,
                "deep" => ModelTier.Deep,
                _ => null,
            };
            if (tier is not { } parsedTier)
            {
                return CoreRequestOutcome.Failure("invalid_params", "tier 必须是 triage、main 或 deep");
            }

            tierEndpoint = FindTierEndpoint(_llm.CurrentConfig, parsedTier);
        }

        string protoStr;
        string baseUrl;
        bool useProxy;

        if (p["base_url"] is { } urlNode)
        {
            if (!TryGetString(urlNode, out var rawUrl) || !IsAllowedModelBaseUrl(rawUrl))
            {
                return CoreRequestOutcome.Failure("invalid_params", "base_url 只允许 https://，或本机回环地址的 http://");
            }

            if (!TryGetString(p["protocol"], out var rawProto) || rawProto is not ("openai_compatible" or "anthropic"))
            {
                return CoreRequestOutcome.Failure("invalid_params", "protocol 必须是 openai_compatible 或 anthropic");
            }

            protoStr = rawProto;
            baseUrl = rawUrl.Trim();
            useProxy = p["use_system_proxy"] is JsonValue pv && pv.TryGetValue<bool>(out var up) && up;
        }
        else if (tierEndpoint != null)
        {
            if (!IsAllowedModelBaseUrl(tierEndpoint.BaseUrl))
            {
                return CoreRequestOutcome.Failure("invalid_params", "已保存端点的 base_url 不符合安全规则");
            }

            protoStr = tierEndpoint.Protocol == LlmProtocol.Anthropic ? "anthropic" : "openai_compatible";
            baseUrl = tierEndpoint.BaseUrl.Trim();
            useProxy = p["use_system_proxy"] is JsonValue pv && pv.TryGetValue<bool>(out var up)
                ? up
                : tierEndpoint.UseSystemProxy;
        }
        else
        {
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = false,
                ["supported"] = false,
                ["message"] = "尚未配置模型接口，无法查询余额",
            });
        }

        string? apiKey = null;
        if (p["api_key"] is { } keyNode && TryGetString(keyNode, out var k) && !string.IsNullOrWhiteSpace(k))
        {
            apiKey = k.Trim();
        }
        else if (tierEndpoint != null)
        {
            apiKey = _configStore.ResolveApiKey(tierEndpoint);
        }

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = false,
                ["supported"] = false,
                ["message"] = "未配置可用 Key，无法查询余额",
            });
        }

        var trimmedBase = baseUrl.TrimEnd('/');
        var baseNoV1 = trimmedBase.EndsWith("/v1", StringComparison.OrdinalIgnoreCase)
            ? trimmedBase[..^3].TrimEnd('/')
            : trimmedBase;

        var probes = new List<(string Provider, string Url)>();
        if (ModelPricingCatalog.IsDeepSeekOfficialBaseUrl(trimmedBase))
        {
            probes.Add(("deepseek", $"{baseNoV1}/user/balance"));
        }
        else if (protoStr == "anthropic")
        {
            probes.Add(("deepseek", $"{baseNoV1}/user/balance"));
        }
        else
        {
            probes.Add(("deepseek", $"{baseNoV1}/user/balance"));
            probes.Add(("openrouter", $"{trimmedBase}/credits"));
            probes.Add(("billing_credits", $"{trimmedBase}/dashboard/billing/credit_grants"));
        }

        try
        {
            using var handler = _httpHandlerFactory?.Invoke(useProxy)
                ?? new SocketsHttpHandler { UseProxy = useProxy, AllowAutoRedirect = false };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };

            foreach (var (provider, probeUrl) in probes)
            {
                if (!IsAllowedModelBaseUrl(probeUrl))
                {
                    continue;
                }

                using var req = new HttpRequestMessage(HttpMethod.Get, probeUrl);
                if (protoStr == "anthropic")
                {
                    req.Headers.TryAddWithoutValidation("x-api-key", apiKey);
                    req.Headers.TryAddWithoutValidation("anthropic-version", "2023-06-01");
                }
                else
                {
                    req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + apiKey);
                }

                HttpResponseMessage resp;
                try
                {
                    resp = http.Send(req);
                }
                catch
                {
                    continue;
                }

                using (resp)
                {
                    var code = (int)resp.StatusCode;
                    if (code is 401 or 403)
                    {
                        return CoreRequestOutcome.Success(new JsonObject
                        {
                            ["ok"] = false,
                            ["supported"] = true,
                            ["message"] = $"鉴权失败（HTTP {code}），请检查 Key 权限",
                        });
                    }

                    if (!resp.IsSuccessStatusCode)
                    {
                        continue;
                    }

                    var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                    if (TryParseGatewayBalance(body, provider, _clock.GetUtcNow(), out var parsed))
                    {
                        return CoreRequestOutcome.Success(parsed);
                    }
                }
            }

            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = false,
                ["supported"] = false,
                ["message"] = "该网关未提供余额接口",
            });
        }
        catch (Exception)
        {
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = false,
                ["supported"] = false,
                ["message"] = "该网关未提供余额接口或连接超时",
            });
        }
    }

    private static bool TryParseGatewayBalance(string body, string defaultProvider, DateTimeOffset checkedAtUtc, out JsonObject result)
    {
        result = new JsonObject();
        if (string.IsNullOrWhiteSpace(body))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            // 1) DeepSeek 官方格式: { is_available, balance_infos: [{ currency, total_balance, granted_balance, topped_up_balance }] }
            if (root.TryGetProperty("balance_infos", out var infos) && infos.ValueKind == JsonValueKind.Array)
            {
                JsonElement? selected = null;
                foreach (var item in infos.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    selected ??= item;
                    if (item.TryGetProperty("currency", out var currEl)
                        && currEl.ValueKind == JsonValueKind.String
                        && string.Equals(currEl.GetString(), "CNY", StringComparison.OrdinalIgnoreCase))
                    {
                        selected = item;
                        break;
                    }
                }

                if (selected is { } info && TryReadFlexibleDecimal(info, "total_balance", out var total))
                {
                    var currency = info.TryGetProperty("currency", out var cEl) && cEl.ValueKind == JsonValueKind.String
                        ? cEl.GetString()!.Trim().ToUpperInvariant()
                        : "CNY";
                    var rate = currency is "CNY" or "RMB" ? 1m : ModelPricingCatalog.DefaultUsdToCnyRate;
                    decimal? granted = TryReadFlexibleDecimal(info, "granted_balance", out var g) ? Math.Round(g, 4) : null;
                    decimal? toppedUp = TryReadFlexibleDecimal(info, "topped_up_balance", out var t) ? Math.Round(t, 4) : null;
                    var isAvailable = !root.TryGetProperty("is_available", out var avEl)
                        || avEl.ValueKind != JsonValueKind.False;

                    result = new JsonObject
                    {
                        ["ok"] = true,
                        ["supported"] = true,
                        ["provider"] = "deepseek",
                        ["currency"] = currency,
                        ["balance"] = Math.Round(total, 4),
                        ["balance_cny"] = Math.Round(total * rate, 2, MidpointRounding.AwayFromZero),
                        ["granted_balance"] = granted,
                        ["topped_up_balance"] = toppedUp,
                        ["is_available"] = isAvailable,
                        ["checked_at"] = checkedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                        ["message"] = null,
                    };
                    return true;
                }
            }

            // 2) OpenRouter 格式: { data: { total_credits, total_usage } }
            if (root.TryGetProperty("data", out var dataObj)
                && dataObj.ValueKind == JsonValueKind.Object
                && TryReadFlexibleDecimal(dataObj, "total_credits", out var totalCredits)
                && TryReadFlexibleDecimal(dataObj, "total_usage", out var totalUsage))
            {
                var remainingUsd = Math.Max(0m, totalCredits - totalUsage);
                result = new JsonObject
                {
                    ["ok"] = true,
                    ["supported"] = true,
                    ["provider"] = "openrouter",
                    ["currency"] = "USD",
                    ["balance"] = Math.Round(remainingUsd, 4),
                    ["balance_cny"] = Math.Round(remainingUsd * ModelPricingCatalog.DefaultUsdToCnyRate, 2, MidpointRounding.AwayFromZero),
                    ["granted_balance"] = null,
                    ["topped_up_balance"] = null,
                    ["is_available"] = remainingUsd > 0m,
                    ["checked_at"] = checkedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                    ["message"] = null,
                };
                return true;
            }

            // 3) OpenAI / OneAPI / NewAPI credit_grants 格式: { total_available, total_granted?, total_used?, currency? }
            if (TryReadFlexibleDecimal(root, "total_available", out var available))
            {
                var currency = root.TryGetProperty("currency", out var cEl) && cEl.ValueKind == JsonValueKind.String
                    ? cEl.GetString()!.Trim().ToUpperInvariant()
                    : "USD";
                var rate = currency is "CNY" or "RMB" ? 1m : ModelPricingCatalog.DefaultUsdToCnyRate;
                result = new JsonObject
                {
                    ["ok"] = true,
                    ["supported"] = true,
                    ["provider"] = defaultProvider,
                    ["currency"] = currency,
                    ["balance"] = Math.Round(available, 4),
                    ["balance_cny"] = Math.Round(available * rate, 2, MidpointRounding.AwayFromZero),
                    ["granted_balance"] = TryReadFlexibleDecimal(root, "total_granted", out var tg) ? Math.Round(tg, 4) : null,
                    ["topped_up_balance"] = null,
                    ["is_available"] = available > 0m,
                    ["checked_at"] = checkedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                    ["message"] = null,
                };
                return true;
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryReadFlexibleDecimal(JsonElement obj, string propName, out decimal value)
    {
        value = 0m;
        if (!obj.TryGetProperty(propName, out var el))
        {
            return false;
        }

        if (el.ValueKind == JsonValueKind.Number)
        {
            if (el.TryGetDecimal(out var dec))
            {
                value = dec;
                return true;
            }

            if (el.TryGetDouble(out var dbl) && double.IsFinite(dbl) && Math.Abs(dbl) <= (double)decimal.MaxValue)
            {
                value = (decimal)dbl;
                return true;
            }
        }
        else if (el.ValueKind == JsonValueKind.String
            && decimal.TryParse(el.GetString()?.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
        {
            value = parsed;
            return true;
        }

        return false;
    }

    /// <summary>
    /// 校验模型接口 Base URL：只允许 <c>https://</c>，以及本机回环地址（<c>localhost</c>、<c>127.0.0.0/8</c>、<c>[::1]</c>）的 <c>http://</c>；
    /// 拒绝其他协议、userinfo、fragment、控制字符与空白字符。
    /// </summary>
    public static bool IsAllowedModelBaseUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 2048 || trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment)
            || string.IsNullOrEmpty(uri.Host)
            || uri.HostNameType == UriHostNameType.Unknown)
        {
            return false;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            var host = uri.DnsSafeHost;
            if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip);
        }

        return false;
    }

    // ------------------------------------------------------------------ skills.* (M6-2)

    private CoreRequestOutcome HandleSkillsList(JsonObject p)
    {
        if (_skills == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "技能系统未启用");
        }

        string? status = null;
        if (p["status"] is { } stNode)
        {
            if (!TryGetString(stNode, out var s) || !SkillStatus.IsValid(s))
            {
                return CoreRequestOutcome.Failure("invalid_params", "status 必须是 active、pending_approval 或 archived");
            }

            status = s;
        }

        string? name = null;
        if (p["name"] is { } nNode)
        {
            if (!TryGetString(nNode, out var n) || string.IsNullOrWhiteSpace(n))
            {
                return CoreRequestOutcome.Failure("invalid_params", "name 必须是非空字符串");
            }

            name = n.Trim();
        }

        var limit = 50;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–200 的整数");
            }

            limit = l;
        }

        var items = _skills.List(status, name, limit);
        var arr = new JsonArray();
        foreach (var item in items)
        {
            arr.Add(BuildSkillIndexJson(item));
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["skills"] = arr,
            ["count"] = items.Count,
        });
    }

    private CoreRequestOutcome HandleSkillsGet(JsonObject p)
    {
        if (_skills == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "技能系统未启用");
        }

        SkillRecord? skill = null;
        if (p["skill_id"] is { } idNode)
        {
            if (!TryGetString(idNode, out var id) || string.IsNullOrWhiteSpace(id))
            {
                return CoreRequestOutcome.Failure("invalid_params", "skill_id 必须是非空字符串");
            }

            skill = _skills.GetById(id);
        }
        else if (p["name"] is { } nameNode)
        {
            if (!TryGetString(nameNode, out var name) || string.IsNullOrWhiteSpace(name))
            {
                return CoreRequestOutcome.Failure("invalid_params", "name 必须是非空字符串");
            }

            skill = _skills.LoadActive(name);
        }
        else
        {
            return CoreRequestOutcome.Failure("invalid_params", "需要提供 skill_id 或 name");
        }

        if (skill == null)
        {
            return CoreRequestOutcome.Failure("not_found", "未找到指定技能");
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["skill"] = BuildSkillDetailJson(skill),
        });
    }

    private CoreRequestOutcome HandleSkillsApprove(JsonObject p)
    {
        if (_skills == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "技能系统未启用");
        }

        if (!TryGetString(p["skill_id"], out var skillId) || string.IsNullOrWhiteSpace(skillId))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 skill_id");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var r))
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是字符串");
            }

            reason = r;
        }

        var res = _skills.Approve(skillId, reason, actor: "user");
        return res.Ok && res.Skill != null
            ? CoreRequestOutcome.Success(new JsonObject { ["skill"] = BuildSkillDetailJson(res.Skill) })
            : CoreRequestOutcome.Failure(res.ErrorCode ?? "approve_failed", res.ErrorMessage);
    }

    private CoreRequestOutcome HandleSkillsReject(JsonObject p)
    {
        if (_skills == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "技能系统未启用");
        }

        if (!TryGetString(p["skill_id"], out var skillId) || string.IsNullOrWhiteSpace(skillId))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 skill_id");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var r))
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是字符串");
            }

            reason = r;
        }

        var res = _skills.Reject(skillId, reason, actor: "user");
        return res.Ok && res.Skill != null
            ? CoreRequestOutcome.Success(new JsonObject { ["skill"] = BuildSkillDetailJson(res.Skill) })
            : CoreRequestOutcome.Failure(res.ErrorCode ?? "reject_failed", res.ErrorMessage);
    }

    private CoreRequestOutcome HandleSkillsArchive(JsonObject p)
    {
        if (_skills == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "技能系统未启用");
        }

        if (!TryGetString(p["skill_id"], out var skillId) || string.IsNullOrWhiteSpace(skillId))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 skill_id");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var r))
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是字符串");
            }

            reason = r;
        }

        var res = _skills.Archive(skillId, reason, actor: "user");
        return res.Ok && res.Skill != null
            ? CoreRequestOutcome.Success(new JsonObject { ["skill"] = BuildSkillDetailJson(res.Skill) })
            : CoreRequestOutcome.Failure(res.ErrorCode ?? "archive_failed", res.ErrorMessage);
    }

    private CoreRequestOutcome HandleSkillsLedger(JsonObject p)
    {
        if (_skills == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "技能系统未启用");
        }

        string? skillId = null;
        if (p["skill_id"] is { } idNode)
        {
            if (!TryGetString(idNode, out var id) || string.IsNullOrWhiteSpace(id))
            {
                return CoreRequestOutcome.Failure("invalid_params", "skill_id 必须是非空字符串");
            }

            skillId = id.Trim();
        }

        string? name = null;
        if (p["name"] is { } nNode)
        {
            if (!TryGetString(nNode, out var n) || string.IsNullOrWhiteSpace(n))
            {
                return CoreRequestOutcome.Failure("invalid_params", "name 必须是非空字符串");
            }

            name = n.Trim();
        }

        var limit = 50;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–200 的整数");
            }

            limit = l;
        }

        var entries = _skills.ListLedger(skillId, name, limit);
        var arr = new JsonArray();
        foreach (var e in entries)
        {
            arr.Add(new JsonObject
            {
                ["seq"] = e.Seq,
                ["skill_id"] = e.SkillId,
                ["name"] = e.Name,
                ["version"] = e.Version,
                ["action"] = e.Action,
                ["actor"] = e.Actor,
                ["from_status"] = e.FromStatus,
                ["to_status"] = e.ToStatus,
                ["cycle_id"] = e.CycleId,
                ["tainted"] = e.Tainted,
                ["provenance"] = e.Provenance.ToString(),
                ["content_sha256"] = e.ContentSha256,
                ["reason"] = e.Reason,
                ["at"] = e.At.ToString("O"),
            });
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["entries"] = arr,
            ["count"] = entries.Count,
        });
    }

    private static JsonObject BuildSkillIndexJson(SkillIndexEntry s)
    {
        var tags = new JsonArray();
        foreach (var t in s.Tags)
        {
            tags.Add(t);
        }

        return new JsonObject
        {
            ["skill_id"] = s.SkillId,
            ["name"] = s.Name,
            ["version"] = s.Version,
            ["summary"] = s.Summary,
            ["status"] = s.Status,
            ["tags"] = tags,
            ["provenance"] = s.Provenance.ToString(),
            ["tainted"] = s.Tainted,
            ["source_cycle_id"] = s.SourceCycleId,
            ["created_at"] = s.CreatedAt.ToString("O"),
            ["updated_at"] = s.UpdatedAt.ToString("O"),
        };
    }

    private static JsonObject BuildSkillDetailJson(SkillRecord s)
    {
        var tags = new JsonArray();
        foreach (var t in s.Tags)
        {
            tags.Add(t);
        }

        var taintSources = new JsonArray();
        foreach (var ts in s.TaintSources)
        {
            taintSources.Add(ts);
        }

        return new JsonObject
        {
            ["skill_id"] = s.SkillId,
            ["name"] = s.Name,
            ["version"] = s.Version,
            ["summary"] = s.Summary,
            ["content"] = s.Content,
            ["content_sha256"] = s.ContentSha256,
            ["status"] = s.Status,
            ["tags"] = tags,
            ["provenance"] = s.Provenance.ToString(),
            ["tainted"] = s.Tainted,
            ["taint_sources"] = taintSources,
            ["source_cycle_id"] = s.SourceCycleId,
            ["reason"] = s.Reason,
            ["created_at"] = s.CreatedAt.ToString("O"),
            ["updated_at"] = s.UpdatedAt.ToString("O"),
            ["resolved_at"] = s.ResolvedAt?.ToString("O"),
            ["resolution_reason"] = s.ResolutionReason,
        };
    }

    // ------------------------------------------------------------------ deliverables.* (M6-2)

    private CoreRequestOutcome HandleDeliverablesList(JsonObject p)
    {
        if (_deliverables == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "成果交付系统未启用");
        }

        string? status = null;
        if (p["status"] is { } stNode)
        {
            if (!TryGetString(stNode, out var s) || !DeliverableStatus.IsValid(s))
            {
                return CoreRequestOutcome.Failure("invalid_params", "status 必须是 pending、delivered、rejected 或 invalidated");
            }

            status = s;
        }

        var limit = 50;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 100)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–100 的整数");
            }

            limit = l;
        }

        var cards = _deliverables.List(status, limit);
        var arr = new JsonArray();
        foreach (var c in cards)
        {
            arr.Add(BuildDeliverableJson(c));
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["deliverables"] = arr,
            ["count"] = cards.Count,
        });
    }

    private CoreRequestOutcome HandleDeliverablesGet(JsonObject p)
    {
        if (_deliverables == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "成果交付系统未启用");
        }

        if (!TryGetString(p["deliverable_id"], out var id) || string.IsNullOrWhiteSpace(id))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 deliverable_id");
        }

        var card = _deliverables.GetById(id);
        if (card == null)
        {
            return CoreRequestOutcome.Failure("not_found", "未找到指定成果卡片");
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["deliverable"] = BuildDeliverableJson(card),
        });
    }

    private CoreRequestOutcome HandleDeliverablesApprove(JsonObject p)
    {
        if (_deliverables == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "成果交付系统未启用");
        }

        if (!TryGetString(p["deliverable_id"], out var id) || string.IsNullOrWhiteSpace(id))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 deliverable_id");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var r))
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是字符串");
            }

            reason = r;
        }

        var res = _deliverables.Approve(id, reason, actor: "user");
        return res.Ok && res.Card != null
            ? CoreRequestOutcome.Success(new JsonObject { ["deliverable"] = BuildDeliverableJson(res.Card) })
            : CoreRequestOutcome.Failure(res.ErrorCode ?? "approve_failed", res.ErrorMessage);
    }

    private CoreRequestOutcome HandleDeliverablesReject(JsonObject p)
    {
        if (_deliverables == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "成果交付系统未启用");
        }

        if (!TryGetString(p["deliverable_id"], out var id) || string.IsNullOrWhiteSpace(id))
        {
            return CoreRequestOutcome.Failure("invalid_params", "缺少 deliverable_id");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var r))
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是字符串");
            }

            reason = r;
        }

        var res = _deliverables.Reject(id, reason, actor: "user");
        return res.Ok && res.Card != null
            ? CoreRequestOutcome.Success(new JsonObject { ["deliverable"] = BuildDeliverableJson(res.Card) })
            : CoreRequestOutcome.Failure(res.ErrorCode ?? "reject_failed", res.ErrorMessage);
    }

    private static JsonObject BuildDeliverableJson(DeliverableCard c)
    {
        var taintSources = new JsonArray();
        foreach (var ts in c.TaintSources)
        {
            taintSources.Add(ts);
        }

        var items = new JsonArray();
        foreach (var item in c.Items)
        {
            items.Add(new JsonObject
            {
                ["source_path"] = item.SourcePath,
                ["relative_path"] = item.RelativePath,
                ["sha256"] = item.Sha256,
                ["size_bytes"] = item.SizeBytes,
                ["delivered_path"] = item.DeliveredPath,
                ["delivered_sha256"] = item.DeliveredSha256,
            });
        }

        return new JsonObject
        {
            ["deliverable_id"] = c.DeliverableId,
            ["title"] = c.Title,
            ["summary"] = c.Summary,
            ["target_subdir"] = c.TargetSubdir,
            ["status"] = c.Status,
            ["source_cycle_id"] = c.SourceCycleId,
            ["tainted"] = c.Tainted,
            ["taint_sources"] = taintSources,
            ["taint_warning"] = c.TaintWarning,
            ["items"] = items,
            ["created_at"] = c.CreatedAt.ToString("O"),
            ["updated_at"] = c.UpdatedAt.ToString("O"),
            ["resolved_at"] = c.ResolvedAt?.ToString("O"),
            ["resolution_reason"] = c.ResolutionReason,
        };
    }

    // ------------------------------------------------------------------ memory.* & games.* (M8-2)

    private sealed record MemoryListRow(
        string Id,
        string Layer,
        string Title,
        string Preview,
        string FullText,
        string Source,
        bool Tainted,
        DateTimeOffset UpdatedAt);

    private CoreRequestOutcome HandleMemoryList(JsonObject p)
    {
        if (_memory == null && _coreMemory == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "记忆系统未启用");
        }

        var layer = "all";
        if (p["layer"] is { } layerNode)
        {
            if (!TryGetString(layerNode, out var layerStr)
                || layerStr is not ("core" or "episodic" or "semantic" or "all"))
            {
                return CoreRequestOutcome.Failure("invalid_params", "layer 必须是 core / episodic / semantic / all");
            }

            layer = layerStr;
        }

        string? query = null;
        if (p["query"] is { } qNode)
        {
            if (!TryGetString(qNode, out var qStr) || qStr.Length > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "query 必须是长度不超过 200 的字符串");
            }

            if (!string.IsNullOrWhiteSpace(qStr))
            {
                query = qStr.Trim();
            }
        }

        bool? taintedFilter = null;
        if (p["tainted_only"] is { } tNode)
        {
            if (tNode is not JsonValue tv || !tv.TryGetValue<bool>(out var taintedOnly))
            {
                return CoreRequestOutcome.Failure("invalid_params", "tainted_only 必须是布尔值");
            }

            if (taintedOnly)
            {
                taintedFilter = true;
            }
        }

        if (p["tainted"] is { } tfNode)
        {
            if (tfNode is not JsonValue tfv || !tfv.TryGetValue<bool>(out var tfVal))
            {
                return CoreRequestOutcome.Failure("invalid_params", "tainted 必须是布尔值");
            }

            taintedFilter = tfVal;
        }

        var limit = 50;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–200 的整数");
            }

            limit = l;
        }

        var offset = 0;
        if (p["offset"] is { } offNode)
        {
            if (!TryGetInt(offNode, out var o) || o < 0)
            {
                return CoreRequestOutcome.Failure("invalid_params", "offset 必须是非负整数");
            }

            offset = o;
        }

        var rows = new List<MemoryListRow>();

        if ((layer is "all" or "core") && _coreMemory != null)
        {
            var content = _coreMemory.ReadAll();
            var latestCommit = _coreMemory.DetailedHistory(1).FirstOrDefault();
            var updatedAt = latestCommit?.Timestamp
                ?? (File.Exists(_coreMemory.CoreFilePath)
                    ? new DateTimeOffset(File.GetLastWriteTimeUtc(_coreMemory.CoreFilePath), TimeSpan.Zero)
                    : _clock.GetUtcNow());
            rows.Add(new MemoryListRow(
                Id: "core:CORE.md",
                Layer: "core",
                Title: CoreMemoryGitStore.CoreFileName,
                Preview: TruncatePreview(content, 240),
                FullText: content,
                Source: "user_said",
                Tainted: false,
                UpdatedAt: updatedAt));
        }

        if ((layer is "all" or "episodic") && _memory != null)
        {
            foreach (var ep in _memory.RecentEpisodes(500))
            {
                rows.Add(new MemoryListRow(
                    Id: "episode:" + ep.CycleId,
                    Layer: "episodic",
                    Title: $"周期 {ep.CycleId}（{ep.Source}）",
                    Preview: TruncatePreview(ep.Summary, 240),
                    FullText: ep.Summary,
                    Source: MapProvenance(ep.Provenance),
                    Tainted: ep.Tainted,
                    UpdatedAt: ep.CreatedAt));
            }
        }

        if ((layer is "all" or "semantic") && _memory != null)
        {
            foreach (var f in _memory.ActiveFacts())
            {
                rows.Add(new MemoryListRow(
                    Id: "fact:" + f.Id,
                    Layer: "semantic",
                    Title: f.Subject,
                    Preview: TruncatePreview(f.Fact, 240),
                    FullText: $"{f.Subject} {f.Fact}",
                    Source: MapProvenance(f.Provenance),
                    Tainted: f.Tainted,
                    UpdatedAt: f.UpdatedAt));
            }

            foreach (var pr in _memory.ActiveProjects())
            {
                var body = string.IsNullOrWhiteSpace(pr.ProgressNote) ? pr.Goal : $"{pr.Goal} {pr.ProgressNote}";
                rows.Add(new MemoryListRow(
                    Id: "project:" + pr.Id,
                    Layer: "semantic",
                    Title: pr.Title,
                    Preview: TruncatePreview(body, 240),
                    FullText: $"{pr.Title} {body}",
                    Source: MapProvenance(pr.Provenance),
                    Tainted: pr.Tainted,
                    UpdatedAt: pr.UpdatedAt));
            }

            foreach (var l in _memory.ActiveLessons(500))
            {
                rows.Add(new MemoryListRow(
                    Id: "lesson:" + l.Id,
                    Layer: "semantic",
                    Title: "经验教训",
                    Preview: TruncatePreview(l.Lesson, 240),
                    FullText: $"{l.Lesson} {l.Evidence}",
                    Source: MapProvenance(l.Provenance),
                    Tainted: l.Tainted,
                    UpdatedAt: l.CreatedAt));
            }

            foreach (var st in _memory.PendingPromotions())
            {
                rows.Add(new MemoryListRow(
                    Id: "staged:" + st.Id,
                    Layer: "semantic",
                    Title: $"待审批升格（{st.TargetLayer}）",
                    Preview: TruncatePreview(st.Content, 240),
                    FullText: $"{st.Content} {st.Evidence ?? string.Empty}",
                    Source: MapProvenance(st.Provenance),
                    Tainted: st.Tainted,
                    UpdatedAt: st.CreatedAt));
            }
        }

        IEnumerable<MemoryListRow> filtered = rows;
        if (taintedFilter.HasValue)
        {
            var wantTainted = taintedFilter.Value;
            filtered = filtered.Where(r => r.Tainted == wantTainted);
        }

        if (query != null)
        {
            var terms = query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            filtered = filtered.Where(r =>
            {
                var haystack = $"{r.Id}\n{r.Title}\n{r.FullText}";
                return terms.All(t => haystack.Contains(t, StringComparison.OrdinalIgnoreCase));
            });
        }

        var ordered = filtered.OrderByDescending(r => r.UpdatedAt).ToList();
        var itemsArr = new JsonArray();
        foreach (var r in ordered.Skip(offset).Take(limit))
        {
            itemsArr.Add(new JsonObject
            {
                ["id"] = r.Id,
                ["layer"] = r.Layer,
                ["title"] = r.Title,
                ["preview"] = r.Preview,
                ["source"] = r.Source,
                ["tainted"] = r.Tainted,
                ["updated_at"] = r.UpdatedAt.ToUniversalTime().ToString("O"),
            });
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["total"] = ordered.Count,
            ["items"] = itemsArr,
        });
    }

    private CoreRequestOutcome HandleMemoryHistory(JsonObject p)
    {
        if (_coreMemory == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "核心记忆仓库未启用");
        }

        var limit = 20;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 50)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–50 的整数");
            }

            limit = l;
        }

        var currentCommit = _coreMemory.HeadCommit();
        var history = _coreMemory.DetailedHistory(limit);
        var items = new JsonArray();
        foreach (var h in history)
        {
            var files = new JsonArray();
            foreach (var f in h.FilesChanged)
            {
                files.Add(f);
            }

            items.Add(new JsonObject
            {
                ["commit"] = h.Commit,
                ["timestamp"] = h.Timestamp.ToUniversalTime().ToString("O"),
                ["message"] = h.Message,
                ["files_changed"] = files,
            });
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["current_commit"] = currentCommit,
            ["items"] = items,
        });
    }

    private CoreRequestOutcome HandleMemoryRollback(JsonObject p)
    {
        if (_coreMemory == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "核心记忆仓库未启用");
        }

        if (!TryGetString(p["commit"], out var commit) || !CoreMemoryGitStore.IsValidCommitHash(commit))
        {
            return CoreRequestOutcome.Failure("invalid_params", "commit 必须是 7–40 位十六进制提交哈希");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var rStr) || rStr.Length > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是长度不超过 200 的字符串");
            }

            reason = rStr;
        }

        try
        {
            var result = _coreMemory.RollbackPreservingHistory(commit, reason, _clock);
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = true,
                ["rolled_back_to"] = result.RolledBackTo,
                ["new_commit"] = result.NewCommit,
                ["updated_at"] = result.UpdatedAt.ToUniversalTime().ToString("O"),
            });
        }
        catch (KeyNotFoundException)
        {
            return CoreRequestOutcome.Failure("commit_not_found", "指定的提交不存在");
        }
        catch (InvalidOperationException ex) when (ex.Message == "tainted_content_rejected")
        {
            return CoreRequestOutcome.Failure("tainted_content_rejected", "严禁将受污染内容回滚或升格为干净核心记忆");
        }
    }

    // ------------------------------------------------------------------ persona.public.* & memory.staged.* (M9 Phase 1)

    private CoreRequestOutcome HandlePersonaPublicGet()
    {
        if (_publicPersona == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "对外人设存储未启用");
        }

        var snap = _publicPersona.Get();
        return CoreRequestOutcome.Success(new JsonObject
        {
            ["ok"] = true,
            ["file"] = CoreMemoryGitStore.PublicPersonaFileName,
            ["content"] = snap.Content,
            ["source"] = snap.Source,
            ["token_estimate"] = snap.TokenEstimate,
            ["updated_at"] = snap.UpdatedAt.ToUniversalTime().ToString("O"),
        });
    }

    private CoreRequestOutcome HandlePersonaPublicSet(JsonObject p)
    {
        if (_publicPersona == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "对外人设存储未启用");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var rStr) || rStr.Length > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是长度不超过 200 的字符串");
            }

            reason = rStr;
        }

        if (p["reset_from_user_prompt"] is JsonValue resetVal && resetVal.TryGetValue<bool>(out var reset) && reset)
        {
            var resetSnap = _publicPersona.ResetFromUserPrompt(reason);
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = true,
                ["file"] = CoreMemoryGitStore.PublicPersonaFileName,
                ["content"] = resetSnap.Content,
                ["source"] = resetSnap.Source,
                ["token_estimate"] = resetSnap.TokenEstimate,
                ["updated_at"] = resetSnap.UpdatedAt.ToUniversalTime().ToString("O"),
                ["commit"] = resetSnap.CommitHash,
            });
        }

        if (!TryGetString(p["content"], out var content) || string.IsNullOrWhiteSpace(content))
        {
            return CoreRequestOutcome.Failure("invalid_params", "content 必须是非空字符串");
        }

        if (content.Length > PublicPersonaStore.MaxChars)
        {
            return CoreRequestOutcome.Failure("invalid_params", $"content 长度不能超过 {PublicPersonaStore.MaxChars} 字符");
        }

        var snap = _publicPersona.Set(content, reason);
        return CoreRequestOutcome.Success(new JsonObject
        {
            ["ok"] = true,
            ["file"] = CoreMemoryGitStore.PublicPersonaFileName,
            ["content"] = snap.Content,
            ["source"] = snap.Source,
            ["token_estimate"] = snap.TokenEstimate,
            ["updated_at"] = snap.UpdatedAt.ToUniversalTime().ToString("O"),
            ["commit"] = snap.CommitHash,
        });
    }

    private CoreRequestOutcome HandleMemoryStagedList(JsonObject p)
    {
        if (_memory == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "记忆系统未启用");
        }

        var limit = 50;
        if (p["limit"] is { } limNode)
        {
            if (!TryGetInt(limNode, out var l) || l < 1 || l > 100)
            {
                return CoreRequestOutcome.Failure("invalid_params", "limit 必须是 1–100 的整数");
            }

            limit = l;
        }

        var status = "pending_approval";
        if (p["status"] is { } stNode)
        {
            if (!TryGetString(stNode, out var stStr)
                || stStr is not ("pending" or "pending_approval" or "approved" or "rejected" or "all"))
            {
                return CoreRequestOutcome.Failure("invalid_params", "status 必须是 pending / pending_approval / approved / rejected / all");
            }

            status = stStr == "pending" ? "pending_approval" : stStr;
        }

        string? platform = null;
        if (p["platform"] is { } plNode)
        {
            if (!TryGetString(plNode, out var plStr) || string.IsNullOrWhiteSpace(plStr) || plStr.Length > 64)
            {
                return CoreRequestOutcome.Failure("invalid_params", "platform 必须是长度不超过 64 的非空字符串");
            }

            platform = plStr.Trim();
        }

        string? origin = null;
        if (p["origin"] is { } origNode)
        {
            if (!TryGetString(origNode, out var origStr)
                || origStr is not ("all" or "external_social" or "local_reflection"))
            {
                return CoreRequestOutcome.Failure("invalid_params", "origin 必须是 all、external_social 或 local_reflection");
            }

            origin = origStr;
        }

        var list = _memory.ListStagedPromotions(limit, status, platform, origin);
        var items = new JsonArray();
        foreach (var item in list)
        {
            var risksArr = new JsonArray();
            if (item.RiskKeywords != null)
            {
                foreach (var rk in item.RiskKeywords)
                {
                    risksArr.Add(rk);
                }
            }

            var isSocialOrigin = StagedMemoryFilter.IsExternalSocialOrigin(item.Provenance, item.Platform, item.TargetLayer);
            items.Add(new JsonObject
            {
                ["id"] = item.Id,
                ["target_layer"] = item.TargetLayer,
                ["origin_kind"] = isSocialOrigin ? "external_social" : "local_reflection",
                ["category"] = item.Category,
                ["content"] = item.Content,
                ["raw_tainted_text"] = item.RawTaintedText,
                ["raw_conversation"] = new JsonObject
                {
                    ["platform"] = item.Platform ?? string.Empty,
                    ["sender_id"] = item.SenderId ?? string.Empty,
                    ["timestamp"] = (item.SourceTimestamp ?? item.CreatedAt).ToUniversalTime().ToString("O"),
                    ["raw_text"] = item.RawTaintedText ?? item.Evidence ?? string.Empty,
                },
                ["evidence"] = item.Evidence,
                ["source"] = MapProvenance(item.Provenance),
                ["platform"] = item.Platform,
                ["sender_id"] = item.SenderId,
                ["source_timestamp"] = item.SourceTimestamp?.ToUniversalTime().ToString("O"),
                ["risk_keywords"] = risksArr,
                ["tainted"] = item.Tainted,
                ["status"] = item.Status,
                ["reason"] = item.Reason,
                ["created_at"] = item.CreatedAt.ToUniversalTime().ToString("O"),
                ["resolved_at"] = item.ResolvedAt?.ToUniversalTime().ToString("O"),
                ["resolution_reason"] = item.ResolutionReason,
                ["approved_commit"] = item.ApprovedCommit,
            });
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["total"] = list.Count,
            ["items"] = items,
        });
    }

    private CoreRequestOutcome HandleMemoryStagedApprove(JsonObject p)
    {
        if (_memory == null || _coreMemory == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "记忆系统未启用");
        }

        if (!TryReadStagedIdList(p, out var ids, out var idErr))
        {
            return CoreRequestOutcome.Failure("invalid_params", idErr ?? "ids 格式不正确");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var rStr) || rStr.Length > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是长度不超过 200 的字符串");
            }

            reason = rStr;
        }

        var approvedIds = new JsonArray();
        var commits = new JsonArray();
        string? lastCommit = null;
        var approvedCount = 0;

        foreach (var id in ids)
        {
            var res = _memory.ApproveStagedPromotionToSocialMemory(id, reason);
            if (res.Ok && !string.IsNullOrWhiteSpace(res.CommitHash))
            {
                approvedCount++;
                approvedIds.Add(id);
                commits.Add(res.CommitHash);
                lastCommit = res.CommitHash;
            }
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["ok"] = true,
            ["approved_count"] = approvedCount,
            ["approved_ids"] = approvedIds,
            ["commits"] = commits,
            ["new_commit"] = lastCommit,
        });
    }

    private CoreRequestOutcome HandleMemoryStagedReject(JsonObject p)
    {
        if (_memory == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "记忆系统未启用");
        }

        if (!TryReadStagedIdList(p, out var ids, out var idErr))
        {
            return CoreRequestOutcome.Failure("invalid_params", idErr ?? "ids 格式不正确");
        }

        string? reason = null;
        if (p["reason"] is { } rNode)
        {
            if (!TryGetString(rNode, out var rStr) || rStr.Length > 200)
            {
                return CoreRequestOutcome.Failure("invalid_params", "reason 必须是长度不超过 200 的字符串");
            }

            reason = rStr;
        }

        var rejectedIds = new JsonArray();
        var rejectedCount = 0;
        foreach (var id in ids)
        {
            if (_memory.RejectStagedPromotion(id, reason))
            {
                rejectedCount++;
                rejectedIds.Add(id);
            }
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["ok"] = true,
            ["rejected_count"] = rejectedCount,
            ["rejected_ids"] = rejectedIds,
        });
    }

    private static bool TryReadStagedIdList(JsonObject p, out List<string> ids, out string? error)
    {
        ids = [];
        error = null;
        if (p["ids"] is JsonArray arr)
        {
            if (arr.Count < 1 || arr.Count > 50)
            {
                error = "ids 必须包含 1–50 个条目 ID";
                return false;
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in arr)
            {
                if (!TryGetString(item, out var s) || string.IsNullOrWhiteSpace(s))
                {
                    error = "ids 每项都必须是非空字符串";
                    return false;
                }

                var trimmed = s.Trim();
                if (seen.Add(trimmed))
                {
                    ids.Add(trimmed);
                }
            }

            return true;
        }

        if (p["id"] is { } singleNode && TryGetString(singleNode, out var singleId) && !string.IsNullOrWhiteSpace(singleId))
        {
            ids.Add(singleId.Trim());
            return true;
        }

        error = "缺少 ids（1–50 个暂存条目 ID）";
        return false;
    }

    private CoreRequestOutcome HandleGamesList(JsonObject p)
    {
        if (_gameList == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "游戏清单服务未启用");
        }

        _ = p;
        var (custom, updatedAt) = _gameList.Get();
        var arr = new JsonArray();
        foreach (var proc in custom)
        {
            arr.Add(proc);
        }

        var activeGame = _activeGameProvider?.Invoke();
        if (string.IsNullOrWhiteSpace(activeGame))
        {
            activeGame = null;
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["builtin_count"] = _builtinGameCount?.Invoke() ?? 0,
            ["custom_processes"] = arr,
            ["active_game"] = activeGame,
            ["updated_at"] = updatedAt.ToUniversalTime().ToString("O"),
        });
    }

    private CoreRequestOutcome HandleGamesSet(JsonObject p)
    {
        if (_gameList == null)
        {
            return CoreRequestOutcome.Failure("service_unavailable", "游戏清单服务未启用");
        }

        if (p["custom_processes"] is not JsonArray arr)
        {
            return CoreRequestOutcome.Failure("invalid_params", "custom_processes 必须是字符串数组");
        }

        var list = new List<string>(arr.Count);
        foreach (var item in arr)
        {
            if (!TryGetString(item, out var proc))
            {
                return CoreRequestOutcome.Failure("invalid_params", "custom_processes 每项都必须是字符串");
            }

            list.Add(proc);
        }

        var (ok, normalized, updatedAt, error) = _gameList.Set(list);
        if (!ok)
        {
            return CoreRequestOutcome.Failure("invalid_params", error ?? "游戏进程清单校验失败");
        }

        var outArr = new JsonArray();
        foreach (var proc in normalized)
        {
            outArr.Add(proc);
        }

        return CoreRequestOutcome.Success(new JsonObject
        {
            ["ok"] = true,
            ["custom_processes"] = outArr,
            ["updated_at"] = updatedAt.ToUniversalTime().ToString("O"),
        });
    }

    private static string MapProvenance(MemoryProvenance provenance) => provenance switch
    {
        MemoryProvenance.UserSaid => "user_said",
        MemoryProvenance.LocalObservation => "local_observation",
        MemoryProvenance.ExternalWeb => "external_web",
        MemoryProvenance.ExternalPlatform => "external_platform",
        MemoryProvenance.ModelInference => "model_inference",
        _ => "external_web",
    };

    private static string TruncatePreview(string text, int maxChars)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var compact = text.Replace("\r\n", " ").Replace('\n', ' ').Replace('\r', ' ').Trim();
        return compact.Length <= maxChars ? compact : compact[..maxChars] + "…";
    }

    // ------------------------------------------------------------------ JSON 读取辅助

    private static bool TryReadThreshold(JsonNode? node, out bool enabled, out decimal limitCny)
    {
        enabled = false;
        limitCny = 0m;
        if (node is not JsonObject o)
        {
            return false;
        }

        if (o["enabled"] is not JsonValue ev || !ev.TryGetValue<bool>(out enabled))
        {
            return false;
        }

        if (!TryGetDecimal(o["limit_cny"], out limitCny) || limitCny < 0m || limitCny > 100_000m)
        {
            return false;
        }

        return true;
    }

    private static bool TryGetString(JsonNode? node, out string value)
    {
        value = string.Empty;
        if (node is JsonValue v && v.TryGetValue<string>(out var s))
        {
            value = s;
            return true;
        }

        return false;
    }

    private static bool TryGetInt(JsonNode? node, out int value)
    {
        value = 0;
        if (node is not JsonValue v)
        {
            return false;
        }

        if (v.TryGetValue<int>(out value))
        {
            return true;
        }

        if (v.TryGetValue<long>(out var l) && l >= int.MinValue && l <= int.MaxValue)
        {
            value = (int)l;
            return true;
        }

        return false;
    }

    private static bool TryGetDecimal(JsonNode? node, out decimal value)
    {
        value = 0m;
        if (node is not JsonValue v)
        {
            return false;
        }

        if (v.TryGetValue<decimal>(out value))
        {
            return true;
        }

        if (v.TryGetValue<int>(out var i))
        {
            value = i;
            return true;
        }

        if (v.TryGetValue<long>(out var l))
        {
            value = l;
            return true;
        }

        if (v.TryGetValue<double>(out var d) && double.IsFinite(d))
        {
            value = (decimal)d;
            return true;
        }

        return false;
    }

    // ------------------------------------------------------------------ translate.text

    private const int TranslateMaxLength = 8000;
    private const int TranslateChunkMaxChars = 1200;
    private const int TranslateCacheMaxEntries = 256;

    private CoreRequestOutcome HandleTranslateText(JsonObject p)
    {
        foreach (var kv in p)
        {
            if (kv.Key is not ("text" or "target_lang"))
            {
                return CoreRequestOutcome.Failure("invalid_params", $"不支持的参数字段: {kv.Key}");
            }
        }

        if (!TryGetString(p["text"], out var rawText)
            || string.IsNullOrWhiteSpace(rawText)
            || rawText.Length > TranslateMaxLength
            || rawText.Contains('\0'))
        {
            return CoreRequestOutcome.Failure("invalid_params", "text 必须是 1–8000 字的非空字符串");
        }

        var targetLang = "zh-CN";
        if (p["target_lang"] is { } langNode)
        {
            if (!TryGetString(langNode, out var langStr) || !string.Equals(langStr, "zh-CN", StringComparison.Ordinal))
            {
                return CoreRequestOutcome.Failure("invalid_params", "target_lang 目前仅支持 zh-CN");
            }

            targetLang = langStr;
        }

        // 1) 外发前强制先经 PrivacyFilter.RedactSecrets 脱敏，防止 API Key / 令牌 / 证件号外泄
        var (sanitized, redactions) = PrivacyFilter.RedactSecrets(rawText);

        // 2) 已是中文为主或无须翻译的纯符号文本直接原样返回，免发外网请求
        if (IsPredominantlyChineseOrNonTranslatable(sanitized))
        {
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = true,
                ["translated"] = sanitized,
                ["source_lang"] = "zh-CN",
                ["target_lang"] = targetLang,
                ["skipped"] = true,
                ["cached"] = false,
                ["redacted"] = redactions > 0,
                ["fallback"] = false,
                ["message"] = null,
            });
        }

        // 3) 内存缓存命中直接返回
        var cacheKey = $"{targetLang}\0{sanitized}";
        if (_translateCache.TryGetValue(cacheKey, out var cachedText))
        {
            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = true,
                ["translated"] = cachedText,
                ["source_lang"] = "auto",
                ["target_lang"] = targetLang,
                ["skipped"] = false,
                ["cached"] = true,
                ["redacted"] = redactions > 0,
                ["fallback"] = false,
                ["message"] = null,
            });
        }

        // 4) 分段调用 Google 免登录翻译接口（继承本机系统代理、禁止自动重定向、8 秒超时）
        try
        {
            using var handler = _httpHandlerFactory?.Invoke(true)
                ?? new SocketsHttpHandler { UseProxy = true, AllowAutoRedirect = false };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };

            var chunks = SplitIntoTranslateChunks(sanitized, TranslateChunkMaxChars);
            var translatedParts = new List<string>(chunks.Count);
            string? detectedLang = null;

            foreach (var chunk in chunks)
            {
                if (string.IsNullOrWhiteSpace(chunk))
                {
                    translatedParts.Add(chunk);
                    continue;
                }

                var url = $"https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl={Uri.EscapeDataString(targetLang)}&dt=t&q={Uri.EscapeDataString(chunk)}";
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                using var resp = http.SendAsync(req).GetAwaiter().GetResult();
                if (!resp.IsSuccessStatusCode)
                {
                    return TranslateFallbackResult(targetLang, redactions > 0, $"翻译服务暂不可用（HTTP {(int)resp.StatusCode}）");
                }

                var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                if (!TryParseGoogleTranslateResponse(body, out var piece, out var srcLang))
                {
                    return TranslateFallbackResult(targetLang, redactions > 0, "翻译结果格式异常，已保留原文");
                }

                translatedParts.Add(piece);
                detectedLang ??= srcLang;
            }

            var translated = string.Join("\n\n", translatedParts);
            if (_translateCache.Count >= TranslateCacheMaxEntries)
            {
                _translateCache.Clear();
            }

            _translateCache[cacheKey] = translated;

            return CoreRequestOutcome.Success(new JsonObject
            {
                ["ok"] = true,
                ["translated"] = translated,
                ["source_lang"] = detectedLang ?? "auto",
                ["target_lang"] = targetLang,
                ["skipped"] = false,
                ["cached"] = false,
                ["redacted"] = redactions > 0,
                ["fallback"] = false,
                ["message"] = null,
            });
        }
        catch (TaskCanceledException)
        {
            return TranslateFallbackResult(targetLang, redactions > 0, "翻译请求超时，已保留原文");
        }
        catch (HttpRequestException)
        {
            return TranslateFallbackResult(targetLang, redactions > 0, "翻译网络不可达，已保留原文");
        }
        catch (Exception)
        {
            return TranslateFallbackResult(targetLang, redactions > 0, "翻译暂不可用，已保留原文");
        }
    }

    private static CoreRequestOutcome TranslateFallbackResult(string targetLang, bool redacted, string message) =>
        CoreRequestOutcome.Success(new JsonObject
        {
            ["ok"] = false,
            ["fallback"] = true,
            ["translated"] = null,
            ["source_lang"] = null,
            ["target_lang"] = targetLang,
            ["skipped"] = false,
            ["cached"] = false,
            ["redacted"] = redacted,
            ["message"] = message,
        });

    internal static bool IsPredominantlyChineseOrNonTranslatable(string text)
    {
        var cjk = 0;
        var nonCjkLetters = 0;
        foreach (var ch in text)
        {
            if ((ch >= '\u4E00' && ch <= '\u9FFF') || (ch >= '\u3400' && ch <= '\u4DBF'))
            {
                cjk++;
            }
            else if (char.IsLetter(ch))
            {
                nonCjkLetters++;
            }
        }

        if (nonCjkLetters == 0)
        {
            return true;
        }

        if (cjk == 0)
        {
            return false;
        }

        return (double)cjk / (cjk + nonCjkLetters) >= 0.35;
    }

    private static List<string> SplitIntoTranslateChunks(string text, int maxChars)
    {
        var normalized = text.Replace("\r\n", "\n");
        var paragraphs = normalized.Split("\n\n");
        var chunks = new List<string>();
        var current = new StringBuilder();

        foreach (var para in paragraphs)
        {
            if (para.Length > maxChars)
            {
                if (current.Length > 0)
                {
                    chunks.Add(current.ToString());
                    current.Clear();
                }

                // 超长单段按单行或固定长度切分
                var lines = para.Split('\n');
                var lineBuf = new StringBuilder();
                foreach (var line in lines)
                {
                    if (line.Length > maxChars)
                    {
                        if (lineBuf.Length > 0)
                        {
                            chunks.Add(lineBuf.ToString());
                            lineBuf.Clear();
                        }

                        for (var i = 0; i < line.Length; i += maxChars)
                        {
                            chunks.Add(line.Substring(i, Math.Min(maxChars, line.Length - i)));
                        }
                    }
                    else
                    {
                        if (lineBuf.Length > 0 && lineBuf.Length + 1 + line.Length > maxChars)
                        {
                            chunks.Add(lineBuf.ToString());
                            lineBuf.Clear();
                        }

                        if (lineBuf.Length > 0)
                        {
                            lineBuf.Append('\n');
                        }

                        lineBuf.Append(line);
                    }
                }

                if (lineBuf.Length > 0)
                {
                    chunks.Add(lineBuf.ToString());
                }

                continue;
            }

            if (current.Length > 0 && current.Length + 2 + para.Length > maxChars)
            {
                chunks.Add(current.ToString());
                current.Clear();
            }

            if (current.Length > 0)
            {
                current.Append("\n\n");
            }

            current.Append(para);
        }

        if (current.Length > 0)
        {
            chunks.Add(current.ToString());
        }

        return chunks;
    }

    private static bool TryParseGoogleTranslateResponse(string body, out string translated, out string? sourceLang)
    {
        translated = string.Empty;
        sourceLang = null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Array || root.GetArrayLength() < 1)
            {
                return false;
            }

            var sentences = root[0];
            if (sentences.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            var sb = new StringBuilder();
            foreach (var item in sentences.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Array && item.GetArrayLength() >= 1 && item[0].ValueKind == JsonValueKind.String)
                {
                    sb.Append(item[0].GetString());
                }
            }

            if (root.GetArrayLength() >= 3 && root[2].ValueKind == JsonValueKind.String)
            {
                sourceLang = root[2].GetString();
            }

            translated = sb.ToString();
            return translated.Length > 0;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex EnvVarRegex();

    [GeneratedRegex(@"^#\d+\s+(?<tool>\S+)\s+ok=(?<ok>True|False)(?:\s+\[args:(?<args>[^\r\n\]]*)\])?(?:\s+(?<rest>.*))?$", RegexOptions.CultureInvariant)]
    private static partial Regex ToolLogRegex();
}
