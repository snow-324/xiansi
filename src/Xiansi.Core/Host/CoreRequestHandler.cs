using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xiansi.Core.Cycles;
using Xiansi.Core.Deliverables;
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

    public CoreRequestHandler(
        CycleStore cycles,
        BudgetController budget,
        LlmRouter llm,
        LlmConfigStore configStore,
        SkillStore? skills = null,
        DeliverableStore? deliverables = null)
    {
        _cycles = cycles;
        _budget = budget;
        _llm = llm;
        _configStore = configStore;
        _skills = skills;
        _deliverables = deliverables;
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
            if (string.Equals(step, "TOOL", StringComparison.OrdinalIgnoreCase) && detail != null)
            {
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
                ["reason"] = alarm.Reason,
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

    private static string MapPhase(string step) => step.ToUpperInvariant() switch
    {
        "WAKE" => "wake",
        "SNAPSHOT" => "snapshot",
        "RECALL" => "recall",
        "DECIDE" or "DECISION" => "decide",
        "ACT" or "TOOL" or "LIMIT" or "YIELD" or "RESUME" or "SET_ALARM_TOOL" or "TOOL_DENIED" or "LLM_FALLBACK" => "act",
        "REFLECT" => "reflect",
        "COMMIT" => "commit",
        "SETALARM" or "SET_ALARM" => "set_alarm",
        _ => "sleep",
    };

    private static JsonObject? TryParseToolCall(string detail)
    {
        var m = ToolLogRx.Match(detail);
        if (!m.Success)
        {
            return null;
        }

        var tool = m.Groups["tool"].Value;
        var ok = string.Equals(m.Groups["ok"].Value, "True", StringComparison.OrdinalIgnoreCase);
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
            ["args_summary"] = string.Empty,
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
            },
            ["use_system_proxy"] = ep.UseSystemProxy,
        };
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

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex EnvVarRegex();

    [GeneratedRegex(@"^#\d+\s+(?<tool>\S+)\s+ok=(?<ok>True|False)(?:\s+(?<rest>.*))?$", RegexOptions.CultureInvariant)]
    private static partial Regex ToolLogRegex();
}
