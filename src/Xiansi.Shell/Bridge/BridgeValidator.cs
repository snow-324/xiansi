using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Xiansi.Shell.Bridge;

public sealed record ValidatedBridgeRequest(long Id, string Method, JsonObject Params);

public sealed record BridgeValidationError(long? Id, string Code, string Message);

/// <summary>
/// 控制台桥接消息的纯逻辑严格校验器（零 WebView2 依赖，可脱离界面独立测试）。
/// 规则完全对齐 <c>ui/src/bridge/contract.ts</c> 与 <c>ui/src/bridge/README.md</c>（契约版本 1）：
/// <list type="bullet">
/// <item>来源必须是 <c>https://console.xiansi.example/</c> 下的页面；</item>
/// <item>单条消息 UTF-8 字节数不超过 1 MB；</item>
/// <item>严格 JSON（无注释、无尾逗号、无重复键、深度上限 16）；</item>
/// <item>方法名严格在 33 个白名单内；</item>
/// <item>顶层信封与每个方法的参数都不允许多余字段，严格校验类型、必填项、长度与取值范围。</item>
/// </list>
/// </summary>
public static partial class BridgeValidator
{
    public const int ContractVersion = 1;
    public const string ConsoleHostName = "console.xiansi.example";
    public const string ConsoleOrigin = "https://console.xiansi.example/";
    public const int MaxMessageBytes = 1024 * 1024;
    public const int MaxJsonDepth = 16;
    public const int FullAccessHoursMin = 1;
    public const int FullAccessHoursMax = 168;

    private static readonly Regex EnvVarRx = EnvVarRegex();
    private static readonly Regex ActionIdRx = ActionIdRegex();
    private static readonly Regex StrictUrlRx = StrictUrlRegex();
    private static readonly Regex AuthorityHostPortRx = AuthorityHostPortRegex();
    private static readonly Regex CommitHashRx = CommitHashRegex();
    private static readonly Regex GameProcessNameRx = GameProcessNameRegex();

    private static readonly HashSet<string> EnvelopeKeys = new(StringComparer.Ordinal)
    {
        "v", "kind", "id", "method", "params",
    };

    public static readonly IReadOnlySet<string> MethodNames = new HashSet<string>(StringComparer.Ordinal)
    {
        "overview.get",
        "emergency.stop",
        "emergency.resume",
        "mode.get",
        "mode.set",
        "activity.set",
        "command.send",
        "cards.list",
        "cards.confirm",
        "cards.confirm_permanent",
        "cards.cancel_permanent",
        "cards.reject",
        "cards.restore",
        "batches.confirm_all",
        "batches.reject_all",
        "decisions.list",
        "tickets.create",
        "tickets.revoke",
        "alerts.list",
        "alerts.ack",
        "breakers.reset",
        "integrity.verify",
        "integrity.accept",
        "settings.set_pre_quarantine",
        "journal.list",
        "spend.get",
        "spend.set_limits",
        "spend.grant_override",
        "spend.revoke_override",
        "models.get",
        "models.set",
        "models.fetch",
        "models.balance",
        "reviewer.get",
        "reviewer.set",
        "witness.get",
        "witness.set",
        "witness.test",
        "proxy.get",
        "proxy.set",
        "net_proxy.status",
        "net_proxy.rules.get",
        "net_proxy.rules.set",
        "skills.list",
        "skills.get",
        "skills.approve",
        "skills.reject",
        "skills.archive",
        "skills.ledger",
        "deliverables.list",
        "deliverables.get",
        "deliverables.approve",
        "deliverables.reject",
        "vd.status",
        "vd.frame",
        "vd.pause",
        "vd.resume",
        "vd.stop",
        "audit.list",
        "rules.list",
        "rules.set_enabled",
        "rules.delete",
        "memory.list",
        "memory.history",
        "memory.rollback",
        "memory.staged.list",
        "memory.staged.approve",
        "memory.staged.reject",
        "games.list",
        "games.set",
        "bili.status",
        "bili.login.start",
        "bili.video.publish",
        "qq.channel.status",
        "qq.channel.config_get",
        "qq.channel.config_set",
        "qq.channel.generate_token",
        "qq.channel.connect",
        "qq.channel.disconnect",
        "qq.channel.reset_circuit",
        "qq.channel.friend_request_decide",
        "persona.public.get",
        "persona.public.set",
        "translate.text",
    };

    public static readonly IReadOnlySet<string> GuardMethods = new HashSet<string>(StringComparer.Ordinal)
    {
        "mode.get",
        "mode.set",
        "cards.list",
        "cards.confirm",
        "cards.confirm_permanent",
        "cards.cancel_permanent",
        "cards.reject",
        "cards.restore",
        "batches.confirm_all",
        "batches.reject_all",
        "decisions.list",
        "tickets.create",
        "tickets.revoke",
        "alerts.list",
        "alerts.ack",
        "breakers.reset",
        "integrity.verify",
        "integrity.accept",
        "settings.set_pre_quarantine",
        "reviewer.get",
        "reviewer.set",
        "witness.get",
        "witness.set",
        "witness.test",
        "proxy.get",
        "proxy.set",
        "net_proxy.status",
        "net_proxy.rules.get",
        "net_proxy.rules.set",
        "vd.status",
        "vd.frame",
        "vd.pause",
        "vd.resume",
        "vd.stop",
        "audit.list",
        "rules.list",
        "rules.set_enabled",
        "rules.delete",
        "bili.status",
        "bili.login.start",
        "bili.video.publish",
        "qq.channel.status",
        "qq.channel.config_get",
        "qq.channel.config_set",
        "qq.channel.generate_token",
        "qq.channel.connect",
        "qq.channel.disconnect",
        "qq.channel.reset_circuit",
        "qq.channel.friend_request_decide",
    };

    private static readonly HashSet<string> MemoryLayers = new(StringComparer.Ordinal)
    {
        "core",
        "episodic",
        "semantic",
    };

    private static readonly HashSet<string> ForbiddenSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "svchost.exe",
        "csrss.exe",
        "lsass.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "smss.exe",
        "dwm.exe",
        "ntoskrnl.exe",
        "taskmgr.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "rundll32.exe",
        "regedit.exe",
        "msiexec.exe",
        "spoolsv.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "sihost.exe",
        "ctfmon.exe",
        "dllhost.exe",
        "taskhostw.exe",
        "audiodg.exe",
        "fontdrvhost.exe",
        "wmiprvse.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
        "xiansi.guard.exe",
        "xiansi.core.exe",
        "xiansi.supervisor.exe",
        "xiansi.shell.exe",
        "xiansi.confirm.exe",
    };

    private static readonly HashSet<string> SkillStatuses = new(StringComparer.Ordinal)
    {
        "active",
        "pending_approval",
        "archived",
    };

    private static readonly HashSet<string> DeliverableStatuses = new(StringComparer.Ordinal)
    {
        "pending",
        "delivered",
        "rejected",
        "invalidated",
    };

    private static readonly HashSet<string> CardStates = new(StringComparer.Ordinal)
    {
        "Pending",
        "AwaitingPermanentConfirm",
        "Executing",
        "Recycled",
        "PermanentlyDeleted",
        "Rejected",
        "Restored",
        "Voided",
        "Executed",
        "DeletedUnverified",
    };

    private static readonly HashSet<string> ActivityModes = new(StringComparer.Ordinal)
    {
        "full_autonomous",
        "steward_only",
        "respond_only",
        "paused",
    };

    private static readonly HashSet<string> CycleStatuses = new(StringComparer.Ordinal)
    {
        "running",
        "completed",
        "interrupted",
        "yielded",
        "failed",
    };

    private static readonly HashSet<string> BreakerNames = new(StringComparer.Ordinal)
    {
        "delete_flood",
        "repeated_error",
    };

    private static readonly HashSet<string> ModelTiers = new(StringComparer.Ordinal)
    {
        "triage",
        "main",
        "deep",
    };

    private static readonly HashSet<string> ReviewerModes = new(StringComparer.Ordinal)
    {
        "set",
        "off",
    };

    private static readonly HashSet<string> ReviewerKeyActions = new(StringComparer.Ordinal)
    {
        "set",
        "env",
        "keep",
        "clear",
    };

    private static readonly HashSet<string> ModelProtocols = new(StringComparer.Ordinal)
    {
        "openai_compatible",
        "anthropic",
    };

    /// <summary>核对消息来源或导航目标：只允许 <c>https://console.xiansi.example/...</c>（拒绝 http、file、about:blank、非默认端口、userinfo、别的主机名）。</summary>
    public static bool IsAllowedOrigin(string? source)
    {
        if (string.IsNullOrWhiteSpace(source))
        {
            return false;
        }

        if (!Uri.TryCreate(source, UriKind.Absolute, out var uri))
        {
            return false;
        }

        return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && string.Equals(uri.Host, ConsoleHostName, StringComparison.OrdinalIgnoreCase)
            && uri.IsDefaultPort
            && string.IsNullOrEmpty(uri.UserInfo);
    }

    public static bool TryValidate(string rawJson, out ValidatedBridgeRequest? request, out BridgeValidationError? error)
    {
        request = null;
        error = null;

        if (string.IsNullOrEmpty(rawJson))
        {
            error = new BridgeValidationError(null, "invalid_params", "消息为空");
            return false;
        }

        var byteCount = Encoding.UTF8.GetByteCount(rawJson);
        if (byteCount > MaxMessageBytes)
        {
            error = new BridgeValidationError(null, "invalid_params", "消息超过 1 MB 上限");
            return false;
        }

        var utf8 = Encoding.UTF8.GetBytes(rawJson);
        if (!ValidateJsonSyntaxAndUniqueKeys(utf8, out var syntaxErr))
        {
            error = new BridgeValidationError(null, "invalid_params", syntaxErr);
            return false;
        }

        using var doc = JsonDocument.Parse(utf8, new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = MaxJsonDepth,
        });

        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            error = new BridgeValidationError(null, "invalid_params", "消息根节点必须是 JSON 对象");
            return false;
        }

        // 先尝试提取合法正整数 id，便于在后续错误响应中原样带回 id
        long? parsedId = null;
        if (root.TryGetProperty("id", out var idElem) && TryGetExactInt64(idElem, out var idVal) && idVal > 0 && idVal <= 9_007_199_254_740_991L)
        {
            parsedId = idVal;
        }

        // 严格检查顶层信封字段：不允许任何多余字段
        foreach (var prop in root.EnumerateObject())
        {
            if (!EnvelopeKeys.Contains(prop.Name))
            {
                error = new BridgeValidationError(parsedId, "invalid_params", "信封包含未知字段");
                return false;
            }
        }

        if (!root.TryGetProperty("v", out var vElem) || !TryGetExactInt64(vElem, out var ver) || ver != ContractVersion)
        {
            error = new BridgeValidationError(parsedId, "invalid_params", "契约版本 v 必须为 1");
            return false;
        }

        if (!root.TryGetProperty("kind", out var kindElem) || kindElem.ValueKind != JsonValueKind.String || kindElem.GetString() != "request")
        {
            error = new BridgeValidationError(parsedId, "invalid_params", "kind 必须为 request");
            return false;
        }

        if (parsedId is not { } validId)
        {
            error = new BridgeValidationError(null, "invalid_params", "id 必须是正整数");
            return false;
        }

        if (!root.TryGetProperty("method", out var methodElem) || methodElem.ValueKind != JsonValueKind.String)
        {
            error = new BridgeValidationError(validId, "invalid_params", "method 必须是字符串");
            return false;
        }

        var method = methodElem.GetString()!;
        if (!MethodNames.Contains(method))
        {
            error = new BridgeValidationError(validId, "unknown_method", "不允许的方法名");
            return false;
        }

        if (!root.TryGetProperty("params", out var paramsElem) || paramsElem.ValueKind != JsonValueKind.Object)
        {
            error = new BridgeValidationError(validId, "invalid_params", "params 必须是 JSON 对象");
            return false;
        }

        var paramErr = ValidateParams(method, paramsElem);
        if (paramErr != null)
        {
            error = new BridgeValidationError(validId, "invalid_params", paramErr);
            return false;
        }

        var paramsObj = JsonNode.Parse(paramsElem.GetRawText()) as JsonObject ?? new JsonObject();
        request = new ValidatedBridgeRequest(validId, method, paramsObj);
        return true;
    }

    private static bool ValidateJsonSyntaxAndUniqueKeys(ReadOnlySpan<byte> utf8, out string error)
    {
        error = string.Empty;
        try
        {
            var reader = new Utf8JsonReader(utf8, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = MaxJsonDepth,
            });
            var objectKeyStack = new Stack<HashSet<string>>();
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        objectKeyStack.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;
                    case JsonTokenType.EndObject:
                        if (objectKeyStack.Count > 0)
                        {
                            objectKeyStack.Pop();
                        }

                        break;
                    case JsonTokenType.PropertyName:
                        var name = reader.GetString()!;
                        if (objectKeyStack.Count > 0 && !objectKeyStack.Peek().Add(name))
                        {
                            error = "JSON 对象包含重复键";
                            return false;
                        }

                        break;
                }
            }

            return true;
        }
        catch (JsonException)
        {
            error = "JSON 格式无效";
            return false;
        }
    }

    // ------------------------------------------------------------------ 33 个方法参数严格校验

    private static string? ValidateParams(string method, JsonElement p) => method switch
    {
        "overview.get"
        or "emergency.stop"
        or "emergency.resume"
        or "mode.get"
        or "alerts.list"
        or "integrity.verify"
        // integrity.accept 支持可选 action_id，移至下方单独校验
        or "spend.get"
        or "spend.revoke_override"
        or "models.get"
        or "reviewer.get"
        or "witness.get"
        or "witness.test"
        or "proxy.get"
        or "net_proxy.status"
        or "net_proxy.rules.get"
        or "vd.status"
        or "vd.resume"
        or "rules.list"
        or "games.list"
        or "bili.status"
        or "bili.login.start"
        or "qq.channel.status"
        or "qq.channel.config_get"
        or "qq.channel.generate_token"
        or "qq.channel.connect"
        or "qq.channel.disconnect"
        or "persona.public.get" => RequireEmptyObject(p),

        "bili.video.publish" => ValidateBiliVideoPublish(p),
        "qq.channel.config_set" => ValidateQqConfigSet(p),
        "qq.channel.reset_circuit" => ValidateQqResetCircuit(p),
        "qq.channel.friend_request_decide" => ValidateQqFriendRequestDecide(p),
        "memory.staged.list" => ValidateMemoryStagedList(p),
        "memory.staged.approve" => ValidateMemoryStagedApprove(p),
        "memory.staged.reject" => ValidateMemoryStagedReject(p),
        "persona.public.set" => ValidatePersonaPublicSet(p),
        "translate.text" => ValidateTranslateText(p),

        "audit.list" => ValidateAuditList(p),
        "rules.set_enabled" => ValidateRulesSetEnabled(p),
        "rules.delete" => ValidateRulesDelete(p),
        "memory.list" => ValidateMemoryList(p),
        "memory.history" => ValidateMemoryHistory(p),
        "memory.rollback" => ValidateMemoryRollback(p),
        "games.set" => ValidateGamesSet(p),

        "vd.frame" => ValidateVdFrame(p),
        "vd.pause" => ValidateVdOptionalReason(p),
        "vd.stop" => ValidateVdOptionalReason(p),

        "net_proxy.rules.set" => ValidateNetProxyRulesSet(p),
        "skills.list" => ValidateSkillsList(p),
        "skills.get" => ValidateSkillsGet(p),
        "skills.approve" => ValidateIdWithOptionalReason(p, "skill_id"),
        "skills.reject" => ValidateIdWithOptionalReason(p, "skill_id"),
        "skills.archive" => ValidateIdWithOptionalReason(p, "skill_id"),
        "skills.ledger" => ValidateSkillsLedger(p),
        "deliverables.list" => ValidateDeliverablesList(p),
        "deliverables.get" => ValidateSingleId(p, "deliverable_id"),
        "deliverables.approve" => ValidateIdWithOptionalReason(p, "deliverable_id"),
        "deliverables.reject" => ValidateIdWithOptionalReason(p, "deliverable_id"),

        "integrity.accept" => ValidateIntegrityAccept(p),
        "mode.set" => ValidateModeSet(p),
        "activity.set" => ValidateActivitySet(p),
        "command.send" => ValidateCommandSend(p),
        "cards.list" => ValidateCardsList(p),
        "cards.confirm" => ValidateCardsConfirm(p),
        "cards.confirm_permanent" => ValidateCardsConfirmPermanent(p),
        "cards.cancel_permanent" => ValidateSingleId(p, "card_id"),
        "cards.reject" => ValidateSingleId(p, "card_id"),
        "cards.restore" => ValidateSingleId(p, "card_id"),
        "batches.confirm_all" => ValidateBatch(p, requireNonEmptyCardIds: true),
        "batches.reject_all" => ValidateBatch(p, requireNonEmptyCardIds: false),
        "decisions.list" => ValidateDecisionsList(p),
        "tickets.create" => ValidateTicketsCreate(p),
        "tickets.revoke" => ValidateSingleId(p, "ticket_id"),
        "alerts.ack" => ValidateAlertsAck(p),
        "breakers.reset" => ValidateBreakersReset(p),
        "settings.set_pre_quarantine" => ValidateSetPreQuarantine(p),
        "journal.list" => ValidateJournalList(p),
        "spend.set_limits" => ValidateSpendSetLimits(p),
        "spend.grant_override" => ValidateSpendGrantOverride(p),
        "models.set" => ValidateModelsSet(p),
        "models.fetch" => ValidateModelsFetch(p),
        "models.balance" => ValidateModelsBalance(p),
        "reviewer.set" => ValidateReviewerSet(p),
        "witness.set" => ValidateWitnessSet(p),
        "proxy.set" => ValidateProxySet(p),
        _ => "未知方法",
    };

    private static string? RequireEmptyObject(JsonElement p) =>
        p.EnumerateObject().MoveNext() ? "该方法不接受任何参数" : null;

    private static string? CheckAllowedKeys(JsonElement obj, params string[] allowed)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (!allowed.Contains(prop.Name, StringComparer.Ordinal))
            {
                return $"不允许的多余字段: {prop.Name}";
            }
        }

        return null;
    }

    private static string? ValidateModeSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "mode", "hours", "action_id") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "mode", 1, 32, out var mode) || mode is not ("sandbox" or "full_access"))
        {
            return "mode 必须是 sandbox 或 full_access";
        }

        if (ValidateOptionalActionId(p) is { } actionErr)
        {
            return actionErr;
        }

        if (p.ValueKind == JsonValueKind.Undefined)
        {
            return "mode 必须是 sandbox 或 full_access";
        }

        if (p.TryGetProperty("hours", out var hoursElem))
        {
            if (mode == "sandbox")
            {
                return "切回沙箱模式不允许带 hours";
            }

            if (!TryGetExactInt64(hoursElem, out var h) || h < FullAccessHoursMin || h > FullAccessHoursMax)
            {
                return "hours 必须是 1–168 的整数";
            }
        }

        return null;
    }

    private static string? ValidateActivitySet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "mode") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "mode", 1, 32, out var mode) || !ActivityModes.Contains(mode))
        {
            return "mode 必须是合法的活动模式";
        }

        return null;
    }

    private static string? ValidateCommandSend(JsonElement p)
    {
        if (CheckAllowedKeys(p, "text", "ticket_id") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "text", 1, 8000, out _))
        {
            return "text 必须是 1–8000 字的非空字符串";
        }

        if (p.TryGetProperty("ticket_id", out var tidElem))
        {
            if (tidElem.ValueKind != JsonValueKind.String)
            {
                return "ticket_id 必须是字符串";
            }

            var tid = tidElem.GetString()!;
            if (string.IsNullOrWhiteSpace(tid) || tid.Length > 64)
            {
                return "ticket_id 长度必须是 1–64";
            }
        }

        return null;
    }

    private static string? ValidateCardsList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "state", "limit") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("state", out var stElem))
        {
            if (stElem.ValueKind != JsonValueKind.String || !CardStates.Contains(stElem.GetString()!))
            {
                return "state 不是有效的卡片状态";
            }
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 1000)
            {
                return "limit 必须是 1–1000 的整数";
            }
        }

        return null;
    }

    private static string? ValidateCardsConfirm(JsonElement p)
    {
        if (CheckAllowedKeys(p, "card_id", "permanent") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "card_id", 1, 64, out _))
        {
            return "card_id 必须是 1–64 字符的字符串";
        }

        if (p.TryGetProperty("permanent", out var permElem) && permElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "permanent 必须是布尔值";
        }

        return null;
    }

    private static string? ValidateCardsConfirmPermanent(JsonElement p)
    {
        if (CheckAllowedKeys(p, "card_id", "nonce") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "card_id", 1, 64, out _))
        {
            return "card_id 必须是 1–64 字符的字符串";
        }

        if (!TryGetNonEmptyString(p, "nonce", 1, 64, out _))
        {
            return "nonce 必须是 1–64 字符的字符串";
        }

        return null;
    }

    private static string? ValidateSingleId(JsonElement p, string fieldName)
    {
        if (CheckAllowedKeys(p, fieldName) is { } extra)
        {
            return extra;
        }

        return TryGetNonEmptyString(p, fieldName, 1, 64, out _) ? null : $"{fieldName} 必须是 1–64 字符的字符串";
    }

    private static string? ValidateBatch(JsonElement p, bool requireNonEmptyCardIds)
    {
        if (CheckAllowedKeys(p, "batch_id", "card_ids") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "batch_id", 1, 64, out _))
        {
            return "batch_id 必须是 1–64 字符的字符串";
        }

        if (!p.TryGetProperty("card_ids", out var idsElem) || idsElem.ValueKind != JsonValueKind.Array)
        {
            return "card_ids 必须是字符串数组";
        }

        var count = 0;
        foreach (var item in idsElem.EnumerateArray())
        {
            count++;
            if (count > 200)
            {
                return "card_ids 最多 200 项";
            }

            if (item.ValueKind != JsonValueKind.String)
            {
                return "card_ids 元素必须是字符串";
            }

            var s = item.GetString()!;
            if (string.IsNullOrWhiteSpace(s) || s.Length > 64)
            {
                return "card_ids 元素长度必须是 1–64";
            }
        }

        if (requireNonEmptyCardIds && count == 0)
        {
            return "批量确认必须显式列出至少一张看过的 card_ids";
        }

        return null;
    }

    private static string? ValidateDecisionsList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "limit") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 1000)
            {
                return "limit 必须是 1–1000 的整数";
            }
        }

        return null;
    }

    private static string? ValidateTicketsCreate(JsonElement p)
    {
        if (CheckAllowedKeys(p, "source", "text", "scope_roots", "extensions", "max_items") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "source", 1, 32, out var source) || source != "console")
        {
            return "控制台只允许创建 source=console 的指令票据";
        }

        if (!TryGetNonEmptyString(p, "text", 1, 2000, out _))
        {
            return "text 必须是 1–2000 字符的非空字符串";
        }

        if (p.TryGetProperty("scope_roots", out var rootsElem))
        {
            if (ValidateStringArray(rootsElem, 0, 16, 1, 1024, "scope_roots") is { } err)
            {
                return err;
            }
        }

        if (p.TryGetProperty("extensions", out var extsElem))
        {
            if (ValidateStringArray(extsElem, 0, 32, 1, 16, "extensions") is { } err)
            {
                return err;
            }
        }

        if (p.TryGetProperty("max_items", out var maxElem))
        {
            if (!TryGetExactInt64(maxElem, out var m) || m < 1 || m > 200)
            {
                return "max_items 必须是 1–200 的整数";
            }
        }

        return null;
    }

    private static string? ValidateAlertsAck(JsonElement p)
    {
        if (CheckAllowedKeys(p, "alert_id") is { } extra)
        {
            return extra;
        }

        if (!p.TryGetProperty("alert_id", out var idElem) || !TryGetExactInt64(idElem, out var id) || id < 1)
        {
            return "alert_id 必须是正整数";
        }

        return null;
    }

    private static string? ValidateBreakersReset(JsonElement p)
    {
        if (CheckAllowedKeys(p, "name") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "name", 1, 64, out var name) || !BreakerNames.Contains(name))
        {
            return "name 必须是 delete_flood 或 repeated_error";
        }

        return null;
    }

    private static string? ValidateSetPreQuarantine(JsonElement p)
    {
        if (CheckAllowedKeys(p, "enabled", "action_id") is { } extra)
        {
            return extra;
        }

        if (ValidateOptionalActionId(p) is { } actionErr)
        {
            return actionErr;
        }

        if (!p.TryGetProperty("enabled", out var enElem) || enElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "enabled 必须是布尔值";
        }

        return null;
    }

    private static string? ValidateJournalList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "status", "limit", "before") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("status", out var stElem))
        {
            if (stElem.ValueKind != JsonValueKind.String || !CycleStatuses.Contains(stElem.GetString()!))
            {
                return "status 不是有效的周期状态";
            }
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 100)
            {
                return "limit 必须是 1–100 的整数";
            }
        }

        if (p.TryGetProperty("before", out var beforeElem))
        {
            if (beforeElem.ValueKind != JsonValueKind.String)
            {
                return "before 必须是字符串";
            }

            var b = beforeElem.GetString()!;
            if (string.IsNullOrWhiteSpace(b) || b.Length > 64)
            {
                return "before 长度必须是 1–64";
            }
        }

        return null;
    }

    private static string? ValidateSpendSetLimits(JsonElement p)
    {
        if (CheckAllowedKeys(p, "limits") is { } extra)
        {
            return extra;
        }

        if (!p.TryGetProperty("limits", out var limObj) || limObj.ValueKind != JsonValueKind.Object)
        {
            return "limits 必须是对象";
        }

        if (CheckAllowedKeys(limObj, "daily", "monthly", "hourly") is { } limExtra)
        {
            return limExtra;
        }

        foreach (var name in new[] { "daily", "monthly", "hourly" })
        {
            if (!limObj.TryGetProperty(name, out var tObj) || tObj.ValueKind != JsonValueKind.Object)
            {
                return $"limits.{name} 必须是对象";
            }

            if (CheckAllowedKeys(tObj, "enabled", "limit_cny") is { } tExtra)
            {
                return tExtra;
            }

            if (!tObj.TryGetProperty("enabled", out var enElem) || enElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return $"limits.{name}.enabled 必须是布尔值";
            }

            if (!tObj.TryGetProperty("limit_cny", out var valElem) || !TryGetFiniteNumber(valElem, out var val) || val < 0d || val > 100_000d)
            {
                return $"limits.{name}.limit_cny 必须是 0–100000 的有限数字";
            }
        }

        return null;
    }

    private static string? ValidateSpendGrantOverride(JsonElement p)
    {
        if (CheckAllowedKeys(p, "reason", "hours", "extra_cny") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "reason", 1, 500, out _))
        {
            return "reason 必须是 1–500 字符的非空字符串";
        }

        var hasHours = p.TryGetProperty("hours", out var hoursElem);
        var hasExtra = p.TryGetProperty("extra_cny", out var extraElem);
        if (!hasHours && !hasExtra)
        {
            return "hours 和 extra_cny 至少提供一个";
        }

        if (hasHours && (!TryGetFiniteNumber(hoursElem, out var h) || h <= 0d || h > 720d))
        {
            return "hours 必须是大于 0 且不超过 720 的数字";
        }

        if (hasExtra && (!TryGetFiniteNumber(extraElem, out var e) || e <= 0d || e > 100_000d))
        {
            return "extra_cny 必须是大于 0 且不超过 100000 的数字";
        }

        return null;
    }

    private static string? ValidateModelsSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "tier", "config") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "tier", 1, 16, out var tier) || !ModelTiers.Contains(tier))
        {
            return "tier 必须是 triage、main 或 deep";
        }

        if (!p.TryGetProperty("config", out var cfgElem))
        {
            return "缺少 config 字段";
        }

        if (cfgElem.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (cfgElem.ValueKind != JsonValueKind.Object)
        {
            return "config 必须是对象或 null";
        }

        if (CheckAllowedKeys(cfgElem, "protocol", "base_url", "model", "key", "price", "use_system_proxy", "thinking_effort", "time_of_day_discount") is { } cfgExtra)
        {
            return cfgExtra;
        }

        if (cfgElem.TryGetProperty("time_of_day_discount", out var todElem) && todElem.ValueKind != JsonValueKind.Null)
        {
            if (todElem.ValueKind != JsonValueKind.Object)
            {
                return "time_of_day_discount 必须是对象或 null";
            }

            if (CheckAllowedKeys(todElem, "enabled", "off_peak_start_bjt", "off_peak_end_bjt", "off_peak_multiplier", "peak_multiplier") is { } todExtra)
            {
                return todExtra;
            }

            if (!todElem.TryGetProperty("enabled", out var enEl) || enEl.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return "time_of_day_discount.enabled 必须是布尔值";
            }

            if (todElem.TryGetProperty("off_peak_start_bjt", out var stEl)
                && (stEl.ValueKind != JsonValueKind.String
                    || !TimeOnly.TryParseExact(stEl.GetString()?.Trim(), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)))
            {
                return "off_peak_start_bjt 必须是 HH:mm 格式";
            }

            if (todElem.TryGetProperty("off_peak_end_bjt", out var endEl)
                && (endEl.ValueKind != JsonValueKind.String
                    || !TimeOnly.TryParseExact(endEl.GetString()?.Trim(), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)))
            {
                return "off_peak_end_bjt 必须是 HH:mm 格式";
            }

            if (todElem.TryGetProperty("off_peak_multiplier", out var omEl)
                && (!TryGetFiniteNumber(omEl, out var omVal) || omVal < 0.01d || omVal > 2.0d))
            {
                return "off_peak_multiplier 必须是 0.01–2.0 的有限数字";
            }

            if (todElem.TryGetProperty("peak_multiplier", out var pmEl)
                && (!TryGetFiniteNumber(pmEl, out var pmVal) || pmVal < 0.01d || pmVal > 2.0d))
            {
                return "peak_multiplier 必须是 0.01–2.0 的有限数字";
            }
        }

        if (cfgElem.TryGetProperty("thinking_effort", out var teElem))
        {
            if (teElem.ValueKind != JsonValueKind.String
                || teElem.GetString() is not ("default" or "none" or "low" or "medium" or "high"))
            {
                return "thinking_effort 必须是 default、none、low、medium 或 high";
            }
        }

        if (!TryGetNonEmptyString(cfgElem, "protocol", 1, 32, out var proto) || !ModelProtocols.Contains(proto))
        {
            return "protocol 必须是 openai_compatible 或 anthropic";
        }

        if (!TryGetNonEmptyString(cfgElem, "base_url", 1, 2048, out var baseUrl)
            || !IsAllowedModelBaseUrl(baseUrl))
        {
            return "base_url 只允许 https://，或本机回环地址（127.0.0.1、::1、localhost）的 http://";
        }

        if (!TryGetNonEmptyString(cfgElem, "model", 1, 256, out _))
        {
            return "model 必须是 1–256 字符的非空字符串";
        }

        if (!cfgElem.TryGetProperty("use_system_proxy", out var proxyElem) || proxyElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "use_system_proxy 必须是布尔值";
        }

        if (!cfgElem.TryGetProperty("price", out var priceElem) || priceElem.ValueKind != JsonValueKind.Object)
        {
            return "price 必须是对象";
        }

        if (CheckAllowedKeys(priceElem, "input_per_mtok_cny", "output_per_mtok_cny", "cached_input_per_mtok_cny", "reasoning_output_per_mtok_cny") is { } priceExtra)
        {
            return priceExtra;
        }

        if (priceElem.TryGetProperty("cached_input_per_mtok_cny", out var cInP)
            && cInP.ValueKind != JsonValueKind.Null
            && (!TryGetFiniteNumber(cInP, out var cInVal) || cInVal < 0d || cInVal > 100_000d))
        {
            return "cached_input_per_mtok_cny 必须是 0–100000 的有限数字或 null";
        }

        if (priceElem.TryGetProperty("reasoning_output_per_mtok_cny", out var rOutP)
            && rOutP.ValueKind != JsonValueKind.Null
            && (!TryGetFiniteNumber(rOutP, out var rOutVal) || rOutVal < 0d || rOutVal > 100_000d))
        {
            return "reasoning_output_per_mtok_cny 必须是 0–100000 的有限数字或 null";
        }

        if (!priceElem.TryGetProperty("input_per_mtok_cny", out var inP) || !TryGetFiniteNumber(inP, out var inVal) || inVal < 0d || inVal > 100_000d)
        {
            return "input_per_mtok_cny 必须是 0–100000 的有限数字";
        }

        if (!priceElem.TryGetProperty("output_per_mtok_cny", out var outP) || !TryGetFiniteNumber(outP, out var outVal) || outVal < 0d || outVal > 100_000d)
        {
            return "output_per_mtok_cny 必须是 0–100000 的有限数字";
        }

        if (!cfgElem.TryGetProperty("key", out var keyElem) || keyElem.ValueKind != JsonValueKind.Object)
        {
            return "key 必须是对象";
        }

        if (!TryGetNonEmptyString(keyElem, "action", 1, 16, out var action))
        {
            return "key.action 必填";
        }

        switch (action)
        {
            case "keep":
            case "clear":
                if (CheckAllowedKeys(keyElem, "action") is { } keepExtra)
                {
                    return keepExtra;
                }

                break;
            case "set":
                if (CheckAllowedKeys(keyElem, "action", "value") is { } setExtra)
                {
                    return setExtra;
                }

                if (!TryGetNonEmptyString(keyElem, "value", 1, 4096, out _))
                {
                    return "key.value 必须是非空字符串";
                }

                break;
            case "env":
                if (CheckAllowedKeys(keyElem, "action", "env_var") is { } envExtra)
                {
                    return envExtra;
                }

                if (!TryGetNonEmptyString(keyElem, "env_var", 1, 128, out var envVar) || !EnvVarRx.IsMatch(envVar))
                {
                    return "key.env_var 必须是合法的环境变量名";
                }

                break;
            default:
                return "key.action 必须是 keep、set、env 或 clear";
        }

        return null;
    }

    private static string? ValidateModelsFetch(JsonElement p)
    {
        if (CheckAllowedKeys(p, "protocol", "base_url", "api_key", "tier", "use_system_proxy") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "protocol", 1, 32, out var proto) || !ModelProtocols.Contains(proto))
        {
            return "protocol 必须是 openai_compatible 或 anthropic";
        }

        if (!TryGetNonEmptyString(p, "base_url", 1, 2048, out var baseUrl) || !IsAllowedModelBaseUrl(baseUrl))
        {
            return "base_url 只允许 https://，或本机回环地址（127.0.0.1、::1、localhost）的 http://";
        }

        if (p.TryGetProperty("api_key", out var keyEl)
            && keyEl.ValueKind != JsonValueKind.Null
            && (keyEl.ValueKind != JsonValueKind.String || keyEl.GetString() is not { Length: <= 4096 }))
        {
            return "api_key 必须是长度不超过 4096 的字符串";
        }

        if (p.TryGetProperty("tier", out var tierEl)
            && tierEl.ValueKind != JsonValueKind.Null
            && (tierEl.ValueKind != JsonValueKind.String || tierEl.GetString() is not { } t || !ModelTiers.Contains(t)))
        {
            return "tier 必须是 triage、main 或 deep";
        }

        if (p.TryGetProperty("use_system_proxy", out var proxyEl)
            && proxyEl.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "use_system_proxy 必须是布尔值";
        }

        return null;
    }

    private static string? ValidateModelsBalance(JsonElement p)
    {
        if (CheckAllowedKeys(p, "protocol", "base_url", "api_key", "tier", "use_system_proxy") is { } extra)
        {
            return extra;
        }

        var hasBaseUrl = p.TryGetProperty("base_url", out var urlEl) && urlEl.ValueKind != JsonValueKind.Null;
        if (hasBaseUrl)
        {
            if (urlEl.ValueKind != JsonValueKind.String
                || urlEl.GetString() is not { Length: >= 1 and <= 2048 } baseUrl
                || !IsAllowedModelBaseUrl(baseUrl))
            {
                return "base_url 只允许 https://，或本机回环地址（127.0.0.1、::1、localhost）的 http://";
            }

            if (!TryGetNonEmptyString(p, "protocol", 1, 32, out var proto) || !ModelProtocols.Contains(proto))
            {
                return "protocol 必须是 openai_compatible 或 anthropic";
            }
        }
        else
        {
            if (p.TryGetProperty("protocol", out var protoEl)
                && protoEl.ValueKind != JsonValueKind.Null
                && (protoEl.ValueKind != JsonValueKind.String || protoEl.GetString() is not { } proto || !ModelProtocols.Contains(proto)))
            {
                return "protocol 必须是 openai_compatible 或 anthropic";
            }

            if (!TryGetNonEmptyString(p, "tier", 1, 16, out var reqTier) || !ModelTiers.Contains(reqTier))
            {
                return "未提供 base_url 时，tier 必须是 triage、main 或 deep";
            }
        }

        if (p.TryGetProperty("api_key", out var keyEl)
            && keyEl.ValueKind != JsonValueKind.Null
            && (keyEl.ValueKind != JsonValueKind.String || keyEl.GetString() is not { Length: <= 4096 }))
        {
            return "api_key 必须是长度不超过 4096 的字符串";
        }

        if (p.TryGetProperty("tier", out var tierEl)
            && tierEl.ValueKind != JsonValueKind.Null
            && (tierEl.ValueKind != JsonValueKind.String || tierEl.GetString() is not { } t || !ModelTiers.Contains(t)))
        {
            return "tier 必须是 triage、main 或 deep";
        }

        if (p.TryGetProperty("use_system_proxy", out var proxyEl)
            && proxyEl.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "use_system_proxy 必须是布尔值";
        }

        return null;
    }

    private static string? ValidateReviewerSet(JsonElement p)
    {
        if (CheckAllowedKeys(
                p,
                "mode",
                "protocol",
                "base_url",
                "model",
                "key_action",
                "api_key",
                "key_env_var",
                "input_price_per_million_cny",
                "output_price_per_million_cny",
                "timeout_seconds",
                "use_system_proxy",
                "action_id") is { } extra)
        {
            return extra;
        }

        var mode = "set";
        if (p.TryGetProperty("mode", out var modeElem))
        {
            if (modeElem.ValueKind != JsonValueKind.String
                || modeElem.GetString() is not { } m
                || !ReviewerModes.Contains(m))
            {
                return "mode 必须是 set 或 off";
            }

            mode = m;
        }

        if (mode == "off")
        {
            if (CheckAllowedKeys(p, "mode", "action_id") is { } offExtra)
            {
                return offExtra ?? "invalid";
            }

            if (ValidateOptionalActionId(p) is { } offActionErr)
            {
                return offActionErr;
            }

            if (p.ValueKind == JsonValueKind.Undefined)
            {
                return null;
            }

            return null;
        }

        if (ValidateOptionalActionId(p) is { } reviewerActionErr)
        {
            return reviewerActionErr;
        }

        if (!TryGetNonEmptyString(p, "protocol", 1, 32, out var proto) || !ModelProtocols.Contains(proto))
        {
            return "protocol 必须是 openai_compatible 或 anthropic";
        }

        if (!TryGetNonEmptyString(p, "base_url", 1, 2048, out var baseUrl) || !IsAllowedModelBaseUrl(baseUrl))
        {
            return "base_url 只允许 https://，或本机回环地址（127.0.0.1、::1、localhost）的 http://";
        }

        if (!TryGetNonEmptyString(p, "model", 1, 256, out var model) || model.Any(c => c < 0x20 || c == 0x7F))
        {
            return "model 必须是 1–256 字符且不含控制字符的非空字符串";
        }

        if (!TryGetNonEmptyString(p, "key_action", 1, 16, out var keyAction) || !ReviewerKeyActions.Contains(keyAction))
        {
            return "key_action 必须是 set、env、keep 或 clear";
        }

        var hasApiKey = p.TryGetProperty("api_key", out _);
        var hasEnvVar = p.TryGetProperty("key_env_var", out _);
        switch (keyAction)
        {
            case "set":
                if (hasEnvVar)
                {
                    return "key_action 为 set 时禁止提供 key_env_var";
                }

                if (!TryGetNonEmptyString(p, "api_key", 1, 4096, out var apiKey) || apiKey.IndexOfAny(['\r', '\n', '\0']) >= 0)
                {
                    return "api_key 必须是 1–4096 字符且不含换行或空字符的非空字符串";
                }

                break;

            case "env":
                if (hasApiKey)
                {
                    return "key_action 为 env 时禁止提供 api_key";
                }

                if (!TryGetNonEmptyString(p, "key_env_var", 1, 128, out var envVar) || !EnvVarRx.IsMatch(envVar))
                {
                    return "key_env_var 必须是合法的环境变量名";
                }

                break;

            case "keep":
            case "clear":
                if (hasApiKey || hasEnvVar)
                {
                    return $"key_action 为 {keyAction} 时禁止提供 api_key 或 key_env_var";
                }

                break;
        }

        if (p.TryGetProperty("input_price_per_million_cny", out var inPriceElem)
            && (!TryGetFiniteNumber(inPriceElem, out var inPrice) || inPrice < 0d || inPrice > 100_000d))
        {
            return "input_price_per_million_cny 必须是 0–100000 的有限数字";
        }

        if (p.TryGetProperty("output_price_per_million_cny", out var outPriceElem)
            && (!TryGetFiniteNumber(outPriceElem, out var outPrice) || outPrice < 0d || outPrice > 100_000d))
        {
            return "output_price_per_million_cny 必须是 0–100000 的有限数字";
        }

        if (p.TryGetProperty("timeout_seconds", out var timeoutElem)
            && (!TryGetExactInt64(timeoutElem, out var timeout) || timeout < 1 || timeout > 20))
        {
            return "timeout_seconds 必须是 1–20 的整数";
        }

        if (p.TryGetProperty("use_system_proxy", out var proxyElem)
            && proxyElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "use_system_proxy 必须是布尔值";
        }

        return null;
    }

    /// <summary>
    /// 校验模型接口 Base URL（适用于 <c>models.set</c> 与 <c>reviewer.set</c>）：
    /// 只允许 <c>https://</c>，以及本机回环地址（<c>localhost</c>、<c>127.0.0.0/8</c>、<c>[::1]</c>）的 <c>http://</c>；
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

    // ------------------------------------------------------------------ 通用字段校验辅助

    private static bool TryGetNonEmptyString(JsonElement obj, string name, int minLen, int maxLen, out string value)
    {
        value = string.Empty;
        if (!obj.TryGetProperty(name, out var elem) || elem.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var s = elem.GetString()!;
        if (string.IsNullOrWhiteSpace(s) || s.Length < minLen || s.Length > maxLen)
        {
            return false;
        }

        value = s;
        return true;
    }

    private static bool TryGetExactInt64(JsonElement elem, out long value)
    {
        value = 0;
        if (elem.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        return elem.TryGetInt64(out value);
    }

    private static bool TryGetFiniteNumber(JsonElement elem, out double value)
    {
        value = 0;
        if (elem.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        return elem.TryGetDouble(out value) && double.IsFinite(value);
    }

    private static string? ValidateStringArray(JsonElement elem, int minItems, int maxItems, int minLen, int maxLen, string name)
    {
        if (elem.ValueKind != JsonValueKind.Array)
        {
            return $"{name} 必须是数组";
        }

        var count = 0;
        foreach (var item in elem.EnumerateArray())
        {
            count++;
            if (count > maxItems)
            {
                return $"{name} 最多 {maxItems} 项";
            }

            if (item.ValueKind != JsonValueKind.String)
            {
                return $"{name} 元素必须是字符串";
            }

            var s = item.GetString()!;
            if (s.Length < minLen || s.Length > maxLen)
            {
                return $"{name} 元素长度必须是 {minLen}–{maxLen}";
            }
        }

        return count < minItems ? $"{name} 至少需要 {minItems} 项" : null;
    }

    // EnvVarRegex attribute relocated below
    public static bool IsValidActionId(string? raw) =>
        !string.IsNullOrWhiteSpace(raw) && ActionIdRx.IsMatch(raw);

    private static string? ValidateOptionalActionId(JsonElement p)
    {
        if (!p.TryGetProperty("action_id", out var actElem))
        {
            return null;
        }

        if (actElem.ValueKind != JsonValueKind.String || !IsValidActionId(actElem.GetString()))
        {
            return "action_id 格式无效";
        }

        return null;
    }

    private static string? ValidateIntegrityAccept(JsonElement p)
    {
        if (CheckAllowedKeys(p, "action_id") is { } extra)
        {
            return extra;
        }

        return ValidateOptionalActionId(p);
    }

    private static string? ValidateWitnessSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "mode", "url", "method", "body", "proxy_url", "action_id") is { } extra)
        {
            return extra;
        }

        if (ValidateOptionalActionId(p) is { } actionErr)
        {
            return actionErr;
        }

        var mode = "set";
        if (p.TryGetProperty("mode", out var modeElem))
        {
            if (modeElem.ValueKind != JsonValueKind.String
                || modeElem.GetString() is not ("set" or "off"))
            {
                return "mode 必须是 set 或 off";
            }

            mode = modeElem.GetString()!;
        }

        if (mode == "off")
        {
            return CheckAllowedKeys(p, "mode", "action_id");
        }

        if (!TryGetNonEmptyString(p, "url", 1, 2048, out var url) || !IsAllowedStrictLoopbackOrHttpsUrl(url))
        {
            return "url 只允许 https://，或本机回环地址（127.0.0.1、[::1]、localhost）的 http://，且不能含 userinfo 或 # 片段";
        }

        if (p.TryGetProperty("method", out var methodElem))
        {
            if (methodElem.ValueKind != JsonValueKind.String
                || methodElem.GetString() is not ("GET" or "POST"))
            {
                return "method 必须是 GET 或 POST";
            }
        }

        if (p.TryGetProperty("body", out var bodyElem))
        {
            if (bodyElem.ValueKind != JsonValueKind.String
                || bodyElem.GetString() is not ("json" or "text"))
            {
                return "body 必须是 json 或 text";
            }
        }

        if (p.TryGetProperty("proxy_url", out var proxyElem) && proxyElem.ValueKind != JsonValueKind.Null)
        {
            if (proxyElem.ValueKind != JsonValueKind.String)
            {
                return "proxy_url 必须是字符串或 null";
            }

            var proxyUrl = proxyElem.GetString()!;
            if (!string.IsNullOrEmpty(proxyUrl) && !IsAllowedStrictLoopbackOrHttpsUrl(proxyUrl))
            {
                return "proxy_url 只允许 https://，或本机回环地址（127.0.0.1、[::1]、localhost）的 http://，且不能含 userinfo 或 # 片段";
            }
        }

        return null;
    }

    private static string? ValidateProxySet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "mode", "proxy_url", "action_id") is { } extra)
        {
            return extra;
        }

        if (ValidateOptionalActionId(p) is { } actionErr)
        {
            return actionErr;
        }

        var mode = "set";
        if (p.TryGetProperty("mode", out var modeElem))
        {
            if (modeElem.ValueKind != JsonValueKind.String
                || modeElem.GetString() is not ("set" or "off"))
            {
                return "mode 必须是 set 或 off";
            }

            mode = modeElem.GetString()!;
        }

        if (mode == "off")
        {
            return CheckAllowedKeys(p, "mode", "action_id");
        }

        if (!TryGetNonEmptyString(p, "proxy_url", 1, 2048, out var proxyUrl) || !IsAllowedStrictLoopbackOrHttpsUrl(proxyUrl))
        {
            return "proxy_url 只允许 https://，或本机回环地址（127.0.0.1、[::1]、localhost）的 http://，且不能含 userinfo 或 # 片段";
        }

        return null;
    }

    /// <summary>
    /// 严格校验机外见证 URL 与显式代理 URL（对齐 <c>ui/src/validation/baseUrl.ts</c>）：
    /// 只允许 <c>https://</c>，以及严格原文匹配 <c>127.0.0.1</c>、<c>[::1]</c>、<c>localhost</c> 的 <c>http://</c>；
    /// 拒绝 userinfo（<c>@</c>）、<c>#</c> 片段、反斜杠、空白、控制字符及非常规回环写法（如 <c>127.0.0.2</c>、<c>127.1</c>）。
    /// </summary>
    public static bool IsAllowedStrictLoopbackOrHttpsUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length == 0 || trimmed.Length > 2048)
        {
            return false;
        }

        foreach (var c in trimmed)
        {
            if (char.IsWhiteSpace(c)
                || char.IsControl(c)
                || c == '\\'
                || (c >= '\u200B' && c <= '\u200F')
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\uFEFF')
            {
                return false;
            }
        }

        var m = StrictUrlRx.Match(trimmed);
        if (!m.Success)
        {
            return false;
        }

        var scheme = m.Groups[1].Value;
        var authority = m.Groups[2].Value;
        var rest = m.Groups[3].Value;
        if (authority.Contains('@', StringComparison.Ordinal) || rest.Contains('#', StringComparison.Ordinal))
        {
            return false;
        }

        var hp = AuthorityHostPortRx.Match(authority);
        if (!hp.Success)
        {
            return false;
        }

        var rawHost = hp.Groups[1].Value;
        if (hp.Groups[2].Success && (!int.TryParse(hp.Groups[2].Value, out var port) || port < 1 || port > 65535))
        {
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment)
            || string.IsNullOrEmpty(uri.Host)
            || uri.HostNameType == UriHostNameType.Unknown)
        {
            return false;
        }

        if (string.Equals(scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(rawHost, "127.0.0.1", StringComparison.Ordinal)
            || string.Equals(rawHost, "[::1]", StringComparison.Ordinal)
            || string.Equals(rawHost, "localhost", StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------ M6-4：出站代理规则、技能系统与成果交付参数校验

    private static string? ValidateNetProxyRulesSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "platform_allowlist", "sandbox_blocklist", "allowed_ports", "action_id") is { } extra)
        {
            return extra;
        }

        if (ValidateOptionalActionId(p) is { } actionErr)
        {
            return actionErr;
        }

        var hasAnyRule = false;
        if (p.TryGetProperty("platform_allowlist", out var allowElem))
        {
            hasAnyRule = true;
            if (ValidateDomainArray(allowElem, "platform_allowlist") is { } err)
            {
                return err;
            }
        }

        if (p.TryGetProperty("sandbox_blocklist", out var blockElem))
        {
            hasAnyRule = true;
            if (ValidateDomainArray(blockElem, "sandbox_blocklist") is { } err)
            {
                return err;
            }
        }

        if (p.TryGetProperty("allowed_ports", out var portsElem))
        {
            hasAnyRule = true;
            if (portsElem.ValueKind != JsonValueKind.Array)
            {
                return "allowed_ports 必须是整数数组";
            }

            var count = 0;
            foreach (var item in portsElem.EnumerateArray())
            {
                count++;
                if (count > 16)
                {
                    return "allowed_ports 最多包含 16 个端口";
                }

                if (!TryGetExactInt64(item, out var port) || port < 1 || port > 65535)
                {
                    return "allowed_ports 中每个端口必须是 1–65535 的整数";
                }
            }

            if (count == 0)
            {
                return "allowed_ports 不能为空数组";
            }
        }

        return hasAnyRule ? null : "至少需要提供 platform_allowlist、sandbox_blocklist 或 allowed_ports 之一";
    }

    private static string? ValidateDomainArray(JsonElement arr, string fieldName)
    {
        if (arr.ValueKind != JsonValueKind.Array)
        {
            return $"{fieldName} 必须是域名字符串数组";
        }

        var count = 0;
        foreach (var item in arr.EnumerateArray())
        {
            count++;
            if (count > 512)
            {
                return $"{fieldName} 最多包含 512 条域名";
            }

            if (item.ValueKind != JsonValueKind.String)
            {
                return $"{fieldName} 的每一项都必须是字符串";
            }

            var raw = item.GetString()!;
            if (!IsValidProxyDomainRule(raw))
            {
                return $"{fieldName} 包含非法域名规则";
            }
        }

        return null;
    }

    public static bool IsValidProxyDomainRule(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var s = raw.Trim();
        if (s.Length is < 1 or > 255)
        {
            return false;
        }

        foreach (var c in s)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                return false;
            }
        }

        if (s.StartsWith("*.", StringComparison.Ordinal))
        {
            s = s[2..];
        }

        if (s.Length == 0 || s.StartsWith('.') || s.EndsWith('.') || s.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        if (s.Contains("://", StringComparison.Ordinal)
            || s.Contains('/')
            || s.Contains('\\')
            || s.Contains(':')
            || s.Contains('@')
            || s.Contains('*'))
        {
            return false;
        }

        var labels = s.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63 || label.StartsWith('-') || label.EndsWith('-'))
            {
                return false;
            }

            foreach (var c in label)
            {
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static string? ValidateSkillsList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "status", "name", "limit") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("status", out var stElem))
        {
            if (stElem.ValueKind != JsonValueKind.String || !SkillStatuses.Contains(stElem.GetString()!))
            {
                return "status 必须是 active、pending_approval 或 archived";
            }
        }

        if (p.TryGetProperty("name", out var nElem))
        {
            if (nElem.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(nElem.GetString()) || nElem.GetString()!.Length > 64)
            {
                return "name 必须是 1–64 字符的非空字符串";
            }
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 200)
            {
                return "limit 必须是 1–200 的整数";
            }
        }

        return null;
    }

    private static string? ValidateSkillsGet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "skill_id", "name") is { } extra)
        {
            return extra;
        }

        var hasId = p.TryGetProperty("skill_id", out var idElem);
        var hasName = p.TryGetProperty("name", out var nElem);
        if (!hasId && !hasName)
        {
            return "需要提供 skill_id 或 name";
        }

        if (hasId && (idElem.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(idElem.GetString()) || idElem.GetString()!.Length > 64))
        {
            return "skill_id 必须是 1–64 字符的非空字符串";
        }

        if (hasName && (nElem.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(nElem.GetString()) || nElem.GetString()!.Length > 64))
        {
            return "name 必须是 1–64 字符的非空字符串";
        }

        return null;
    }

    private static string? ValidateSkillsLedger(JsonElement p)
    {
        if (CheckAllowedKeys(p, "skill_id", "name", "limit") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("skill_id", out var idElem))
        {
            if (idElem.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(idElem.GetString()) || idElem.GetString()!.Length > 64)
            {
                return "skill_id 必须是 1–64 字符的非空字符串";
            }
        }

        if (p.TryGetProperty("name", out var nElem))
        {
            if (nElem.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(nElem.GetString()) || nElem.GetString()!.Length > 64)
            {
                return "name 必须是 1–64 字符的非空字符串";
            }
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 200)
            {
                return "limit 必须是 1–200 的整数";
            }
        }

        return null;
    }

    private static string? ValidateDeliverablesList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "status", "limit") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("status", out var stElem))
        {
            if (stElem.ValueKind != JsonValueKind.String || !DeliverableStatuses.Contains(stElem.GetString()!))
            {
                return "status 必须是 pending、delivered、rejected 或 invalidated";
            }
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 100)
            {
                return "limit 必须是 1–100 的整数";
            }
        }

        return null;
    }

    private static string? ValidateIdWithOptionalReason(JsonElement p, string idKey)
    {
        if (CheckAllowedKeys(p, idKey, "reason") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, idKey, 1, 64, out _))
        {
            return $"{idKey} 必须是 1–64 字符的非空字符串";
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 500 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 500 字";
            }
        }

        return null;
    }

    private static string? ValidateVdFrame(JsonElement p)
    {
        if (CheckAllowedKeys(p, "max_width") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("max_width", out var mwElem))
        {
            if (!TryGetExactInt64(mwElem, out var mw) || mw < 320 || mw > 1920)
            {
                return "max_width 必须是 320–1920 的整数";
            }
        }

        return null;
    }

    private static string? ValidateVdOptionalReason(JsonElement p)
    {
        if (CheckAllowedKeys(p, "reason") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 200 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 200 字";
            }
        }

        return null;
    }

    private static string? ValidateAuditList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "limit", "offset", "action", "outcome", "since") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 200)
            {
                return "limit 必须是 1–200 的整数";
            }
        }

        if (p.TryGetProperty("offset", out var offElem))
        {
            if (!TryGetExactInt64(offElem, out var off) || off < 0 || off > int.MaxValue)
            {
                return "offset 必须是 >= 0 的整数";
            }
        }

        if (p.TryGetProperty("action", out var actElem))
        {
            if (actElem.ValueKind != JsonValueKind.String)
            {
                return "action 必须是字符串";
            }

            var act = actElem.GetString()!;
            if (string.IsNullOrWhiteSpace(act) || act.Length > 64 || act.Any(char.IsControl))
            {
                return "action 必须是 1–64 字符且不含控制字符的非空字符串";
            }
        }

        if (p.TryGetProperty("outcome", out var outElem))
        {
            if (outElem.ValueKind != JsonValueKind.String)
            {
                return "outcome 必须是字符串";
            }

            var outcome = outElem.GetString()!;
            if (string.IsNullOrWhiteSpace(outcome) || outcome.Length > 64 || outcome.Any(char.IsControl))
            {
                return "outcome 必须是 1–64 字符且不含控制字符的非空字符串";
            }
        }

        if (p.TryGetProperty("since", out var sinceElem))
        {
            if (sinceElem.ValueKind != JsonValueKind.String)
            {
                return "since 必须是 ISO-8601 时间字符串";
            }

            var since = sinceElem.GetString()!;
            if (string.IsNullOrWhiteSpace(since)
                || since.Length > 64
                || since.Any(char.IsControl)
                || !since.Contains('T', StringComparison.Ordinal)
                || !DateTimeOffset.TryParse(since, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out _))
            {
                return "since 必须是合法的 ISO-8601 时间戳";
            }
        }

        return null;
    }

    private static string? ValidateRulesSetEnabled(JsonElement p)
    {
        if (CheckAllowedKeys(p, "rule_id", "enabled", "action_id") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "rule_id", 1, 128, out var ruleId) || ruleId.Any(char.IsControl))
        {
            return "rule_id 必须是 1–128 字符且不含控制字符的非空字符串";
        }

        if (!p.TryGetProperty("enabled", out var enElem) || enElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "enabled 必须是布尔值";
        }

        return ValidateOptionalActionId(p);
    }

    private static string? ValidateRulesDelete(JsonElement p)
    {
        if (CheckAllowedKeys(p, "rule_id", "action_id") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "rule_id", 1, 128, out var ruleId) || ruleId.Any(char.IsControl))
        {
            return "rule_id 必须是 1–128 字符且不含控制字符的非空字符串";
        }

        return ValidateOptionalActionId(p);
    }

    private static string? ValidateMemoryList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "layer", "tainted", "query", "limit", "offset") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("layer", out var layerElem))
        {
            if (layerElem.ValueKind != JsonValueKind.String || !MemoryLayers.Contains(layerElem.GetString()!))
            {
                return "layer 必须是 core、episodic 或 semantic";
            }
        }

        if (p.TryGetProperty("tainted", out var taintedElem))
        {
            if (taintedElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return "tainted 必须是布尔值";
            }
        }

        if (p.TryGetProperty("query", out var qElem))
        {
            if (qElem.ValueKind != JsonValueKind.String)
            {
                return "query 必须是字符串";
            }

            var q = qElem.GetString()!;
            if (q.Length > 200 || q.Any(char.IsControl))
            {
                return "query 不得含控制字符且不超过 200 字";
            }
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 200)
            {
                return "limit 必须是 1–200 的整数";
            }
        }

        if (p.TryGetProperty("offset", out var offElem))
        {
            if (!TryGetExactInt64(offElem, out var off) || off < 0 || off > int.MaxValue)
            {
                return "offset 必须是 >= 0 的整数";
            }
        }

        return null;
    }

    private static string? ValidateMemoryHistory(JsonElement p)
    {
        if (CheckAllowedKeys(p, "limit") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 50)
            {
                return "limit 必须是 1–50 的整数";
            }
        }

        return null;
    }

    private static string? ValidateMemoryRollback(JsonElement p)
    {
        if (CheckAllowedKeys(p, "commit", "reason") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "commit", 7, 40, out var commit) || !CommitHashRx.IsMatch(commit))
        {
            return "commit 必须是 7–40 位十六进制提交哈希";
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 200 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 200 字";
            }
        }

        return null;
    }

    private static string? ValidateGamesSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "custom_processes") is { } extra)
        {
            return extra;
        }

        if (!p.TryGetProperty("custom_processes", out var arrElem) || arrElem.ValueKind != JsonValueKind.Array)
        {
            return "custom_processes 必须是字符串数组";
        }

        var count = 0;
        foreach (var item in arrElem.EnumerateArray())
        {
            count++;
            if (count > 100)
            {
                return "custom_processes 最多 100 项";
            }

            if (item.ValueKind != JsonValueKind.String)
            {
                return "custom_processes 元素必须是字符串";
            }

            var proc = item.GetString()!;
            if (!IsAllowedGameProcessName(proc))
            {
                return $"custom_processes 包含非法或系统进程名: {proc}";
            }
        }

        return null;
    }

    /// <summary>校验游戏自定义进程名：仅允许合法 `.exe` 进程名，拒绝路径、通配符、控制字符、空白以及系统/闲思关键进程。</summary>
    public static bool IsAllowedGameProcessName(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw.Length < 5 || raw.Length > 64)
        {
            return false;
        }

        if (raw.Contains("..", StringComparison.Ordinal) || !GameProcessNameRx.IsMatch(raw))
        {
            return false;
        }

        return !ForbiddenSystemProcesses.Contains(raw);
    }

    private static string? ValidateBiliVideoPublish(JsonElement p)
    {
        if (CheckAllowedKeys(p, "card_id", "draft_id", "action", "reason") is { } extra)
        {
            return extra;
        }

        var hasCardId = p.TryGetProperty("card_id", out _);
        var hasDraftId = p.TryGetProperty("draft_id", out _);
        if (!hasCardId && !hasDraftId)
        {
            return "card_id 或 draft_id 至少需要提供一项";
        }

        if (hasCardId && (!TryGetNonEmptyString(p, "card_id", 1, 128, out var cardId) || cardId.Any(char.IsControl)))
        {
            return "card_id 必须是 1–128 字的无控制字符字符串";
        }

        if (hasDraftId && (!TryGetNonEmptyString(p, "draft_id", 1, 128, out var draftId) || draftId.Any(char.IsControl)))
        {
            return "draft_id 必须是 1–128 字的无控制字符字符串";
        }

        if (p.TryGetProperty("action", out var actElem))
        {
            if (actElem.ValueKind != JsonValueKind.String
                || actElem.GetString() is not ("approve" or "reject" or "publish"))
            {
                return "action 必须是 approve、reject 或 publish";
            }
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 200 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 200 字";
            }
        }

        return null;
    }

    private static string? ValidateMemoryStagedList(JsonElement p)
    {
        if (CheckAllowedKeys(p, "limit", "status", "platform", "origin") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("limit", out var limElem))
        {
            if (!TryGetExactInt64(limElem, out var l) || l < 1 || l > 100)
            {
                return "limit 必须是 1–100 的整数";
            }
        }

        if (p.TryGetProperty("status", out var stElem))
        {
            if (stElem.ValueKind != JsonValueKind.String
                || stElem.GetString() is not ("pending" or "approved" or "rejected" or "all"))
            {
                return "status 必须是 pending、approved、rejected 或 all";
            }
        }

        if (p.TryGetProperty("platform", out _))
        {
            if (!TryGetNonEmptyString(p, "platform", 1, 64, out var plat) || plat.Any(char.IsControl))
            {
                return "platform 必须是 1–64 字的无控制字符非空字符串";
            }
        }

        if (p.TryGetProperty("origin", out var origElem))
        {
            if (origElem.ValueKind != JsonValueKind.String
                || origElem.GetString() is not ("all" or "external_social" or "local_reflection"))
            {
                return "origin 必须是 all、external_social 或 local_reflection";
            }
        }

        return null;
    }

    private static string? ValidateMemoryStagedApprove(JsonElement p)
    {
        if (CheckAllowedKeys(p, "id", "ids", "reason") is { } extra)
        {
            return extra;
        }

        var hasId = p.TryGetProperty("id", out _);
        var hasIds = p.TryGetProperty("ids", out var idsElem);
        if (hasId == hasIds)
        {
            return "必须且只能提供 id 或 ids 中的一项";
        }

        if (hasId)
        {
            if (!TryGetNonEmptyString(p, "id", 1, 128, out var id) || id.Any(char.IsControl))
            {
                return "id 必须是 1–128 字的无控制字符字符串";
            }
        }
        else
        {
            if (idsElem.ValueKind != JsonValueKind.Array)
            {
                return "ids 必须是字符串数组";
            }

            var count = 0;
            foreach (var item in idsElem.EnumerateArray())
            {
                count++;
                if (count > 1)
                {
                    return "反社工护栏：memory.staged.approve 禁止批量批准，每次仅允许批准 1 条";
                }

                if (item.ValueKind != JsonValueKind.String)
                {
                    return "ids 元素必须是字符串";
                }

                var s = item.GetString()!;
                if (string.IsNullOrWhiteSpace(s) || s.Length > 128 || s.Any(char.IsControl))
                {
                    return "ids 元素必须是 1–128 字的无控制字符字符串";
                }
            }

            if (count == 0)
            {
                return "ids 不能为空";
            }
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 200 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 200 字";
            }
        }

        return null;
    }

    private static string? ValidateMemoryStagedReject(JsonElement p)
    {
        if (CheckAllowedKeys(p, "id", "ids", "reason") is { } extra)
        {
            return extra;
        }

        var hasId = p.TryGetProperty("id", out _);
        var hasIds = p.TryGetProperty("ids", out var idsElem);
        if (hasId == hasIds)
        {
            return "必须且只能提供 id 或 ids 中的一项";
        }

        if (hasId)
        {
            if (!TryGetNonEmptyString(p, "id", 1, 128, out var id) || id.Any(char.IsControl))
            {
                return "id 必须是 1–128 字的无控制字符字符串";
            }
        }
        else
        {
            if (idsElem.ValueKind != JsonValueKind.Array)
            {
                return "ids 必须是字符串数组";
            }

            var count = 0;
            foreach (var item in idsElem.EnumerateArray())
            {
                count++;
                if (count > 50)
                {
                    return "ids 最多 50 项";
                }

                if (item.ValueKind != JsonValueKind.String)
                {
                    return "ids 元素必须是字符串";
                }

                var s = item.GetString()!;
                if (string.IsNullOrWhiteSpace(s) || s.Length > 128 || s.Any(char.IsControl))
                {
                    return "ids 元素必须是 1–128 字的无控制字符字符串";
                }
            }

            if (count == 0)
            {
                return "ids 不能为空";
            }
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 200 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 200 字";
            }
        }

        return null;
    }

    private static string? ValidatePersonaPublicSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "content", "reason") is { } extra)
        {
            return extra;
        }

        if (!p.TryGetProperty("content", out var contentElem) || contentElem.ValueKind != JsonValueKind.String)
        {
            return "content 必须是字符串";
        }

        var content = contentElem.GetString()!;
        if (content.Length > 32_768)
        {
            return "content 不得超过 32768 字";
        }

        if (content.Contains('\0'))
        {
            return "content 不得包含 NUL 控制字符";
        }

        if (p.TryGetProperty("reason", out var rElem))
        {
            if (rElem.ValueKind != JsonValueKind.String)
            {
                return "reason 必须是字符串";
            }

            var reason = rElem.GetString()!;
            if (reason.Length > 200 || reason.Any(char.IsControl))
            {
                return "reason 不得含控制字符且不超过 200 字";
            }
        }

        return null;
    }

    private static string? ValidateTranslateText(JsonElement p)
    {
        if (CheckAllowedKeys(p, "text", "target_lang") is { } extra)
        {
            return extra;
        }

        if (!p.TryGetProperty("text", out var textElem) || textElem.ValueKind != JsonValueKind.String)
        {
            return "text 必须是字符串";
        }

        var text = textElem.GetString()!;
        if (string.IsNullOrWhiteSpace(text) || text.Length > 8000)
        {
            return "text 必须是 1–8000 字的非空字符串";
        }

        if (text.Contains('\0'))
        {
            return "text 不得包含 NUL 控制字符";
        }

        if (p.TryGetProperty("target_lang", out var langElem))
        {
            if (langElem.ValueKind != JsonValueKind.String)
            {
                return "target_lang 必须是字符串";
            }

            var lang = langElem.GetString()!;
            if (!string.Equals(lang, "zh-CN", StringComparison.Ordinal))
            {
                return "target_lang 目前仅支持 zh-CN";
            }
        }

        return null;
    }

    public static bool IsAllowedQqLoopbackWsUrl(string? wsUrl)
    {
        if (string.IsNullOrWhiteSpace(wsUrl) || wsUrl.Length > 512)
        {
            return false;
        }

        if (wsUrl != wsUrl.Trim() || wsUrl.Any(char.IsControl))
        {
            return false;
        }

        if (!wsUrl.StartsWith("ws://127.0.0.1:", StringComparison.OrdinalIgnoreCase)
            && !wsUrl.StartsWith("ws://[::1]:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!Uri.TryCreate(wsUrl, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.Equals(uri.Scheme, "ws", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        {
            return false;
        }

        if (uri.IsDefaultPort || uri.Port is < 1 or > 65535)
        {
            return false;
        }

        return string.Equals(uri.Host, "127.0.0.1", StringComparison.Ordinal)
            || string.Equals(uri.Host, "[::1]", StringComparison.Ordinal);
    }

    private static string? ValidateQqConfigSet(JsonElement p)
    {
        if (CheckAllowedKeys(p, "bot_qq", "owner_qq", "ws_url", "token", "allowed_groups", "friend_request_policy") is { } extra)
        {
            return extra;
        }

        if (p.TryGetProperty("bot_qq", out var botElem))
        {
            if (!TryGetExactInt64(botElem, out var botQq) || botQq < 1)
            {
                return "bot_qq 必须是正整数";
            }
        }

        if (p.TryGetProperty("owner_qq", out var ownerElem))
        {
            if (!TryGetExactInt64(ownerElem, out var ownerQq) || ownerQq < 1)
            {
                return "owner_qq 必须是正整数";
            }
        }

        if (p.TryGetProperty("ws_url", out var wsElem))
        {
            if (wsElem.ValueKind != JsonValueKind.String || !IsAllowedQqLoopbackWsUrl(wsElem.GetString()))
            {
                return "ws_url 仅允许 ws://127.0.0.1:<port> 或 ws://[::1]:<port>（拒绝 localhost、非回环与 wss）";
            }
        }

        if (p.TryGetProperty("token", out var tokenElem))
        {
            if (tokenElem.ValueKind != JsonValueKind.String)
            {
                return "token 必须是字符串";
            }

            var token = tokenElem.GetString()!;
            if (token.Length > 512 || token.Any(char.IsControl))
            {
                return "token 长度不得超过 512 且不得含控制字符";
            }
        }

        if (p.TryGetProperty("allowed_groups", out var groupsElem))
        {
            if (groupsElem.ValueKind != JsonValueKind.Array)
            {
                return "allowed_groups 必须是数组";
            }

            var count = 0;
            foreach (var item in groupsElem.EnumerateArray())
            {
                count++;
                if (count > 64)
                {
                    return "allowed_groups 最多 64 个群号";
                }

                if (TryGetExactInt64(item, out var groupId))
                {
                    if (groupId < 1)
                    {
                        return "allowed_groups 群号必须是正整数";
                    }
                }
                else if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString()!;
                    if (s.Length is < 1 or > 32
                        || s.Any(char.IsControl)
                        || !long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                        || parsed < 1)
                    {
                        return "allowed_groups 字符串元素必须是正整数群号";
                    }
                }
                else
                {
                    return "allowed_groups 元素必须是正整数或纯数字字符串";
                }
            }
        }

        if (p.TryGetProperty("friend_request_policy", out var policyElem))
        {
            if (policyElem.ValueKind != JsonValueKind.String
                || policyElem.GetString() is not ("card" or "deny"))
            {
                return "friend_request_policy 必须是 card 或 deny";
            }
        }

        return null;
    }

    private static string? ValidateQqResetCircuit(JsonElement p)
    {
        if (CheckAllowedKeys(p, "action_id") is { } extra)
        {
            return extra;
        }

        return ValidateOptionalActionId(p);
    }

    private static string? ValidateQqFriendRequestDecide(JsonElement p)
    {
        if (CheckAllowedKeys(p, "request_id", "approve") is { } extra)
        {
            return extra;
        }

        if (!TryGetNonEmptyString(p, "request_id", 1, 128, out _))
        {
            return "request_id 必须是 1–128 字的非空无控制字符字符串";
        }

        if (!p.TryGetProperty("approve", out var approveElem)
            || approveElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return "approve 必须是布尔值";
        }

        return null;
    }

    // EnvVarRegex attribute relocated below
    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex EnvVarRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex ActionIdRegex();

    [GeneratedRegex(@"^(https?)://([^/?#]*)(.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StrictUrlRegex();

    [GeneratedRegex(@"^(\[[0-9A-Fa-f:.]+\]|[^:\[\]]+)(?::(\d{1,5}))?$", RegexOptions.CultureInvariant)]
    private static partial Regex AuthorityHostPortRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{7,40}$", RegexOptions.CultureInvariant)]
    private static partial Regex CommitHashRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GameProcessNameRegex();
}
