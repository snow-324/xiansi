using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private ToolOutcome ApProxyGet()
    {
        var view = _explicitProxyStore.GetView();
        return ToolOutcome.Ok(new JsonObject
        {
            ["configured"] = view.Configured,
            ["proxy_url"] = view.ProxyDisplay,
        });
    }

    private ToolOutcome ApProxySet(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite("proxy") is { } integrityDeny)
        {
            return integrityDeny;
        }

        if (CheckElevatedConfirmation("proxy.set", "修改 Guard 显式出站代理配置", actionId: a.OptStr("action_id")) is { } elevDeny)
        {
            return elevDeny;
        }

        var mode = a.OptStr("mode") ?? "set";
        if (mode == "off")
        {
            if (a.Has("proxy_url"))
            {
                return ToolOutcome.Denied("invalid_args", "off mode forbids proxy_url");
            }

            _explicitProxyStore.Clear();
            var (_, guardHashOff) = GuardConfigFile.Load(_settings.ConfigPath);
            using (var tx = _db.Begin())
            {
                UpdateCompositeConfigBaseline(tx, guardHashOff);
                _audit.Append(tx, "proxy_config_changed", ShellActor, new { action = "off", configured = false });
                tx.Commit();
                _audit.FlushAnchor();
            }

            EmitCheckpoint("proxy.set", flushRemoteImmediately: false);
            return ApProxyGet();
        }

        var rawProxy = a.OptStr("proxy_url");
        if (string.IsNullOrWhiteSpace(rawProxy))
        {
            return ToolOutcome.Denied("invalid_args", "arg_missing: proxy_url");
        }

        // 复用 WitnessPolicy 的严格代理 URL 校验（拒绝 userinfo、# 片段、控制字符与非 http/https）
        var check = WitnessPolicy.ValidateRemoteConfig("https://127.0.0.1/", "POST", "json", rawProxy);
        if (!check.Ok || check.NormalizedProxyUrl == null || check.ProxyDisplay == null)
        {
            return ToolOutcome.Denied("invalid_args", check.Error ?? "invalid_proxy_url");
        }

        _explicitProxyStore.Save(check.NormalizedProxyUrl, check.ProxyDisplay);
        var (_, guardHash) = GuardConfigFile.Load(_settings.ConfigPath);
        using (var tx = _db.Begin())
        {
            UpdateCompositeConfigBaseline(tx, guardHash);
            _audit.Append(tx, "proxy_config_changed", ShellActor, new { action = "set", configured = true, proxy_url = check.ProxyDisplay });
            tx.Commit();
            _audit.FlushAnchor();
        }

        EmitCheckpoint("proxy.set", flushRemoteImmediately: false);
        return ApProxyGet();
    }

    private ToolOutcome ApConfirmGetAction(ToolArgs a)
    {
        if (_svc.ElevatedConfirmation is not StoreBackedElevatedConfirmationVerifier verifier)
        {
            return ToolOutcome.Denied("elevation_store_unavailable");
        }

        var actionId = a.Str("action_id");
        var rec = verifier.Store.Get(actionId);
        if (rec == null)
        {
            return ToolOutcome.Denied("action_not_found");
        }

        var status = rec.Consumed
            ? "consumed"
            : Now > rec.ExpiresAt
                ? "expired"
                : rec.Confirmed ? "confirmed" : "pending";

        return ToolOutcome.Ok(new JsonObject
        {
            ["action_id"] = rec.ActionId,
            ["action"] = rec.Action,
            ["summary"] = rec.Summary,
            ["config_hash"] = rec.ConfigHash,
            ["expires_at"] = rec.ExpiresAt.ToString("O"),
            ["status"] = status,
        });
    }

    /// <summary>
    /// 提权确认窗口提交确认（ADR-036 S9）：
    /// 必须由通道层经 <see cref="ICallerTokenInspector"/>（<c>ImpersonateNamedPipeClient</c> + <c>OpenThreadToken(openAsSelf:true)</c>）
    /// 核验 <c>TokenElevation == true</c>、<c>IntegrityRid &gt;= 0x3000</c> 与 <c>UserSid == InstalledUserSid</c>。
    /// 普通审批通道直接调用时不提供提权令牌校验器，一律拒绝。
    /// </summary>
    public ToolOutcome ApproveConfirmSubmit(string actionId, ICallerTokenInspector inspector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actionId);
        ArgumentNullException.ThrowIfNull(inspector);

        lock (_gate)
        {
            if (_svc.ElevatedConfirmation is not StoreBackedElevatedConfirmationVerifier verifier)
            {
                return ToolOutcome.Denied("elevation_store_unavailable");
            }

            var res = verifier.Store.SubmitConfirmation(actionId, inspector);
            AuditNow("elevated_confirm_submit", "confirm", new { action_id = actionId, ok = res.Ok, code = res.Code });
            if (!res.Ok)
            {
                return ToolOutcome.Denied(res.Code, res.Detail);
            }

            return ToolOutcome.Ok(new JsonObject
            {
                ["action_id"] = actionId,
                ["confirmed"] = true,
            });
        }
    }
}
