using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;

namespace Xiansi.Guard.Platform;

/// <summary>管道客户端线程令牌核验事实（ADR-036 S9）。</summary>
public sealed record CallerTokenFacts(
    string UserSid,
    bool IsElevated,
    uint IntegrityRid);

/// <summary>提权令牌检查抽象（生产经 ImpersonateNamedPipeClient + OpenThreadToken(openAsSelf:true)，测试注入替身零 UAC）。</summary>
public interface ICallerTokenInspector
{
    bool TryInspectCaller(out CallerTokenFacts? facts, out string? error);
}

public sealed unsafe class Win32PipeTokenInspector(SafeHandle pipeHandle) : ICallerTokenInspector
{
    public bool TryInspectCaller(out CallerTokenFacts? facts, out string? error)
    {
        facts = null;
        error = null;
        var addedRef = false;
        var impersonated = false;
        try
        {
            pipeHandle.DangerousAddRef(ref addedRef);
            var hPipe = new HANDLE((void*)pipeHandle.DangerousGetHandle());
            if (!PInvoke.ImpersonateNamedPipeClient(hPipe))
            {
                error = $"impersonate_failed:{Marshal.GetLastPInvokeError()}";
                return false;
            }

            impersonated = true;
            HANDLE hToken = HANDLE.Null;
            if (!PInvoke.OpenThreadToken(PInvoke.GetCurrentThread(), TOKEN_ACCESS_MASK.TOKEN_QUERY, true, &hToken))
            {
                error = $"open_thread_token_failed:{Marshal.GetLastPInvokeError()}";
                return false;
            }

            try
            {
                var sid = GetUserSid(hToken);
                var elevated = GetIsElevated(hToken);
                var rid = GetIntegrityRid(hToken);
                facts = new CallerTokenFacts(sid, elevated, rid);
                return true;
            }
            finally
            {
                PInvoke.CloseHandle(hToken);
            }
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name;
            return false;
        }
        finally
        {
            if (impersonated)
            {
                PInvoke.RevertToSelf();
            }

            if (addedRef)
            {
                pipeHandle.DangerousRelease();
            }
        }
    }

    private static byte[] QueryTokenInfo(HANDLE hToken, TOKEN_INFORMATION_CLASS cls)
    {
        uint needed = 0;
        PInvoke.GetTokenInformation(hToken, cls, null, 0, &needed);
        if (needed == 0)
        {
            throw new IOException($"GetTokenInformation({cls}) len=0");
        }

        var buf = new byte[needed];
        fixed (byte* p = buf)
        {
            if (!PInvoke.GetTokenInformation(hToken, cls, p, needed, &needed))
            {
                throw new IOException($"GetTokenInformation({cls}) failed: {Marshal.GetLastPInvokeError()}");
            }
        }

        return buf;
    }

    private static string GetUserSid(HANDLE hToken)
    {
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenUser);
        fixed (byte* p = buf)
        {
            var tu = (TOKEN_USER*)p;
            PWSTR str = default;
            if (!PInvoke.ConvertSidToStringSid(tu->User.Sid, &str) || str.Value == null)
            {
                throw new IOException("ConvertSidToStringSid failed");
            }

            try
            {
                return str.ToString();
            }
            finally
            {
                PInvoke.LocalFree(new HLOCAL(str.Value));
            }
        }
    }

    private static bool GetIsElevated(HANDLE hToken)
    {
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenElevation);
        fixed (byte* p = buf)
        {
            return ((TOKEN_ELEVATION*)p)->TokenIsElevated != 0;
        }
    }

    private static uint GetIntegrityRid(HANDLE hToken)
    {
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenIntegrityLevel);
        fixed (byte* p = buf)
        {
            var tml = (TOKEN_MANDATORY_LABEL*)p;
            var psid = tml->Label.Sid;
            var count = PInvoke.GetSidSubAuthorityCount(psid);
            if (count == null || *count == 0)
            {
                return 0;
            }

            var sub = PInvoke.GetSidSubAuthority(psid, (uint)(*count - 1));
            return sub != null ? *sub : 0;
        }
    }
}

public sealed record ElevatedActionRecord(
    string ActionId,
    string Action,
    string Summary,
    string? ConfigHash,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    bool Confirmed,
    bool Consumed,
    string? ConfirmedBySid,
    string? ParamsHash = null);

public sealed record ElevatedSubmitResult(bool Ok, string Code, string? Detail = null);

/// <summary>
/// 服务端内存级高敏操作提权确认管理器（ADR-036 第 5 节、S9 实证）：
/// - 短效一次性 <c>actionId</c>（默认 120 秒过期）；
/// - 摘要完全由 Guard 服务端权威生成并保存，绝不由客户端透传给确认窗口；
/// - 确认提交严格核验三条件：<c>TokenElevation == true</c>、<c>IntegrityRid &gt;= 0x3000 (High)</c>、<c>UserSid == InstalledUserSid</c>；
/// - 消费后即作废，防止重放。
/// </summary>
public sealed class ElevatedConfirmationStore
{
    public const uint HighIntegrityRid = 0x3000u;
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(120);

    private readonly object _lock = new();
    private readonly Dictionary<string, ElevatedActionRecord> _actions = new(StringComparer.Ordinal);
    private readonly TimeProvider _clock;
    private readonly TimeSpan _ttl;

    public ElevatedConfirmationStore(string installedUserSid, TimeProvider? clock = null, TimeSpan? ttl = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installedUserSid);
        InstalledUserSid = installedUserSid;
        _clock = clock ?? TimeProvider.System;
        _ttl = ttl ?? DefaultTtl;
    }

    public string InstalledUserSid { get; }

    public ElevatedActionRecord CreatePending(string action, string summary, string? configHash = null, string? paramsHash = null)
    {
        lock (_lock)
        {
            PruneExpiredLocked();
            var now = _clock.GetUtcNow();
            var id = "A" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));
            var rec = new ElevatedActionRecord(id, action, summary, configHash, now, now + _ttl, Confirmed: false, Consumed: false, ConfirmedBySid: null, ParamsHash: paramsHash);
            _actions[id] = rec;
            return rec;
        }
    }

    public ElevatedActionRecord? Get(string actionId)
    {
        lock (_lock)
        {
            return _actions.TryGetValue(actionId, out var rec) ? rec : null;
        }
    }

    public ElevatedSubmitResult SubmitConfirmation(string actionId, ICallerTokenInspector inspector)
    {
        ArgumentNullException.ThrowIfNull(inspector);
        if (!inspector.TryInspectCaller(out var facts, out var inspectErr) || facts == null)
        {
            return new ElevatedSubmitResult(false, "token_inspect_failed", inspectErr);
        }

        if (!facts.IsElevated)
        {
            return new ElevatedSubmitResult(false, "token_not_elevated", "caller token is not elevated");
        }

        if (facts.IntegrityRid < HighIntegrityRid)
        {
            return new ElevatedSubmitResult(false, "integrity_level_too_low", $"actual=0x{facts.IntegrityRid:X4}, required>=0x{HighIntegrityRid:X4}");
        }

        if (!string.Equals(facts.UserSid, InstalledUserSid, StringComparison.OrdinalIgnoreCase))
        {
            return new ElevatedSubmitResult(false, "user_sid_mismatch", "caller user SID does not match installed user");
        }

        lock (_lock)
        {
            if (!_actions.TryGetValue(actionId, out var rec))
            {
                return new ElevatedSubmitResult(false, "action_not_found");
            }

            if (rec.Consumed)
            {
                return new ElevatedSubmitResult(false, "action_already_consumed");
            }

            if (rec.Confirmed)
            {
                return new ElevatedSubmitResult(false, "action_already_confirmed");
            }

            if (_clock.GetUtcNow() > rec.ExpiresAt)
            {
                return new ElevatedSubmitResult(false, "action_expired");
            }

            _actions[actionId] = rec with { Confirmed = true, ConfirmedBySid = facts.UserSid };
            return new ElevatedSubmitResult(true, "confirmed");
        }
    }

    public ElevatedSubmitResult TryConsumeConfirmed(string actionId, string expectedAction, string? expectedConfigHash = null, string? expectedParamsHash = null)
    {
        lock (_lock)
        {
            if (!_actions.TryGetValue(actionId, out var rec))
            {
                return new ElevatedSubmitResult(false, "action_not_found");
            }

            if (rec.Consumed)
            {
                return new ElevatedSubmitResult(false, "action_already_consumed");
            }

            if (_clock.GetUtcNow() > rec.ExpiresAt)
            {
                return new ElevatedSubmitResult(false, "action_expired");
            }

            if (!rec.Confirmed)
            {
                return new ElevatedSubmitResult(false, "action_not_confirmed");
            }

            if (!string.Equals(rec.Action, expectedAction, StringComparison.Ordinal))
            {
                return new ElevatedSubmitResult(false, "action_mismatch");
            }

            if ((expectedConfigHash != null || rec.ConfigHash != null)
                && !string.Equals(rec.ConfigHash, expectedConfigHash, StringComparison.OrdinalIgnoreCase))
            {
                return new ElevatedSubmitResult(false, "config_hash_mismatch");
            }

            if ((expectedParamsHash != null || rec.ParamsHash != null)
                && !string.Equals(rec.ParamsHash, expectedParamsHash, StringComparison.OrdinalIgnoreCase))
            {
                return new ElevatedSubmitResult(false, "params_hash_mismatch");
            }

            _actions[actionId] = rec with { Consumed = true };
            return new ElevatedSubmitResult(true, "consumed");
        }
    }

    private void PruneExpiredLocked()
    {
        var cutoff = _clock.GetUtcNow() - TimeSpan.FromMinutes(10);
        foreach (var kv in _actions.Where(x => x.Value.ExpiresAt < cutoff).Select(x => x.Key).ToList())
        {
            _actions.Remove(kv);
        }
    }
}

/// <summary>
/// 真实服务态提权确认校验器（支持在测试中配合假 <see cref="ICallerTokenInspector"/> 验证全链路而零 UAC）：
/// - 未提供 <c>action_id</c> 时：创建一次性待确认动作并返回 <c>requires_elevation</c> + <c>actionId</c>；
/// - 提供了 <c>action_id</c> 时：校验其已由高完整性同用户令牌确认、未过期、未重放并单次消费。
/// </summary>
public sealed class StoreBackedElevatedConfirmationVerifier(ElevatedConfirmationStore store) : IElevatedConfirmationVerifier
{
    public ElevatedConfirmationStore Store => store;

    public ElevatedConfirmationResult Verify(ElevatedConfirmationRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.ActionId))
        {
            var pending = store.CreatePending(request.Action, request.Summary, request.ConfigHash, request.ParamsHash);
            return new ElevatedConfirmationResult(false, "requires_elevation", pending.ActionId, pending.ExpiresAt);
        }

        var consumed = store.TryConsumeConfirmed(request.ActionId, request.Action, request.ConfigHash, request.ParamsHash);
        return consumed.Ok
            ? new ElevatedConfirmationResult(true)
            : new ElevatedConfirmationResult(false, consumed.Code);
    }
}
