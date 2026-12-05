using Xiansi.Guard.Policy.Bilibili;

namespace Xiansi.Guard.Bilibili;

/// <summary>
/// B 站风控熔断冷却器：遇 -352 / -412 / 极验滑块立即熔断进入冷却期，绝不死循环重试。
/// </summary>
public sealed class BilibiliCircuitBreaker
{
    private readonly object _lock = new();
    private readonly TimeProvider _clock;
    private readonly TimeSpan _cooldownDuration;
    private DateTimeOffset? _cooldownUntil;
    private string? _lastReason;
    private int? _lastApiCode;
    private DateTimeOffset? _lastTrippedAt;

    public BilibiliCircuitBreaker(TimeProvider? clock = null, TimeSpan? cooldownDuration = null)
    {
        _clock = clock ?? TimeProvider.System;
        _cooldownDuration = cooldownDuration ?? TimeSpan.FromMinutes(15);
    }

    public BilibiliCooldownDecision Check()
    {
        lock (_lock)
        {
            return BilibiliPolicy.EvaluateCooldown(_clock.GetUtcNow(), _cooldownUntil);
        }
    }

    public BilibiliCircuitBreakerState GetState()
    {
        lock (_lock)
        {
            var decision = BilibiliPolicy.EvaluateCooldown(_clock.GetUtcNow(), _cooldownUntil);
            return new BilibiliCircuitBreakerState(
                InCooldown: decision.Blocked,
                CooldownUntil: decision.Blocked ? _cooldownUntil : null,
                LastReason: _lastReason,
                LastApiCode: _lastApiCode,
                LastTrippedAt: _lastTrippedAt);
        }
    }

    public void Trip(string reason, int? apiCode = null)
    {
        lock (_lock)
        {
            var now = _clock.GetUtcNow();
            _lastTrippedAt = now;
            _cooldownUntil = now + _cooldownDuration;
            _lastReason = reason;
            _lastApiCode = apiCode;
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _cooldownUntil = null;
            _lastReason = null;
            _lastApiCode = null;
        }
    }
}
