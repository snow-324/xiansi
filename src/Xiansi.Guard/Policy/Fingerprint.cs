namespace Xiansi.Guard.Policy;

/// <summary>
/// 文件（或文件夹清单）的指纹：卷序列号 + 文件 ID + 大小 + 修改时间 + 内容哈希。
/// 文件夹的 <see cref="ContentHash"/> 是逐项清单（相对路径、大小、修改时间、文件 ID）的哈希。
/// </summary>
public sealed record Fingerprint(ulong VolumeSerial, string FileId, long Size, long LastWriteUtcTicks, string ContentHash);

public enum FingerprintDiff
{
    Same,
    Identity,
    Size,
    LastWrite,
    Content,
}

public static class FingerprintPolicy
{
    /// <summary>确认删除前的核对（总方案 12.3）：先比身份，再比大小和修改时间，最后比内容。</summary>
    public static FingerprintDiff Compare(Fingerprint expected, Fingerprint actual)
    {
        if (expected.VolumeSerial != actual.VolumeSerial || !string.Equals(expected.FileId, actual.FileId, StringComparison.Ordinal))
        {
            return FingerprintDiff.Identity;
        }

        if (expected.Size != actual.Size)
        {
            return FingerprintDiff.Size;
        }

        if (expected.LastWriteUtcTicks != actual.LastWriteUtcTicks)
        {
            return FingerprintDiff.LastWrite;
        }

        return string.Equals(expected.ContentHash, actual.ContentHash, StringComparison.Ordinal)
            ? FingerprintDiff.Same
            : FingerprintDiff.Content;
    }
}

/// <summary>滑动窗口计数器（纯逻辑，时间由调用方传入）。</summary>
public sealed class SlidingWindow
{
    private readonly Queue<DateTimeOffset> _hits = new();

    public SlidingWindow(TimeSpan window) => Window = window;

    public TimeSpan Window { get; }

    public int Count(DateTimeOffset now)
    {
        while (_hits.Count > 0 && now - _hits.Peek() >= Window)
        {
            _hits.Dequeue();
        }

        return _hits.Count;
    }

    public void Add(DateTimeOffset at) => _hits.Enqueue(at);
}

public sealed record BreakerLimits
{
    /// <summary>1 小时内申请删除超过 200 项即熔断（总方案 12.10）。</summary>
    public int DeleteRequestsPerHour { get; init; } = 200;
    /// <summary>同一错误在 10 分钟内反复出现的次数上限。</summary>
    public int SameErrorPer10Min { get; init; } = 20;
    /// <summary>每分钟工具调用上限（超出只拒绝本次，不熔断）。</summary>
    public int CallsPerMinute { get; init; } = 120;
}

public enum QuotaOutcome
{
    Ok,
    RateLimited,
    TripDeleteFlood,
    TripRepeatedError,
}

/// <summary>配额与熔断判定（执行流水线第 6 步）。熔断后需要你在控制台复位。</summary>
public static class QuotaPolicy
{
    public static QuotaOutcome CheckCall(int callsLastMinute, BreakerLimits l) =>
        callsLastMinute >= l.CallsPerMinute ? QuotaOutcome.RateLimited : QuotaOutcome.Ok;

    /// <summary><paramref name="deleteRequestsLastHour"/> 不含本次。</summary>
    public static QuotaOutcome CheckDelete(int deleteRequestsLastHour, BreakerLimits l) =>
        deleteRequestsLastHour + 1 > l.DeleteRequestsPerHour ? QuotaOutcome.TripDeleteFlood : QuotaOutcome.Ok;

    /// <summary><paramref name="sameErrorLast10Min"/> 含本次。</summary>
    public static QuotaOutcome CheckError(int sameErrorLast10Min, BreakerLimits l) =>
        sameErrorLast10Min >= l.SameErrorPer10Min ? QuotaOutcome.TripRepeatedError : QuotaOutcome.Ok;
}

/// <summary>意图日志里的动作种类（崩溃安全）。</summary>
public enum IntentKind
{
    /// <summary>预隔离：原位置 → 隔离区。</summary>
    QuarantineMove,
    /// <summary>从隔离区放回原处（或加后缀的新位置）。</summary>
    RestoreMove,
    /// <summary>移入回收站（确认、票据、自动规则）。</summary>
    Recycle,
    PermanentDelete,
    /// <summary>自由区删除：移入快照区。</summary>
    SnapshotDelete,
    /// <summary>区内移动。</summary>
    Move,
    /// <summary>经临时文件新建（临时文件 → 不覆盖改名为目标）。</summary>
    WriteViaTemp,
    CreateDir,
    /// <summary>自由区改写：先快照，再经已核验句柄原地写入。</summary>
    WriteInPlace,
}

public enum ReconcileOutcome
{
    /// <summary>动作没有发生：撤销状态（卡片回到之前的状态）。</summary>
    RolledBack,
    /// <summary>动作已经发生：补完数据库状态。</summary>
    RolledForward,
    /// <summary>无法判断或文件不见了：告警，等你处理。</summary>
    NeedsAttention,
}

/// <summary>
/// 启动对账（崩溃安全）：根据意图日志里「已开始未完成」的动作和磁盘上的实际情况，决定回滚还是补完。
/// 对「移动类」动作：源在、目标不在 → 没发生；源不在、目标在且身份一致 → 已发生；两者都在时以目标的身份为准。
/// </summary>
public static class ReconcilePolicy
{
    public static ReconcileOutcome Decide(IntentKind kind, bool sourceExists, bool targetExists, bool targetIdentityMatches, bool? inRecycleBin)
    {
        switch (kind)
        {
            case IntentKind.QuarantineMove:
            case IntentKind.RestoreMove:
            case IntentKind.SnapshotDelete:
            case IntentKind.Move:
                if (targetExists && targetIdentityMatches)
                {
                    return ReconcileOutcome.RolledForward;
                }

                return sourceExists ? ReconcileOutcome.RolledBack : ReconcileOutcome.NeedsAttention;

            case IntentKind.Recycle:
                if (sourceExists)
                {
                    return ReconcileOutcome.RolledBack;
                }

                // 只有回收站明确证实收到（true）才按已回收补完；false 或 null（不确定）一律告警，绝不静默补完
                return inRecycleBin == true ? ReconcileOutcome.RolledForward : ReconcileOutcome.NeedsAttention;

            case IntentKind.PermanentDelete:
                return sourceExists ? ReconcileOutcome.RolledBack : ReconcileOutcome.RolledForward;

            case IntentKind.WriteInPlace:
                // 写到一半崩溃：用快照恢复（sourceExists 表示快照在）
                return sourceExists ? ReconcileOutcome.RolledBack : ReconcileOutcome.NeedsAttention;

            case IntentKind.WriteViaTemp:
            case IntentKind.CreateDir:
                // 临时文件没换上去之前崩溃：删掉 Guard 自己的临时文件即可；换上去了就补完
                return targetExists && targetIdentityMatches ? ReconcileOutcome.RolledForward : ReconcileOutcome.RolledBack;

            default:
                return ReconcileOutcome.NeedsAttention;
        }
    }
}
