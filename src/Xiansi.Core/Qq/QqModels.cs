using System.Text;

namespace Xiansi.Core.Qq;

public sealed record QqInboxItem(
    long Seq,
    string SessionKey,
    string MessageId,
    long SenderId,
    string SenderName,
    string Trust,
    bool Tainted,
    string PlainText,
    bool Offline,
    bool Wake,
    string Ts,
    IReadOnlyList<string>? AtTargetIds = null)
{
    public bool IsOwnerPrivate =>
        string.Equals(Trust, "owner", StringComparison.Ordinal)
        && SessionKey.StartsWith("private:", StringComparison.Ordinal);

    public bool IsGroup => SessionKey.StartsWith("group:", StringComparison.Ordinal);

    public bool IsNonOwnerPrivate =>
        SessionKey.StartsWith("private:", StringComparison.Ordinal)
        && !IsOwnerPrivate;
}

public sealed record QqInboxWaitResponse(IReadOnlyList<QqInboxItem> Items, long NextSeq);

public sealed record QqPrivateBatch(
    string BatchId,
    string SessionKey,
    bool IsOfflineCatchup,
    IReadOnlyList<QqInboxItem> Items,
    string FlushReason)
{
    public long FirstSeq => Items.Count > 0 ? Items[0].Seq : 0;
    public long LastSeq => Items.Count > 0 ? Items[^1].Seq : 0;

    /// <summary>生成给大脑的批次提示正文（离线批次注明「这些是你睡着时收到的」）。</summary>
    public string BuildPromptText()
    {
        var sb = new StringBuilder();
        var isOwner = Items.Any(i => i.IsOwnerPrivate);
        if (IsOfflineCatchup)
        {
            sb.AppendLine(isOwner
                ? "【QQ 睡醒补读】这些是你睡着时收到的主人私聊消息："
                : $"【QQ 睡醒补读 {SessionKey}】这些是你睡着时收到的私聊消息：");
        }
        else
        {
            sb.AppendLine(isOwner ? "【QQ 主人私聊】" : $"【QQ 好友私聊 {SessionKey}】");
        }

        foreach (var item in Items)
        {
            var sender = string.IsNullOrWhiteSpace(item.SenderName) ? item.SenderId.ToString() : item.SenderName;
            sb.Append('[')
              .Append(item.Ts)
              .Append("] ")
              .Append(sender)
              .Append(": ")
              .AppendLine(item.PlainText);
        }

        sb.Append("wake_batch_id=").Append(BatchId);
        return sb.ToString();
    }
}

public sealed record PrivateDebouncerOptions
{
    /// <summary>对方安静多久后合批（默认 5 秒，沿用旧实例 waitquiet）。</summary>
    public TimeSpan QuietWindow { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>最长等待时间（默认 30 秒）。</summary>
    public TimeSpan MaxWait { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>单批条数上限（默认 25 条）。</summary>
    public int MaxMessages { get; init; } = 25;
}

/// <summary>长轮询拉取 Guard QQ 收件箱的客户端抽象（默认通过 GuardMcpClient 调用 qq.channel.inbox_wait）。</summary>
public interface IQqInboxClient
{
    Task<QqInboxWaitResponse?> WaitAsync(long afterSeq, int timeoutMs, CancellationToken ct);
}
