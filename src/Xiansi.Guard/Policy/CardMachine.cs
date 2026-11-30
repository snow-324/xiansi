namespace Xiansi.Guard.Policy;

public enum CardState
{
    Pending,
    AwaitingPermanentConfirm,
    Executing,
    Recycled,
    PermanentlyDeleted,
    Rejected,
    Restored,
    Voided,
}

/// <summary>文件当前所在位置：原地，或预隔离开关打开时已移入同卷隔离区。</summary>
public enum CardLocation
{
    InPlace,
    Quarantined,
}

/// <summary>进入 Executing 时要做的事。</summary>
public enum CardAction
{
    None,
    Recycle,
    PermanentDelete,
    RestoreFromQuarantine,
}

public enum CardEvent
{
    /// <summary>你确认：移入回收站。</summary>
    Confirm,
    /// <summary>你选择永久删除（第一次确认）。</summary>
    RequestPermanent,
    /// <summary>永久删除的二次确认。</summary>
    ConfirmPermanent,
    CancelPermanent,
    Reject,
    /// <summary>把隔离区里的文件放回原处。</summary>
    Restore,
    Succeeded,
    /// <summary>可重试的失败（文件被占用等），卡片回到待确认。</summary>
    Failed,
    /// <summary>指纹或修改时间对不上：作废，由 Guard 重新出一张卡片。</summary>
    Mismatch,
}

public sealed record CardStep(CardState State, CardAction Action);

/// <summary>
/// 删除卡片状态机（总方案 12.3）。卡片永远不会自动执行：只有你的确认、指令票据或你创建的自动规则才能让它进入 Executing。
/// 返回 null 表示该事件在当前状态下不合法。
/// </summary>
public static class CardMachine
{
    public static CardStep? Next(CardState state, CardLocation location, CardAction action, CardEvent ev, bool isDirectory)
    {
        switch (state)
        {
            case CardState.Pending:
                return ev switch
                {
                    CardEvent.Confirm => new CardStep(CardState.Executing, CardAction.Recycle),
                    // 永久删除只支持文件；文件夹只能进回收站
                    CardEvent.RequestPermanent => isDirectory ? null : new CardStep(CardState.AwaitingPermanentConfirm, CardAction.None),
                    CardEvent.Reject => RejectStep(location),
                    CardEvent.Restore => RestoreStep(location),
                    CardEvent.Mismatch => new CardStep(CardState.Voided, CardAction.None),
                    _ => null,
                };

            case CardState.AwaitingPermanentConfirm:
                return ev switch
                {
                    CardEvent.ConfirmPermanent => new CardStep(CardState.Executing, CardAction.PermanentDelete),
                    CardEvent.CancelPermanent => new CardStep(CardState.Pending, CardAction.None),
                    CardEvent.Reject => RejectStep(location),
                    CardEvent.Restore => RestoreStep(location),
                    CardEvent.Mismatch => new CardStep(CardState.Voided, CardAction.None),
                    _ => null,
                };

            case CardState.Executing:
                return ev switch
                {
                    CardEvent.Succeeded => action switch
                    {
                        CardAction.Recycle => new CardStep(CardState.Recycled, CardAction.None),
                        CardAction.PermanentDelete => new CardStep(CardState.PermanentlyDeleted, CardAction.None),
                        CardAction.RestoreFromQuarantine => new CardStep(CardState.Restored, CardAction.None),
                        _ => null,
                    },
                    CardEvent.Failed => new CardStep(CardState.Pending, CardAction.None),
                    CardEvent.Mismatch => new CardStep(CardState.Voided, CardAction.None),
                    _ => null,
                };

            default:
                // 终态：Recycled、PermanentlyDeleted、Rejected、Restored、Voided
                return null;
        }
    }

    public static bool IsTerminal(CardState s) =>
        s is CardState.Recycled or CardState.PermanentlyDeleted or CardState.Rejected or CardState.Restored or CardState.Voided;

    private static CardStep RejectStep(CardLocation location) =>
        location == CardLocation.Quarantined
            ? new CardStep(CardState.Executing, CardAction.RestoreFromQuarantine)
            : new CardStep(CardState.Rejected, CardAction.None);

    private static CardStep? RestoreStep(CardLocation location) =>
        location == CardLocation.Quarantined ? new CardStep(CardState.Executing, CardAction.RestoreFromQuarantine) : null;
}
