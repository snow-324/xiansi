namespace Xiansi.Guard.Policy;

public sealed record Verdict(VerdictKind Kind, string Code)
{
    public bool IsAllowed => Kind is VerdictKind.Allow or VerdictKind.AllowWithSnapshot;
}

/// <summary>动作矩阵的输入：动作、源分区、目标分区（仅移动）、模式。</summary>
public sealed record ActionRequest(GuardAction Action, ZoneInfo Source, ZoneInfo? Destination = null);

/// <summary>
/// 动作 × 分区矩阵（总方案 12.1、5.1）。M1 只实现沙箱模式：
/// 全权限模式下文件动作一律按沙箱规则判定（全权限的放宽尚未实现，未实现的部分一律拒绝），
/// <see cref="GuardAction.RunCommand"/> 在沙箱模式下拒绝，在全权限模式下以「未实现」拒绝。
/// </summary>
public static class ActionMatrix
{
    public const string Allowed = "allowed";
    public const string ZoneDenied = "zone_denied";
    public const string ZoneRootDenied = "zone_root_denied";
    public const string OutsideWorkDir = "outside_work_dir";
    public const string CrossZoneMove = "cross_zone_move";
    public const string RequiresFullAccess = "requires_full_access";
    public const string NotImplemented = "not_implemented";
    public const string DeleteNeedsCard = "delete_needs_card";
    public const string MissingDestination = "missing_destination";

    public static Verdict Decide(ActionRequest req, PermissionMode mode)
    {
        if (req.Action == GuardAction.RunCommand)
        {
            return mode == PermissionMode.Sandbox
                ? Deny(RequiresFullAccess)
                : Deny(NotImplemented);
        }

        var src = req.Source;
        if (src.Zone == Zone.Z0Forbidden)
        {
            return Deny(ZoneDenied);
        }

        switch (req.Action)
        {
            case GuardAction.ListDir:
            case GuardAction.Stat:
            case GuardAction.ReadText:
                // Z1 / Z2 读内容另由隐私策略把关（接口见 IReadPrivacyPolicy）
                return Allow();

            case GuardAction.CreateFile:
            case GuardAction.CreateDir:
                return src.Zone switch
                {
                    Zone.Z3Free => src.IsRoot ? Deny(ZoneRootDenied) : Allow(),
                    // _闲思 目录本身只允许「建目录」，文件只能建在它里面
                    Zone.Z2Managed when src.InWorkDir => Allow(),
                    Zone.Z2Managed when src.IsWorkDir && req.Action == GuardAction.CreateDir => Allow(),
                    Zone.Z2Managed => Deny(OutsideWorkDir),
                    _ => Deny(ZoneDenied),
                };

            case GuardAction.WriteFile:
                return src.Zone == Zone.Z3Free && !src.IsRoot
                    ? new Verdict(VerdictKind.AllowWithSnapshot, Allowed)
                    : Deny(ZoneDenied);

            case GuardAction.Move:
                return DecideMove(src, req.Destination);

            case GuardAction.RequestDelete:
                if (src.IsRoot || src.IsWorkDir)
                {
                    return Deny(ZoneRootDenied);
                }

                return src.Zone switch
                {
                    Zone.Z3Free => new Verdict(VerdictKind.AllowWithSnapshot, Allowed),
                    Zone.Z2Managed => new Verdict(VerdictKind.Card, DeleteNeedsCard),
                    _ => Deny(ZoneDenied),
                };

            default:
                return Deny(NotImplemented);
        }
    }

    private static Verdict DecideMove(ZoneInfo src, ZoneInfo? dst)
    {
        if (dst == null)
        {
            return Deny(MissingDestination);
        }

        if (dst.Zone == Zone.Z0Forbidden)
        {
            return Deny(ZoneDenied);
        }

        if (src.IsRoot || src.IsWorkDir || dst.IsRoot)
        {
            return Deny(ZoneRootDenied);
        }

        // 只允许区内移动：Z2→Z3 会把你的文件带进可随意删除的自由区；Z3→Z2 属于成果交付，要走卡片（M6）
        if (src.Zone != dst.Zone)
        {
            return Deny(CrossZoneMove);
        }

        return src.Zone is Zone.Z2Managed or Zone.Z3Free ? Allow() : Deny(ZoneDenied);
    }

    private static Verdict Allow() => new(VerdictKind.Allow, Allowed);

    private static Verdict Deny(string code) => new(VerdictKind.Deny, code);
}
