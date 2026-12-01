namespace Xiansi.Guard.Policy;

public sealed record Verdict(VerdictKind Kind, string Code)
{
    public bool IsAllowed => Kind is VerdictKind.Allow or VerdictKind.AllowWithSnapshot;
}

/// <summary>动作矩阵的输入：动作、源分区、目标分区（仅移动）。</summary>
public sealed record ActionRequest(GuardAction Action, ZoneInfo Source, ZoneInfo? Destination = null);

/// <summary>
/// 动作 × 分区矩阵（总方案 v0.9.2 第 12.1 节、5.1 节）。
/// <list type="bullet">
/// <item>超出分区权限的动作不直接拒绝，返回 <see cref="VerdictKind.Escalate"/>：出「越权请求」卡片，你批准后只执行这一次。</item>
/// <item>永远拒绝、不出卡片：闲思自身文件（<see cref="SelfDenied"/>）、区根目录与 _闲思 目录本身的移动和删除、全权限接口。
/// 不安全的路径写法在规范化阶段就被拒绝，到不了这里。</item>
/// </list>
/// M1 只实现沙箱模式：全权限模式下文件动作按沙箱规则判定，<see cref="GuardAction.RunCommand"/> 在沙箱模式下拒绝，在全权限模式下以「未实现」拒绝。
/// </summary>
public static class ActionMatrix
{
    public const string Allowed = "allowed";
    public const string ZoneDenied = "zone_denied";
    public const string ZoneRootDenied = "zone_root_denied";
    public const string OutsideWorkDir = "outside_work_dir";
    public const string CrossZoneMove = "cross_zone_move";
    public const string SelfDenied = "self_files_denied";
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
        if (src.IsSelf)
        {
            return Deny(SelfDenied);
        }

        switch (req.Action)
        {
            case GuardAction.ListDir:
            case GuardAction.Stat:
            case GuardAction.ReadText:
                // Z1 / Z2 读内容另由隐私策略把关（接口见 IReadPrivacyPolicy）
                return src.Zone == Zone.Z0Forbidden ? Escalate(ZoneDenied) : Allow();

            case GuardAction.CreateFile:
            case GuardAction.CreateDir:
                if (src.ContainsSelf)
                {
                    return Deny(SelfDenied);
                }

                return src.Zone switch
                {
                    Zone.Z3Free => src.IsRoot ? Deny(ZoneRootDenied) : Allow(),
                    // _闲思 目录本身只允许「建目录」，文件只能建在它里面
                    Zone.Z2Managed when src.InWorkDir => Allow(),
                    Zone.Z2Managed when src.IsWorkDir && req.Action == GuardAction.CreateDir => Allow(),
                    Zone.Z2Managed => Escalate(OutsideWorkDir),
                    _ => Escalate(ZoneDenied),
                };

            case GuardAction.WriteFile:
                if (src.ContainsSelf)
                {
                    return Deny(SelfDenied);
                }

                if (src.IsRoot)
                {
                    return Deny(ZoneRootDenied);
                }

                return src.Zone == Zone.Z3Free
                    ? new Verdict(VerdictKind.AllowWithSnapshot, Allowed)
                    : Escalate(ZoneDenied);

            case GuardAction.Move:
                return DecideMove(src, req.Destination);

            case GuardAction.RequestDelete:
                if (src.ContainsSelf)
                {
                    return Deny(SelfDenied);
                }

                if (src.IsRoot || src.IsWorkDir || src.ContainsZoneRoot)
                {
                    return Deny(ZoneRootDenied);
                }

                return src.Zone switch
                {
                    Zone.Z3Free => new Verdict(VerdictKind.AllowWithSnapshot, Allowed),
                    Zone.Z2Managed => new Verdict(VerdictKind.Card, DeleteNeedsCard),
                    // 只读区、禁区的删除：同样出删除卡片，但注明越权（见引擎）
                    _ => Escalate(ZoneDenied),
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

        if (src.ContainsSelf || dst.IsSelf || dst.ContainsSelf)
        {
            return Deny(SelfDenied);
        }

        if (src.IsRoot || src.IsWorkDir || src.ContainsZoneRoot || dst.IsRoot || dst.ContainsZoneRoot)
        {
            return Deny(ZoneRootDenied);
        }

        // 跨区移动（含进出只读区、禁区）一律出越权卡片：Z2→Z3 会把你的文件带进可随意删除的自由区，Z3→Z2 属于成果交付
        if (src.Zone != dst.Zone)
        {
            return Escalate(CrossZoneMove);
        }

        return src.Zone is Zone.Z2Managed or Zone.Z3Free ? Allow() : Escalate(ZoneDenied);
    }

    private static Verdict Allow() => new(VerdictKind.Allow, Allowed);

    private static Verdict Escalate(string code) => new(VerdictKind.Escalate, code);

    private static Verdict Deny(string code) => new(VerdictKind.Deny, code);
}
