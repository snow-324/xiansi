namespace Xiansi.Guard.Policy;

/// <summary>路径分区（总方案 12.1）。数值越小越受限。</summary>
public enum Zone
{
    /// <summary>禁区：不能碰。未被任何规则命中的路径一律归入禁区（默认拒绝）。</summary>
    Z0Forbidden = 0,
    /// <summary>只读区：看元数据；读内容按隐私策略。</summary>
    Z1ReadOnly = 1,
    /// <summary>托管区（桌面、下载）：移动（不覆盖）、在 _闲思 子目录里新建、申请删除。</summary>
    Z2Managed = 2,
    /// <summary>自由区（Playground）：随意，改动和删除前先快照。</summary>
    Z3Free = 3,
}

/// <summary>权限模式（总方案第 5 节）。M1 只实现沙箱模式的行为。</summary>
public enum PermissionMode
{
    Sandbox = 0,
    FullAccess = 1,
}

/// <summary>Guard 对大脑暴露的动作种类（与工具一一对应，供动作 × 分区矩阵使用）。</summary>
public enum GuardAction
{
    ListDir,
    Stat,
    ReadText,
    CreateFile,
    CreateDir,
    WriteFile,
    Move,
    RequestDelete,
    RunCommand,
}

/// <summary>动作矩阵的结论。</summary>
public enum VerdictKind
{
    Deny = 0,
    Allow = 1,
    /// <summary>允许，但执行前必须先快照（自由区的改写与删除）。</summary>
    AllowWithSnapshot = 2,
    /// <summary>不直接执行，生成待确认卡片（托管区删除）。</summary>
    Card = 3,
    /// <summary>超出分区权限：不直接拒绝，出「越权请求」卡片，你批准后只执行这一次。</summary>
    Escalate = 4,
}
