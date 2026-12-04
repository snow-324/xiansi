using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Platform;

public sealed record DirEntry(string Name, bool IsDirectory, bool IsReparsePoint, long Size, DateTimeOffset LastWriteUtc);

/// <summary>
/// Guard 的文件系统适配层。所有会改动磁盘的操作都基于「已核验句柄」进行，防止检查与使用之间路径被偷换。
/// 生产实现是 <see cref="Win32FileSystem"/>；契约测试、对抗测试、混沌测试直接在临时目录上跑这个实现。
/// </summary>
public interface IGuardFileSystem : IPathProbe
{
    IReadOnlyList<DirEntry> ListDir(string dir, int max, out bool truncated);

    /// <summary>
    /// 打开已存在的项并核验：最终路径必须等于 <paramref name="path"/>、文件 ID 必须等于 <paramref name="expectedFileId"/>
    /// （为空则不比）、不能是重解析点、文件的硬链接数必须为 1。
    /// </summary>
    VerifiedHandle OpenVerified(string path, string? expectedFileId, HandleAccess access);

    /// <summary>新建（目标已存在就失败），建好后立即核验最终路径；不一致就删除刚建的项并报 race。</summary>
    VerifiedHandle CreateNew(string path, bool directory);

    byte[] Read(VerifiedHandle h, int maxBytes, out bool truncated);

    void Write(VerifiedHandle h, ReadOnlySpan<byte> data);

    /// <summary>内容哈希：不超过 64 MB 时全量 SHA-256；更大的文件取首尾各 4 MB 加长度。</summary>
    string HashContent(VerifiedHandle h);

    /// <summary>支持协作取消的内容哈希（决策 50）。</summary>
    string HashContent(VerifiedHandle h, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return HashContent(h);
    }

    /// <summary>文件夹清单哈希；内含重解析点或硬链接、条目过多时抛 <see cref="GuardIoException"/>。</summary>
    string HashDirectoryManifest(string dir, int maxEntries);

    /// <summary>支持协作取消的文件夹清单哈希（决策 50）。</summary>
    string HashDirectoryManifest(string dir, int maxEntries, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return HashDirectoryManifest(dir, maxEntries);
    }

    /// <summary>经句柄改名到 <paramref name="newPath"/>（同卷），并核验改名后的最终路径。</summary>
    void Rename(VerifiedHandle h, string newPath, bool replace);

    /// <summary>标记删除；句柄关闭时生效。</summary>
    void MarkDelete(VerifiedHandle h);

    /// <summary>把已打开文件的内容复制到一个新建文件（快照用）。</summary>
    void CopyTo(VerifiedHandle src, string newPath);

    /// <summary>支持协作取消的文件拷贝（决策 50）；取消时必须清理未完成的目标临时文件。</summary>
    void CopyTo(VerifiedHandle src, string newPath, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CopyTo(src, newPath);
    }

    bool Exists(string path);
}

[Flags]
public enum HandleAccess
{
    /// <summary>只读属性；共享读写删。</summary>
    Attributes = 0,
    /// <summary>读内容；不允许别人同时写或删（核对指纹时用）。</summary>
    ReadExclusive = 1,
    /// <summary>读内容；允许别人读写。</summary>
    ReadShared = 2,
    /// <summary>改名或删除所需的 DELETE 权限；不允许别人同时写或删。</summary>
    Delete = 4,
    Write = 8,
}

/// <summary>移入回收站的凭据：回收站里的新项（$R…）、元数据文件（$I…）、原路径与原始大小（RT-01）。</summary>
public sealed record RecycleReceipt(string BinItemPath, string InfoFilePath, string OriginalPath, long OriginalSize);

/// <summary>回收站。生产实现走短命辅助进程 + IFileOperation 进度回调；测试里用替身（不能碰真实回收站）。</summary>
public interface IRecycleBin
{
    /// <summary>把文件或文件夹移入回收站。放不进（容量不够、该卷禁用回收站、路径过长）时必须抛异常，绝不能退化为永久删除。</summary>
    void Recycle(string path);

    /// <summary>回收站里是否有该项；不能确定时返回 null。</summary>
    bool? Contains(string originalPath);

    /// <summary>
    /// 移入回收站并返回可核验凭据；若原项已消失但无法证实进入回收站，返回 null（引擎必须判定为 DeletedUnverified 并告警）。
    /// 未覆写本方法的测试替身退化为调用 <see cref="Recycle"/> 后用 <see cref="Contains"/> 核验。
    /// </summary>
    RecycleReceipt? RecycleVerified(string path, string? expectedFileId = null)
    {
        Recycle(path);
        return Contains(path) == true ? new RecycleReceipt("", "", path, 0) : null;
    }

    /// <summary>支持协作取消的回收站操作（决策 50）；取消时终止辅助进程并抛出 <see cref="OperationCanceledException"/>。</summary>
    RecycleReceipt? RecycleVerifiedCancellable(string path, string? expectedFileId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return RecycleVerified(path, expectedFileId);
    }
}

/// <summary>游戏检查（流水线第 7 步）留接口：M2 接入 ADR-007 的判定。</summary>
public interface IGameActivityProbe
{
    bool IsUserGaming();
}

public sealed class NoGameProbe : IGameActivityProbe
{
    public bool IsUserGaming() => false;
}

/// <summary>读内容的隐私策略（Z1 / Z2）留接口。返回 null 表示允许，否则返回拒绝代码。</summary>
public interface IReadPrivacyPolicy
{
    string? CheckRead(string path, Zone zone);
}

public sealed class AllowAllReadPolicy : IReadPrivacyPolicy
{
    public string? CheckRead(string path, Zone zone) => null;
}

/// <summary>
/// 语义审查（只拦不放，总方案 12.8）。审查只看「待审内容 + 红线」，不带大脑的对话历史。M1 用替身。
/// </summary>
public interface ISemanticReviewer
{
    bool IsConfigured { get; }

    SemanticVerdict Review(SemanticReviewRequest request);
}

/// <summary>支持按剩余预算截断超时的语义审查扩展接口（避免带票据的二次审查把总耗时拉到 20 秒以上）。</summary>
public interface IBudgetedSemanticReviewer : ISemanticReviewer
{
    SemanticVerdict ReviewWithBudget(SemanticReviewRequest request, TimeSpan maxDuration);
}

/// <summary>审查模型只读视图（永不包含 Key 明文或密文）。</summary>
public sealed record ReviewerConfigView(
    bool Configured,
    string? Protocol,
    string? BaseUrl,
    string? Model,
    decimal? InputPricePerMillionCny,
    decimal? OutputPricePerMillionCny,
    int? TimeoutSeconds,
    bool? UseSystemProxy,
    string KeyStatus,
    string? KeyEnvVar)
{
    public static ReviewerConfigView Unconfigured { get; } = new(
        Configured: false,
        Protocol: null,
        BaseUrl: null,
        Model: null,
        InputPricePerMillionCny: null,
        OutputPricePerMillionCny: null,
        TimeoutSeconds: null,
        UseSystemProxy: null,
        KeyStatus: "none",
        KeyEnvVar: null);
}

/// <summary>审批管道 <c>reviewer.set</c> 的配置更新指令。</summary>
public sealed record ReviewerConfigUpdate(
    bool Off,
    string? Protocol = null,
    string? BaseUrl = null,
    string? Model = null,
    string? KeyAction = null,
    string? PlaintextApiKey = null,
    string? KeyEnvVar = null,
    decimal InputPricePerMillionCny = 0m,
    decimal OutputPricePerMillionCny = 0m,
    int TimeoutSeconds = LlmSemanticReviewer.MaxTimeoutSeconds,
    bool UseSystemProxy = false);

public sealed record ReviewerConfigApplyResult(
    bool Ok,
    ReviewerConfigView? View = null,
    string? ErrorCode = null,
    string? ErrorMessage = null);

/// <summary>支持经审批管道读取与原子更新配置的语义审查扩展接口（不经过 Core）。</summary>
public interface IConfigurableSemanticReviewer : ISemanticReviewer
{
    string ConfigPath { get; }

    ReviewerConfigView GetConfigView();

    ReviewerConfigApplyResult TryApplyConfig(ReviewerConfigUpdate update);
}

public sealed record SemanticReviewRequest(string Kind, string Path, string? Reason, string? InstructionText);

/// <summary>M1 默认：没配置审查模型。</summary>
public sealed class UnconfiguredReviewer : ISemanticReviewer
{
    public bool IsConfigured => false;

    public SemanticVerdict Review(SemanticReviewRequest request) => SemanticVerdict.NotConfigured;
}

/// <summary>故障注入点（混沌测试用）。生产环境是空实现。</summary>
public interface IFaultInjector
{
    void Hit(string point);
}

public sealed class NoFaults : IFaultInjector
{
    public void Hit(string point)
    {
    }
}
