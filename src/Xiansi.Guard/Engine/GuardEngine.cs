using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed record GuardSettings
{
    /// <summary>guard 数据目录（guard.db、audit\），生产为 D:\Xiansi\data\guard，测试为临时目录。</summary>
    public required string DataDir { get; init; }
    public required string ConfigPath { get; init; }
    public BreakerLimits Limits { get; init; } = new();
    public TimeSpan BatchGap { get; init; } = TimeSpan.FromMinutes(30);
    public TimeSpan SnapshotRetention { get; init; } = TimeSpan.FromDays(7);
    public long SnapshotMaxBytes { get; init; } = 1L * 1024 * 1024 * 1024;
    public int ReadMaxBytes { get; init; } = 1024 * 1024;
    public int ContentMaxBytes { get; init; } = 1024 * 1024;
    public int ListMax { get; init; } = 1000;
    public int DirManifestMax { get; init; } = 10000;
    public TimeSpan CardReminderAge { get; init; } = TimeSpan.FromDays(14);
    /// <summary>可选：由 Supervisor 经标准输入传入的预期配置哈希（提供时，即使首次启动也会校验，防止删库重置 TOFU）。</summary>
    public string? ExpectedConfigHash { get; init; }
    /// <summary>RT-09：被 Guard 移动/改名后的项，在此窗口内不能凭指令票据直接删除。</summary>
    public TimeSpan GuardMoveTicketWindow { get; init; } = TimeSpan.FromHours(24);
    /// <summary>RT-09：被 Guard 移动/改名后的项，至少在此天数内不能被自动确认规则匹配。</summary>
    public int GuardMoveRuleMinDays { get; init; } = 7;
    /// <summary>单次删除申请（含带票据的二次审查）语义审查总预算，上限硬截断为 20 秒。</summary>
    public TimeSpan ReviewBudget { get; init; } = TimeSpan.FromSeconds(GuardEngine.MaxReviewBudgetSeconds);
    /// <summary>自由区总大小提醒告警阈值（总方案第 9 节，默认 20 GB；仅告警不做复杂配额截断）。</summary>
    public long FreeZoneWarnBytes { get; init; } = 20L * 1024 * 1024 * 1024;
    /// <summary>可选：自由区沙箱每次运行的临时目录根路径（未设时默认位于 playground\.xiansi-sandbox-tmp）。</summary>
    public string? SandboxTempRoot { get; init; }
    /// <summary>双浏览器截图限帧与单周期配额（默认最小间隔 3 秒、单周期上限 20 张）。</summary>
    public Policy.Browser.BrowserScreenshotLimits BrowserScreenshotLimits { get; init; } = Policy.Browser.BrowserScreenshotLimits.Default;
    /// <summary>可选：探索浏览器临时配置目录根路径（退出自动删除，零登录态）。</summary>
    public string? BrowserTempRoot { get; init; }
    /// <summary>可选：双浏览器截图落盘受控输出目录。</summary>
    public string? BrowserScreenshotDir { get; init; }
    /// <summary>仅限测试：是否允许浏览器访问本机回环 http:// 地址（生产默认 false）。</summary>
    public bool AllowLoopbackHttpForBrowserTest { get; init; }
    /// <summary>虚拟桌面策略限额（快照有效期、抓帧最小间隔、环形留存上限、UIA 节点截断）。</summary>
    public Policy.VirtualDesktop.VirtualDesktopLimits VirtualDesktopLimits { get; init; } = Policy.VirtualDesktop.VirtualDesktopLimits.Default;
    /// <summary>可选：虚拟桌面帧落盘受控输出目录（默认位于 DataDir\vd_frames）。</summary>
    public string? VirtualDesktopFrameDir { get; init; }
    /// <summary>M9：出站双层隐私防火墙 L1 敏感词表（如主人真实姓名、学校、城市、QQ 号等）。</summary>
    public IReadOnlyList<string> OutboundPrivacySensitiveTerms { get; init; } = [];
    /// <summary>M9：B 站风控（-352 / -412 / 滑块）触发后的冷却时长（默认 15 分钟）。</summary>
    public TimeSpan BilibiliCooldownDuration { get; init; } = TimeSpan.FromMinutes(15);
    /// <summary>M9：B 站写操作拟人最小间隔（默认 5 秒）。</summary>
    public TimeSpan BilibiliMinHumanInterval { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>M9：B 站动作审批策略覆盖表（bili.coin 永久硬锁 always_card，忽略降级配置）。</summary>
    public IReadOnlyDictionary<string, Policy.Bilibili.BilibiliApprovalMode>? BilibiliApprovalOverrides { get; init; }
    /// <summary>M9：可选 B 站平台浏览器执行脚本覆盖路径（未设时自动定位内置 Bilibili/Workers/bili-platform-worker.mjs）。</summary>
    public string? BilibiliWorkerScriptPath { get; init; }
}

public sealed class GuardServices
{
    public required IGuardFileSystem Fs { get; init; }
    public required IRecycleBin RecycleBin { get; init; }
    public ISemanticReviewer Reviewer { get; init; } = new UnconfiguredReviewer();
    public IGameActivityProbe Game { get; init; } = new NoGameProbe();
    public IReadPrivacyPolicy Privacy { get; init; } = new AllowAllReadPolicy();
    public IFaultInjector Faults { get; init; } = new NoFaults();
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    public IDpapiProtector Dpapi { get; init; } = new WindowsDpapiProtector();
    public IEventLogWitness EventLogWitness { get; init; } = new NoOpEventLogWitness();
    public IRemoteWitnessTransport RemoteWitness { get; init; } = new HttpRemoteWitnessTransport();
    public IElevatedConfirmationVerifier ElevatedConfirmation { get; init; } = new AllowInConsoleTestElevatedVerifier();
    public Policy.Commands.ICommandClassifier? CommandClassifier { get; init; }
    public ICommandExecutor? CommandExecutor { get; init; }
    public IUacBaselineProbe UacProbe { get; init; } = new WindowsUacBaselineProbe();
    public ICrossIdentityQuarantine CrossIdentityQuarantine { get; init; } = new Win32CrossIdentityQuarantine();
    public Sandbox.ISandboxRuntime? SandboxRuntime { get; init; }
    public Proxy.IDohResolver? DohResolver { get; init; }
    public Proxy.IProxyUpstreamConnector? ProxyUpstreamConnector { get; init; }
    public Action<string, int>? OnProxyUpstreamConnectAttempt { get; init; }
    public Browser.IBrowserDriver? BrowserDriver { get; init; } = new Browser.ChromiumHeadlessDriver();
    public VirtualDesktop.IVirtualDesktopDriver? VirtualDesktopDriver { get; init; } = new VirtualDesktop.WindowsVirtualDesktopDriver();
    public Bilibili.BilibiliCircuitBreaker? BilibiliCircuitBreaker { get; init; }
    public Bilibili.IBilibiliReadOnlyProxy? BilibiliReadOnlyProxy { get; init; }
    public Bilibili.IBilibiliPlatformBrowser? BilibiliPlatformBrowser { get; init; }
    public Bilibili.IVideoQualityGate? VideoQualityGate { get; init; }
    public Bilibili.IOutboundPrivacyFirewall? OutboundPrivacyFirewall { get; init; }
}

/// <summary>调用方信息（由通道层填写，大脑无法伪造）。</summary>
public sealed record CallerContext(string Channel, string SessionId, int Pid);

public sealed record ToolOutcome(bool IsError, JsonObject Body)
{
    public static ToolOutcome Ok(JsonObject body)
    {
        body["ok"] = true;
        return new ToolOutcome(false, body);
    }

    public static ToolOutcome Denied(string code, string? message = null)
    {
        var o = new JsonObject { ["ok"] = false, ["code"] = code };
        if (message != null)
        {
            o["message"] = message;
        }

        return new ToolOutcome(true, o);
    }

    public string Code => Body["code"]?.GetValue<string>() ?? (IsError ? "error" : "ok");

    public string ToJsonString() => Body.ToJsonString(GuardEngine.RelaxedJsonOptions);
}

/// <summary>
/// Guard 引擎：闲思所有动作的唯一执行者。所有调用都经过一道串行门，按总方案 12.2 的流水线执行：
/// 校验 → 规范化路径 → 分区 → 关键权限 → 语义审查（只拦不放）→ 配额熔断 → 游戏检查 → 意图日志 → 执行 → 核验 → 审计。
/// </summary>
public sealed partial class GuardEngine : IDisposable
{
    public static readonly JsonSerializerOptions RelaxedJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public const string BreakerDeleteFlood = "delete_flood";
    public const string BreakerRepeatedError = "repeated_error";
    public const int MaxReviewBudgetSeconds = 20;

    private readonly object _gate = new();
    private readonly GuardSettings _settings;
    private readonly GuardServices _svc;
    private readonly GuardDb _db;
    private readonly AuditLog _audit;
    private readonly PathNormalizer _norm;
    private readonly SlidingWindow _calls = new(TimeSpan.FromMinutes(1));
    private readonly Dictionary<string, SlidingWindow> _errors = new(StringComparer.Ordinal);
    private readonly Dictionary<ulong, string> _quarantineByVolume = [];
    private readonly object _reviewTrackLock = new();
    private readonly HashSet<string> _reviewsInProgress = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>
    /// 原子紧急停止标记：bit 0 = 是否处于停止状态；高 63 位 = 单调递增代号。
    /// emergency.stop 在获取 _gate 之前先经 CAS 置位并递增代号，使紧急停止立即生效且不被并发 resume 抹掉。
    /// </summary>
    private sealed record BreakerEntry(string Name, string TrippedAt, string Reason);

    private long _stopState;
    private readonly object _stopCtsLock = new();
    private CancellationTokenSource _emergencyStopCts = new();
    private int _integrityLockedFast;
    private volatile string? _lastKnownBreaker;
    private volatile IReadOnlyList<BreakerEntry> _lastKnownBreakers = [];
    private ZoneMap _zones;
    private GuardConfigFile _config;
    private string _configHash;
    private ulong _snapshotVolume;
    private bool _disposed;

    private GuardEngine(GuardSettings settings, GuardServices svc, GuardConfigFile config, string configHash)
    {
        _settings = settings;
        _svc = svc;
        _config = config;
        _zones = new ZoneMap(RuntimeZones(config, settings, svc.Fs, svc.Reviewer));
        _norm = new PathNormalizer(svc.Fs);
        Directory.CreateDirectory(settings.DataDir);
        var dbPath = Path.Combine(settings.DataDir, "guard.db");
        var anchorPath = Path.Combine(settings.DataDir, "audit", "anchor.json");
        _dbExistedBeforeStart = File.Exists(dbPath);
        _anchorExistedBeforeStart = File.Exists(anchorPath);
        InitWitnessComponents();
        InitProxyAndSandboxComponents();
        InitBilibiliComponents();
        _configHash = ComputeCompositeConfigHash(configHash);
        _db = new GuardDb(dbPath);
        _audit = new AuditLog(_db, Path.Combine(settings.DataDir, "audit"), svc.Clock);
        InitQqComponents();
    }

    public GuardDb Db => _db;

    public AuditLog Audit => _audit;

    public ZoneMap Zones => _zones;

    public DateTimeOffset Now => _svc.Clock.GetUtcNow();

    /// <summary>启动：加载配置 → 打开库 → 校验配置哈希与审计链 → 按意图日志对账 → 准备隔离区与快照区。</summary>
    public static GuardEngine Start(GuardSettings settings, GuardServices svc)
    {
        var (cfg, hash) = GuardConfigFile.Load(settings.ConfigPath);
        var e = new GuardEngine(settings, svc, cfg, hash);
        try
        {
            e.Startup();
        }
        catch
        {
            e.Dispose();
            throw;
        }

        return e;
    }

    private void Startup()
    {
        lock (_gate)
        {
            var now = Now;
            if (_db.Scalar("SELECT json FROM mode_state WHERE id=1") == null)
            {
                SaveMode(ModeState.Initial(now), null);
            }

            // 1) 审计链与意图链（先于一切写审计的动作）
            var fromSeq = AuditFrom();
            var auditErr = _audit.Verify(fromSeq);
            var intentErr = _audit.VerifyIntents(fromSeq);

            // 2) 本机事件日志带 MAC 见证核验（先验 MAC 再对账，鉴别同用户伪造与回滚/篡改）
            var witnessErr = VerifyEventLogWitnessAtStartup();

            // 3) 配置哈希与 TOFU 作废（RT-12b）：删库、删锚点或未确认基线均启动即锁定，绝不静默通过
            var known = _db.GetMeta("config_hash");
            var baselineConfirmed = _db.GetMeta("baseline_confirmed") == "1";
            string? baselineErr = null;
            string? configErr = null;
            if (_settings.ExpectedConfigHash != null && !string.Equals(_settings.ExpectedConfigHash, _configHash, StringComparison.OrdinalIgnoreCase))
            {
                configErr = "config_hash_mismatch";
            }

            if (!_dbExistedBeforeStart || (!_anchorExistedBeforeStart && auditErr == null) || !baselineConfirmed || known == null)
            {
                baselineErr = "baseline_unconfirmed";
            }
            else if (!string.Equals(known, _configHash, StringComparison.OrdinalIgnoreCase))
            {
                configErr = "config_hash_mismatch";
            }

            var errors = new[] { auditErr, intentErr, witnessErr, baselineErr, configErr }
                .Where(x => x != null)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            if (errors.Length > 0)
            {
                var reason = string.Join("; ", errors);
                LockIntegrity(reason);
            }
            else
            {
                // 锚点可能因「提交后、刷新锚点前崩溃」而落后，链本身完好时追平
                _audit.ResyncAnchor();
                EmitCheckpoint("startup", flushRemoteImmediately: true);
            }

            var initialMode = LoadMode(null);
            if (initialMode.EmergencyStopped)
            {
                SignalEmergencyStopAtomic();
            }

            Volatile.Write(ref _integrityLockedFast, initialMode.IntegrityLocked ? 1 : 0);
            RefreshBreakerCache();
            PrepareStores();
            Reconcile(integrityLocked: initialMode.IntegrityLocked);
        }

        // 启动完成后在 _gate 锁外补发待发送的机外见证队列（含高优先伪造/锁定告警）
        FlushRemoteWitnessQueue(maxItems: 5);
    }

    private void LockIntegrity(string reason)
    {
        var t = ModeMachine.Apply(LoadMode(null), new ModeCommand(ModeCommandKind.IntegrityFailure, ModeMachine.GuardActor, Reason: reason), Now);
        using (var tx = _db.Begin())
        {
            SaveMode(t.State, tx);
            AddAlert(tx, "integrity", reason);
            // 链已损坏时仍然追加：新条目接在库里最后一条之后，便于事后取证
            _audit.Append(tx, "integrity_locked", "guard", new { reason });
            tx.Commit();
            _audit.FlushAnchor();
        }

        Volatile.Write(ref _integrityLockedFast, 1);
        EmitCheckpoint("integrity_locked", t.State, flushRemoteImmediately: true);
    }

    private void PrepareStores()
    {
        foreach (var q in _config.QuarantineRoots)
        {
            Directory.CreateDirectory(q);
            var info = _svc.Fs.Probe(q);
            if (info.Status == ProbeStatus.Exists && !info.IsReparsePoint)
            {
                _quarantineByVolume.TryAdd(info.VolumeSerial, q);
            }
        }

        Directory.CreateDirectory(_config.SnapshotRoot);
        _snapshotVolume = _svc.Fs.Probe(_config.SnapshotRoot).VolumeSerial;
    }

    /// <summary>
    /// 运行时的分区：在配置之外，把 Guard 自己的数据目录、配置所在目录、隔离区、快照区和程序目录一律加进「闲思自身文件」（永远拒绝，不出卡片）。
    /// 对磁盘上已存在的路径同时取其最终路径写法（RT-19，防止 8.3 短名导致匹配落空）。
    /// </summary>
    private static ZoneConfig RuntimeZones(GuardConfigFile cfg, GuardSettings settings, IGuardFileSystem fs, ISemanticReviewer? reviewer = null)
    {
        var z = cfg.ToZoneConfig();
        var self = new List<string>(z.SelfPaths);
        var seen = new HashSet<string>(self, StringComparer.OrdinalIgnoreCase);

        void AddSelf(string candidate)
        {
            if (PathSyntax.TryParse(candidate, out var lp) == null && seen.Add(lp!.ToString()))
            {
                self.Add(lp.ToString());
            }
        }

        var extraPaths = cfg.QuarantineRoots.Append(cfg.SnapshotRoot)
            .Append(settings.DataDir)
            .Append(Path.GetDirectoryName(Path.GetFullPath(settings.ConfigPath))!)
            .Append(AppContext.BaseDirectory);
        if (reviewer is IConfigurableSemanticReviewer cfgRev && !string.IsNullOrWhiteSpace(cfgRev.ConfigPath))
        {
            extraPaths = extraPaths.Append(cfgRev.ConfigPath);
        }

        foreach (var p in extraPaths)
        {
            var full = Path.GetFullPath(p);
            AddSelf(full);
            var probe = fs.Probe(full);
            if (probe.Status == ProbeStatus.Exists && probe.FinalPath != null
                && PathSyntax.FromFinalPath(probe.FinalPath, out var finalLp) == null)
            {
                AddSelf(finalLp!.ToString());
            }
        }

        return z with { SelfPaths = self };
    }

    internal long AuditFrom() => long.TryParse(_db.GetMeta("audit_rebase_seq"), out var f) ? f : 1;

    // ------------------------------------------------------------------ 模式

    internal ModeState LoadMode(SqliteTransaction? tx)
    {
        var json = (string)_db.Scalar("SELECT json FROM mode_state WHERE id=1", tx)!;
        return JsonSerializer.Deserialize<ModeState>(json)!;
    }

    private void SaveMode(ModeState s, SqliteTransaction? tx) =>
        _db.Exec("INSERT INTO mode_state(id,json) VALUES(1,$j) ON CONFLICT(id) DO UPDATE SET json=excluded.json", tx, ("$j", JsonSerializer.Serialize(s)));

    /// <summary>读取当前模式（先处理到期自动回到沙箱；若原子停止标记已置位则立即体现为已停止）。</summary>
    public ModeState CurrentMode()
    {
        var fastStopped = IsEmergencyStoppedFast();
        var acquired = false;
        try
        {
            if (fastStopped)
            {
                Monitor.TryEnter(_gate, 0, ref acquired);
                if (!acquired)
                {
                    return new ModeState
                    {
                        Mode = PermissionMode.Sandbox,
                        ExpiresAt = null,
                        EmergencyStopped = true,
                        IntegrityLocked = IsIntegrityLockedFast(),
                        ChangedAt = Now,
                        ChangedBy = ModeMachine.ShellActor,
                    };
                }
            }
            else
            {
                Monitor.Enter(_gate, ref acquired);
            }

            var m = TickMode();
            return IsEmergencyStoppedFast() && !m.EmergencyStopped
                ? m with { Mode = PermissionMode.Sandbox, ExpiresAt = null, EmergencyStopped = true }
                : m;
        }
        finally
        {
            if (acquired)
            {
                Monitor.Exit(_gate);
            }
        }
    }

    private ModeState TickMode()
    {
        var s = LoadMode(null);
        var t = ModeMachine.Tick(s, Now);
        if (!ReferenceEquals(t, s))
        {
            using var tx = _db.Begin();
            SaveMode(t, tx);
            _audit.Append(tx, "mode_auto_revert", "guard", new { from = s.Mode.ToString(), to = t.Mode.ToString() });
            tx.Commit();
            _audit.FlushAnchor();
            EmitCheckpoint("mode_auto_revert", t, flushRemoteImmediately: false);
        }
        else if (t.Mode == PermissionMode.FullAccess)
        {
            MaybeEmitFullAccessHourlyCheckpoint(t);
        }

        return t;
    }

    internal bool IsEmergencyStoppedFast() => (Volatile.Read(ref _stopState) & 1L) != 0;

    /// <summary>与紧急停止联动的协作取消令牌（决策 50：急停置位时立即取消，恢复后重建）。</summary>
    internal CancellationToken EmergencyStopToken
    {
        get
        {
            lock (_stopCtsLock)
            {
                return _emergencyStopCts.Token;
            }
        }
    }

    internal string CancellationCode => IsEmergencyStoppedFast() ? ModeMachine.Stopped : IoCodes.Cancelled;

    private bool IsIntegrityLockedFast() => Volatile.Read(ref _integrityLockedFast) != 0;

    private void SignalEmergencyStopAtomic()
    {
        while (true)
        {
            var cur = Volatile.Read(ref _stopState);
            var next = (((cur >> 1) + 1) << 1) | 1L;
            if (Interlocked.CompareExchange(ref _stopState, next, cur) == cur && SignalActiveCommandsCancelled())
            {
                CancelEmergencyStopToken();
                RevokeActiveProxyAndSandboxes("emergency_stop");
                OnQqEmergencyStop();
                return;
            }
        }
    }

    private void CancelEmergencyStopToken()
    {
        CancellationTokenSource toCancel;
        lock (_stopCtsLock)
        {
            toCancel = _emergencyStopCts;
        }

        try
        {
            toCancel.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void ClearEmergencyStopIfUnchanged(long observedStopState)
    {
        if (Interlocked.CompareExchange(ref _stopState, observedStopState & ~1L, observedStopState) == observedStopState)
        {
            CancellationTokenSource? old = null;
            lock (_stopCtsLock)
            {
                if (!IsEmergencyStoppedFast() && !_disposed)
                {
                    old = _emergencyStopCts;
                    _emergencyStopCts = new CancellationTokenSource();
                }
            }

            old?.Dispose();
        }
    }

    private void ThrowIfEmergencyStopped()
    {
        if (IsEmergencyStoppedFast())
        {
            throw new GuardIoException(ModeMachine.Stopped);
        }
    }

    private TimeSpan EffectiveReviewBudget =>
        _settings.ReviewBudget > TimeSpan.Zero && _settings.ReviewBudget < TimeSpan.FromSeconds(MaxReviewBudgetSeconds)
            ? _settings.ReviewBudget
            : TimeSpan.FromSeconds(MaxReviewBudgetSeconds);

    // ------------------------------------------------------------------ 公共辅助

    private void AuditNow(string kind, string actor, object payload)
    {
        var seq = _audit.Append(null, kind, actor, payload);
        if (kind is not ("forged_witness_detected" or "remote_witness_unreachable_24h"))
        {
            MaybeEmitAuditIntervalCheckpoint(seq);
        }
    }

    private void AddAlert(SqliteTransaction? tx, string kind, string message) =>
        _db.Exec("INSERT INTO alerts(at,kind,message) VALUES($a,$k,$m)", tx, ("$a", GuardDb.Ts(Now)), ("$k", kind), ("$m", message));

    private bool IsTripped(string name) => _db.Scalar("SELECT 1 FROM breakers WHERE name=$n", null, ("$n", name)) != null;

    private string? AnyTripped() => _db.Scalar("SELECT name FROM breakers ORDER BY name LIMIT 1") as string;

    private IReadOnlyList<BreakerEntry> LoadTrippedBreakers() =>
        _db.Query(
            "SELECT name, tripped_at, reason FROM breakers ORDER BY name",
            r => new BreakerEntry(r.GetString(0), r.GetString(1), r.GetString(2)));

    private IReadOnlyList<BreakerEntry> RefreshBreakerCache()
    {
        var list = LoadTrippedBreakers();
        _lastKnownBreakers = list;
        _lastKnownBreaker = list.Count > 0 ? list[0].Name : null;
        return list;
    }

    private void Trip(string name, string reason)
    {
        using (var tx = _db.Begin())
        {
            _db.Exec("INSERT OR IGNORE INTO breakers(name,tripped_at,reason) VALUES($n,$a,$r)", tx, ("$n", name), ("$a", GuardDb.Ts(Now)), ("$r", reason));
            AddAlert(tx, "breaker", $"{name}: {reason}");
            _audit.Append(tx, "breaker_tripped", "guard", new { name, reason });
            tx.Commit();
            _audit.FlushAnchor();
        }

        RefreshBreakerCache();
    }

    /// <summary>通道事件（每次连接的接受与拒绝、控制通道登记/拒绝）写入审计。不等待 _gate，仅由 GuardDb/AuditLog 独立锁串行落盘。</summary>
    public void RecordChannelEvent(string channel, int pid, string? image, bool accepted, string reason)
    {
        AuditNow("channel", "guard", new { channel, pid, image, accepted, reason });
    }

    /// <summary>Guard 内部定时维护入口：以 guard:maintenance 身份记审计，不冒用 shell 身份（RT-19）；紧急停止时跳过副作用。</summary>
    public ToolOutcome RunScheduledMaintenance()
    {
        if (IsEmergencyStoppedFast())
        {
            var denied = ToolOutcome.Denied(ModeMachine.Stopped);
            AuditNow("maintenance", "guard:maintenance", new { ok = false, code = denied.Code });
            return denied;
        }

        ToolOutcome outcome;
        lock (_gate)
        {
            outcome = ApMaintenance();
            AuditNow("maintenance", "guard:maintenance", new { ok = !outcome.IsError, code = outcome.Code });
        }

        if (!outcome.IsError)
        {
            FlushRemoteWitnessQueue();
        }

        return outcome;
    }

    internal static string NewId(string prefix) => prefix + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CancellationTokenSource? stopCts;
        lock (_stopCtsLock)
        {
            stopCts = _emergencyStopCts;
        }

        try { stopCts.Cancel(); } catch { }
        try { stopCts.Dispose(); } catch { }
        try { StopAllVirtualDesktops("guard_dispose"); } catch { }
        try { KillAllActiveBrowsers("guard_dispose"); } catch { }
        try { DisposeBilibiliComponents(); } catch { }
        try { DisposeQqComponents(); } catch { }
        try { _outboundProxy?.Dispose(); } catch { }
        _db.Dispose();
    }
}
