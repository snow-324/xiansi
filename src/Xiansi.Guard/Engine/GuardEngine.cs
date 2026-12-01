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
}

/// <summary>
/// Guard 引擎：闲思所有动作的唯一执行者。所有调用都经过一道串行门，按总方案 12.2 的流水线执行：
/// 校验 → 规范化路径 → 分区 → 关键权限 → 语义审查（只拦不放）→ 配额熔断 → 游戏检查 → 意图日志 → 执行 → 核验 → 审计。
/// </summary>
public sealed partial class GuardEngine : IDisposable
{
    public const string BreakerDeleteFlood = "delete_flood";
    public const string BreakerRepeatedError = "repeated_error";

    private readonly object _gate = new();
    private readonly GuardSettings _settings;
    private readonly GuardServices _svc;
    private readonly GuardDb _db;
    private readonly AuditLog _audit;
    private readonly PathNormalizer _norm;
    private readonly SlidingWindow _calls = new(TimeSpan.FromMinutes(1));
    private readonly Dictionary<string, SlidingWindow> _errors = new(StringComparer.Ordinal);
    private readonly Dictionary<ulong, string> _quarantineByVolume = [];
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
        _configHash = configHash;
        _zones = new ZoneMap(RuntimeZones(config, settings));
        _norm = new PathNormalizer(svc.Fs);
        Directory.CreateDirectory(settings.DataDir);
        _db = new GuardDb(Path.Combine(settings.DataDir, "guard.db"));
        _audit = new AuditLog(_db, Path.Combine(settings.DataDir, "audit"), svc.Clock);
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

            // 1) 审计链（先于一切写审计的动作）
            var auditErr = _audit.Verify(AuditFrom());

            // 2) 配置哈希：首次启动登记（TOFU），之后必须一致
            var known = _db.GetMeta("config_hash");
            string? configErr = null;
            if (known == null)
            {
                _db.SetMeta("config_hash", _configHash);
                AuditNow("config_baselined", "guard", new { hash = _configHash });
            }
            else if (known != _configHash)
            {
                configErr = "config_hash_mismatch";
            }

            if (auditErr != null || configErr != null)
            {
                var reason = string.Join("; ", new[] { auditErr, configErr }.Where(x => x != null));
                LockIntegrity(reason);
            }
            else
            {
                // 锚点可能因「提交后、刷新锚点前崩溃」而落后，链本身完好时追平
                _audit.ResyncAnchor();
            }

            PrepareStores();
            Reconcile();
        }
    }

    private void LockIntegrity(string reason)
    {
        var t = ModeMachine.Apply(LoadMode(null), new ModeCommand(ModeCommandKind.IntegrityFailure, ModeMachine.GuardActor, Reason: reason), Now);
        using var tx = _db.Begin();
        SaveMode(t.State, tx);
        AddAlert(tx, "integrity", reason);
        // 链已损坏时仍然追加：新条目接在库里最后一条之后，便于事后取证
        _audit.Append(tx, "integrity_locked", "guard", new { reason });
        tx.Commit();
        _audit.FlushAnchor();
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
    /// </summary>
    private static ZoneConfig RuntimeZones(GuardConfigFile cfg, GuardSettings settings)
    {
        var z = cfg.ToZoneConfig();
        var self = new List<string>(z.SelfPaths);
        foreach (var p in cfg.QuarantineRoots.Append(cfg.SnapshotRoot)
                     .Append(settings.DataDir)
                     .Append(Path.GetDirectoryName(Path.GetFullPath(settings.ConfigPath))!)
                     .Append(AppContext.BaseDirectory))
        {
            if (PathSyntax.TryParse(Path.GetFullPath(p), out var lp) == null)
            {
                self.Add(lp!.ToString());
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

    /// <summary>读取当前模式（先处理到期自动回到沙箱）。</summary>
    public ModeState CurrentMode()
    {
        lock (_gate)
        {
            return TickMode();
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
        }

        return t;
    }

    // ------------------------------------------------------------------ 公共辅助

    private void AuditNow(string kind, string actor, object payload)
    {
        _audit.Append(null, kind, actor, payload);
    }

    private void AddAlert(SqliteTransaction? tx, string kind, string message) =>
        _db.Exec("INSERT INTO alerts(at,kind,message) VALUES($a,$k,$m)", tx, ("$a", GuardDb.Ts(Now)), ("$k", kind), ("$m", message));

    private bool IsTripped(string name) => _db.Scalar("SELECT 1 FROM breakers WHERE name=$n", null, ("$n", name)) != null;

    private string? AnyTripped() => _db.Scalar("SELECT name FROM breakers ORDER BY name LIMIT 1") as string;

    private void Trip(string name, string reason)
    {
        using var tx = _db.Begin();
        _db.Exec("INSERT OR IGNORE INTO breakers(name,tripped_at,reason) VALUES($n,$a,$r)", tx, ("$n", name), ("$a", GuardDb.Ts(Now)), ("$r", reason));
        AddAlert(tx, "breaker", $"{name}: {reason}");
        _audit.Append(tx, "breaker_tripped", "guard", new { name, reason });
        tx.Commit();
        _audit.FlushAnchor();
    }

    /// <summary>通道事件（每次连接的接受与拒绝）写入审计。</summary>
    public void RecordChannelEvent(string channel, int pid, string? image, bool accepted, string reason)
    {
        lock (_gate)
        {
            AuditNow("channel", "guard", new { channel, pid, image, accepted, reason });
        }
    }

    internal static string NewId(string prefix) => prefix + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _db.Dispose();
    }
}
