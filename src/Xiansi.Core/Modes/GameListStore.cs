using System.Text.Json;
using System.Text.RegularExpressions;
using Xiansi.Core.Storage;

namespace Xiansi.Core.Modes;

/// <summary>
/// 用户自定义游戏让路进程清单持久化存储（存入 <c>core.db</c> 的 <c>meta</c> 表）。
/// 严格校验每个进程名，拒绝路径分隔符、通配符与关键系统/核心进程，按大小写不敏感去重，并在更新后立即通知游戏检测器。
/// </summary>
public sealed partial class GameListStore
{
    public const int MaxCustomProcesses = 200;
    public const int MaxProcessNameLength = 64;

    private const string MetaProcessesKey = "games.custom_processes";
    private const string MetaUpdatedAtKey = "games.updated_at";

    private static readonly Regex ValidProcessNameRx = ValidProcessNameRegex();

    private static readonly HashSet<string> ForbiddenSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "dwm.exe",
        "svchost.exe",
        "csrss.exe",
        "lsass.exe",
        "smss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "taskhostw.exe",
        "sihost.exe",
        "ctfmon.exe",
        "conhost.exe",
        "dllhost.exe",
        "runtimebroker.exe",
        "searchhost.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wuauclt.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "fontdrvhost.exe",
        "wudfhost.exe",
        "dashost.exe",
        "smartscreen.exe",
        "taskmgr.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "xiansi.guard.exe",
        "xiansi.core.exe",
        "xiansi.supervisor.exe",
        "xiansi.shell.exe",
        "xiansi.agent.exe",
        "xiansi.confirm.exe",
    };

    private readonly CoreDb _db;
    private readonly TimeProvider _clock;

    public GameListStore(CoreDb db, TimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    /// <summary>自定义进程清单更新事件（用于与 <see cref="Xiansi.Common.Games.GameDetector"/> 实时联动）。</summary>
    public event Action<IReadOnlyList<string>>? Changed;

    public (IReadOnlyList<string> CustomProcesses, DateTimeOffset UpdatedAt) Get()
    {
        var raw = _db.GetMeta(MetaProcessesKey);
        var updatedRaw = _db.GetMeta(MetaUpdatedAtKey);
        var updatedAt = !string.IsNullOrWhiteSpace(updatedRaw)
            ? CoreDb.ParseTs(updatedRaw)
            : _clock.GetUtcNow();

        if (string.IsNullOrWhiteSpace(raw))
        {
            return ([], updatedAt);
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<List<string>>(raw);
            if (parsed == null)
            {
                return ([], updatedAt);
            }

            return (parsed, updatedAt);
        }
        catch (JsonException)
        {
            return ([], updatedAt);
        }
    }

    public static bool TryValidateAndNormalize(
        IReadOnlyList<string> input,
        out IReadOnlyList<string> normalized,
        out string? error)
    {
        normalized = [];
        error = null;

        if (input.Count > MaxCustomProcesses)
        {
            error = $"custom_processes 最多允许 {MaxCustomProcesses} 项";
            return false;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>(input.Count);

        foreach (var raw in input)
        {
            if (string.IsNullOrEmpty(raw))
            {
                error = "进程名不能为空";
                return false;
            }

            if (raw.Length > MaxProcessNameLength)
            {
                error = $"进程名长度不能超过 {MaxProcessNameLength} 个字符";
                return false;
            }

            if (raw.Contains('/', StringComparison.Ordinal)
                || raw.Contains('\\', StringComparison.Ordinal)
                || raw.Contains('*', StringComparison.Ordinal)
                || raw.Contains('?', StringComparison.Ordinal)
                || raw.Contains("..", StringComparison.Ordinal)
                || raw.StartsWith('.'))
            {
                error = "进程名不能包含路径分隔符、通配符或非法前缀";
                return false;
            }

            if (!ValidProcessNameRx.IsMatch(raw))
            {
                error = "进程名必须符合 ^[A-Za-z0-9._-]+\\.exe$";
                return false;
            }

            if (ForbiddenSystemProcesses.Contains(raw))
            {
                error = $"禁止将系统或核心进程加入游戏清单：{raw}";
                return false;
            }

            if (seen.Add(raw))
            {
                result.Add(raw);
            }
        }

        normalized = result;
        return true;
    }

    public (bool Ok, IReadOnlyList<string> CustomProcesses, DateTimeOffset UpdatedAt, string? Error) Set(IReadOnlyList<string> input)
    {
        if (!TryValidateAndNormalize(input, out var normalized, out var error))
        {
            return (false, [], _clock.GetUtcNow(), error);
        }

        var now = _clock.GetUtcNow();
        var json = JsonSerializer.Serialize(normalized);
        _db.InTransaction(() =>
        {
            _db.SetMeta(MetaProcessesKey, json);
            _db.SetMeta(MetaUpdatedAtKey, CoreDb.Ts(now));
            return 0;
        });

        Changed?.Invoke(normalized);
        return (true, normalized, now, null);
    }

    [GeneratedRegex(@"^[A-Za-z0-9._-]+\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ValidProcessNameRegex();
}
