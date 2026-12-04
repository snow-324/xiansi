using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;

namespace Xiansi.Shell.Bridge;

public enum ElevatedConfirmStatus
{
    Completed,
    Cancelled,
    TimedOut,
    LaunchFailed,
}

public sealed record ElevatedConfirmResult(ElevatedConfirmStatus Status, int? ExitCode = null, string? Error = null);

/// <summary>
/// 独立提权确认窗口（<c>Xiansi.Confirm.exe</c>）启动器抽象（ADR-036 第 5 节）。
/// 自动化测试注入无 UAC 替身；生产实现经 <c>ShellExecuteExW("runas")</c> 拉起，
/// 仅传递 <c>--action &lt;actionId&gt;</c>，严禁透传操作摘要。
/// </summary>
public interface IElevatedConfirmLauncher
{
    Task<ElevatedConfirmResult> LaunchAndWaitAsync(string actionId, TimeSpan timeout, CancellationToken ct);
}

public sealed partial class ShellExecuteElevatedConfirmLauncher : IElevatedConfirmLauncher
{
    private const int ErrorCancelled = 1223;
    private static readonly Regex SafeActionIdRx = SafeActionIdRegex();
    private readonly string? _explicitExePath;

    public ShellExecuteElevatedConfirmLauncher(string? explicitExePath = null)
    {
        _explicitExePath = explicitExePath;
    }

    public async Task<ElevatedConfirmResult> LaunchAndWaitAsync(string actionId, TimeSpan timeout, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(actionId) || !SafeActionIdRx.IsMatch(actionId))
        {
            return new ElevatedConfirmResult(ElevatedConfirmStatus.LaunchFailed, Error: "invalid_action_id");
        }

        var exePath = ResolveConfirmExePath();
        if (exePath == null)
        {
            return new ElevatedConfirmResult(ElevatedConfirmStatus.LaunchFailed, Error: "confirm_exe_not_found");
        }

        try
        {
            // 防掉包原则（ADR-036 第 5 节）：仅传递 --action <actionId>，绝不透传摘要。
            // UseShellExecute = true + Verb = "runas" 在 Windows 上通过 ShellExecuteExW("runas") 触发 UAC。
            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--action {actionId}",
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? string.Empty,
            };

            using var process = Process.Start(psi);
            if (process == null)
            {
                return new ElevatedConfirmResult(ElevatedConfirmStatus.LaunchFailed, Error: "process_start_null");
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            try
            {
                await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return new ElevatedConfirmResult(ElevatedConfirmStatus.TimedOut, Error: "confirm_timeout");
            }

            return process.ExitCode == 0
                ? new ElevatedConfirmResult(ElevatedConfirmStatus.Completed, process.ExitCode)
                : new ElevatedConfirmResult(ElevatedConfirmStatus.Cancelled, process.ExitCode);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            return new ElevatedConfirmResult(ElevatedConfirmStatus.Cancelled, Error: "uac_cancelled");
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
        {
            return new ElevatedConfirmResult(ElevatedConfirmStatus.LaunchFailed, Error: ex.GetType().Name);
        }
    }

    private string? ResolveConfirmExePath()
    {
        if (!string.IsNullOrWhiteSpace(_explicitExePath))
        {
            return File.Exists(_explicitExePath) ? _explicitExePath : null;
        }

        var beside = Path.Combine(AppContext.BaseDirectory, "Xiansi.Confirm.exe");
        if (File.Exists(beside))
        {
            return beside;
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var depth = 0; dir != null && depth < 8; depth++, dir = dir.Parent)
        {
            foreach (var cfg in new[] { "Debug", "Release" })
            {
                var candidate = Path.Combine(dir.FullName, "src", "Xiansi.Confirm", "bin", cfg, "net10.0-windows", "Xiansi.Confirm.exe");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeActionIdRegex();
}
