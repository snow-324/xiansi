using System.Collections;
using System.Diagnostics;
using System.Text;

namespace Xiansi.Agent;

public enum AgentShellKind
{
    PowerShell = 0,
    Cmd = 1,
    Bash = 2,
}

public sealed record AgentCommandRequest(
    AgentShellKind Shell,
    string Command,
    string WorkingDirectory,
    int TimeoutSeconds = 60,
    int MaxOutputBytes = 256 * 1024,
    bool KillOnVisibleWindow = true);

public sealed record AgentCommandResult(
    bool Ok,
    int ExitCode,
    string Stdout,
    string Stderr,
    bool TimedOut,
    bool Cancelled,
    bool PopupKilled,
    bool OutputTruncated,
    string? Error = null);

/// <summary>
/// 用户会话受控命令执行器（M7-3 / M7-总览 第 1、2 条）：
/// - PowerShell 固定使用系统自带 5.1（<c>%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe</c>）加 <c>-NoLogo -NoProfile -NonInteractive</c>；
/// - Cmd 固定使用 <c>cmd.exe /d /s /c</c>（关闭 AutoRun）；
/// - Bash 固定使用 Git Bash <c>bash.exe --noprofile --norc -c</c>；
/// - 严格使用白名单环境变量，绝不透传任何 API Key、Token 或凭据；
/// - 全程 <c>CREATE_NO_WINDOW</c> + Job Object 管整棵进程树 + 防弹窗看门狗。
/// </summary>
public sealed class AgentCommandRunner
{
    private static readonly HashSet<string> AllowedEnvVars = new(StringComparer.OrdinalIgnoreCase)
    {
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
        "PROCESSOR_LEVEL",
        "PROCESSOR_REVISION",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
        "ProgramData",
        "PUBLIC",
        "SystemDrive",
        "USERNAME",
        "USERDOMAIN",
        "COMPUTERNAME",
        "PATH",
    };

    private static readonly string[] SecretEnvSubstrings =
    [
        "KEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "COOKIE",
        "BEARER",
        "DEEPSEEK",
        "OPENAI",
        "ANTHROPIC",
        "GEMINI",
        "AZURE_",
        "AWS_",
        "GITHUB_",
    ];

    public static Dictionary<string, string> BuildSanitizedEnvironment(IReadOnlyDictionary<string, string>? source = null)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        IEnumerable<KeyValuePair<string, string>> entries;
        if (source != null)
        {
            entries = source;
        }
        else
        {
            var list = new List<KeyValuePair<string, string>>();
            foreach (DictionaryEntry de in Environment.GetEnvironmentVariables())
            {
                if (de.Key is string k && de.Value is string v)
                {
                    list.Add(new KeyValuePair<string, string>(k, v));
                }
            }

            entries = list;
        }

        foreach (var (k, v) in entries)
        {
            if (string.IsNullOrWhiteSpace(k) || !AllowedEnvVars.Contains(k))
            {
                continue;
            }

            if (IsSensitiveEnvName(k))
            {
                continue;
            }

            result[k] = v;
        }

        var sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(sysRoot))
        {
            result.TryAdd("SystemRoot", sysRoot);
            result.TryAdd("WINDIR", sysRoot);
            result.TryAdd("COMSPEC", Path.Combine(sysRoot, "System32", "cmd.exe"));
        }

        return result;
    }

    private static bool IsSensitiveEnvName(string name)
    {
        foreach (var s in SecretEnvSubstrings)
        {
            if (name.Contains(s, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static (string Executable, string[] Arguments) ResolveInterpreter(AgentShellKind shell, string command)
    {
        var sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(sysRoot))
        {
            sysRoot = @"C:\Windows";
        }

        switch (shell)
        {
            case AgentShellKind.PowerShell:
            {
                var ps = Path.Combine(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
                return (ps, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command]);
            }

            case AgentShellKind.Cmd:
            {
                var cmd = Path.Combine(sysRoot, "System32", "cmd.exe");
                return (cmd, ["/d", "/s", "/c", command]);
            }

            case AgentShellKind.Bash:
            {
                var bash = FindGitBash()
                    ?? throw new FileNotFoundException("Git Bash executable not found");
                return (bash, ["--noprofile", "--norc", "-c", command]);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(shell), shell, "unsupported shell");
        }
    }

    public static string? FindGitBash()
    {
        string?[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Git", "bin", "bash.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Git", "usr", "bin", "bash.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Git", "bin", "bash.exe"),
            @"C:\Program Files\Git\bin\bash.exe",
            @"D:\Git\bin\bash.exe",
        ];
        foreach (var c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c) && File.Exists(c))
            {
                return c;
            }
        }

        return null;
    }

    public async Task<AgentCommandResult> RunAsync(AgentCommandRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.Command))
        {
            return new AgentCommandResult(false, -1, "", "", false, false, false, false, "empty_command");
        }

        if (string.IsNullOrWhiteSpace(request.WorkingDirectory) || !Directory.Exists(request.WorkingDirectory))
        {
            return new AgentCommandResult(false, -1, "", "", false, false, false, false, "working_dir_not_found");
        }

        string exe;
        string[] args;
        try
        {
            (exe, args) = ResolveInterpreter(request.Shell, request.Command);
        }
        catch (Exception ex)
        {
            return new AgentCommandResult(false, -1, "", "", false, false, false, false, ex.Message);
        }

        var timeout = TimeSpan.FromSeconds(Math.Clamp(request.TimeoutSeconds, 1, 300));
        var maxBytes = Math.Clamp(request.MaxOutputBytes, 1024, 2 * 1024 * 1024);

        var psi = new ProcessStartInfo(exe)
        {
            WorkingDirectory = request.WorkingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        psi.Environment.Clear();
        foreach (var (k, v) in BuildSanitizedEnvironment())
        {
            psi.Environment[k] = v;
        }

        using var job = new ProcessTreeJob();
        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
        {
            return new AgentCommandResult(false, -1, "", "", false, false, false, false, "process_start_failed");
        }

        var assigned = false;
        try
        {
            assigned = job.TryAssignProcess(proc.Handle);
        }
        catch
        {
            assigned = false;
        }

        if (!assigned)
        {
            job.KillTree(1);
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }

            return new AgentCommandResult(false, -1, "", "", false, false, false, false, "job_assign_failed");
        }

        try
        {
            proc.StandardInput.Close();
        }
        catch
        {
        }

        var timedOut = false;
        var cancelled = false;
        var popupKilled = false;

        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        using var killReg = linkedCts.Token.Register(() =>
        {
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
            }
            else if (timeoutCts.IsCancellationRequested)
            {
                timedOut = true;
            }

            job.KillTree(1);
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }
        });

        var stdoutTask = ReadBoundedAsync(proc.StandardOutput, maxBytes);
        var stderrTask = ReadBoundedAsync(proc.StandardError, maxBytes);

        // 防主桌面弹窗看门狗（轮询作业内子进程是否创建了主桌面可见顶层窗口）
        using var watchdogCts = new CancellationTokenSource();
        var watchdogTask = request.KillOnVisibleWindow
            ? Task.Run(async () =>
            {
                while (!watchdogCts.IsCancellationRequested && !proc.HasExited)
                {
                    if (job.HasVisibleWindowOnDesktop())
                    {
                        popupKilled = true;
                        job.KillTree(1);
                        try
                        {
                            proc.Kill(entireProcessTree: true);
                        }
                        catch
                        {
                        }

                        return;
                    }

                    try
                    {
                        await Task.Delay(50, watchdogCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
            })
            : Task.CompletedTask;

        try
        {
            await proc.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
            }
            else if (timeoutCts.IsCancellationRequested)
            {
                timedOut = true;
            }

            job.KillTree(1);
            try
            {
                await proc.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            catch
            {
            }
        }
        finally
        {
            await watchdogCts.CancelAsync().ConfigureAwait(false);
            try
            {
                await watchdogTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch
            {
            }

            // 确保残留孙进程全部随作业终结
            job.KillTree(0);
        }

        var (stdout, outTrunc) = await WaitStreamSafeAsync(stdoutTask).ConfigureAwait(false);
        var (stderr, errTrunc) = await WaitStreamSafeAsync(stderrTask).ConfigureAwait(false);

        var exitCode = proc.HasExited ? proc.ExitCode : -1;
        string? err = null;
        if (popupKilled)
        {
            err = "popup_window_blocked";
        }
        else if (cancelled)
        {
            err = "command_cancelled";
        }
        else if (timedOut)
        {
            err = "command_timeout";
        }

        return new AgentCommandResult(
            Ok: !timedOut && !cancelled && !popupKilled,
            ExitCode: exitCode,
            Stdout: stdout,
            Stderr: stderr,
            TimedOut: timedOut,
            Cancelled: cancelled,
            PopupKilled: popupKilled,
            OutputTruncated: outTrunc || errTrunc,
            Error: err);
    }

    private static async Task<(string Text, bool Truncated)> WaitStreamSafeAsync(Task<(string Text, bool Truncated)> task)
    {
        try
        {
            return await task.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch
        {
            return ("", false);
        }
    }

    private static async Task<(string Text, bool Truncated)> ReadBoundedAsync(StreamReader reader, int maxBytes)
    {
        var sb = new StringBuilder();
        var buf = new char[4096];
        var totalBytes = 0;
        var truncated = false;
        try
        {
            while (true)
            {
                var n = await reader.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                if (!truncated)
                {
                    var chunkBytes = Encoding.UTF8.GetByteCount(buf, 0, n);
                    if (totalBytes + chunkBytes <= maxBytes)
                    {
                        sb.Append(buf, 0, n);
                        totalBytes += chunkBytes;
                    }
                    else
                    {
                        var take = Math.Max(0, Math.Min(n, (maxBytes - totalBytes) / 3));
                        if (take > 0)
                        {
                            sb.Append(buf, 0, take);
                        }

                        truncated = true;
                    }
                }
            }
        }
        catch
        {
        }

        return (sb.ToString(), truncated);
    }
}
