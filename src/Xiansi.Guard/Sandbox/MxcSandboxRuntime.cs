using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Mxc.Sdk.V1;

namespace Xiansi.Guard.Sandbox;

/// <summary>
/// 基于 Microsoft.Mxc.Sdk 1.1.0 的自由区代码沙箱运行时（总方案第 12.5 节 / 第 58 条路径 A）。
/// - 代理档位：Egress.Default=Deny + RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Allow；
/// - 断网档位：Egress.Default=Deny + Ingress.Default=Deny + Ingress.HostLoopback=Deny；
/// - 两档 UI：strict（ui.disable=true）与 compat（禁剪贴板/输入注入/桌面切换/系统设置）；
/// - 环境变量白名单（InheritDefaultEnvironment=false）；
/// - 不静默降级：执行前必须调用 Probe，不满足即拒绝；退出后扫描残留 AppContainer ACE。
/// </summary>
public sealed class MxcSandboxRuntime : ISandboxRuntime
{
    public SandboxProbeResult Probe(SandboxExecutionRequest request)
    {
        var req = BuildContainerRequest(request);
        var warnings = new List<string>();
        try
        {
            var probe = MxcContainer.Probe(req);
            if (probe.Warnings is not null)
            {
                warnings.AddRange(probe.Warnings);
            }

            return new SandboxProbeResult(
                string.IsNullOrEmpty(probe.Error),
                probe.Tier?.ToString(),
                warnings,
                probe.Error);
        }
        catch (MxcException ex)
        {
            return new SandboxProbeResult(
                false,
                null,
                warnings,
                $"MxcException Code={ex.Code} Native={ex.NativeCode} Op={ex.Operation} Msg={ex.Message}");
        }
        catch (Exception ex)
        {
            return new SandboxProbeResult(false, null, warnings, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    public async Task<SandboxExecutionResult> ExecuteAsync(SandboxExecutionRequest request, CancellationToken ct)
    {
        var req = BuildContainerRequest(request);
        try
        {
            var result = await MxcContainer.RunAsync(req, options: null, cancellationToken: ct).ConfigureAwait(false);
            var residuals = FindResidualAppContainerAces(request.RunTempDir);
            return new SandboxExecutionResult(
                Succeeded: !result.TimedOut,
                ExitCode: result.ExitCode,
                Stdout: result.Stdout ?? string.Empty,
                Stderr: result.Stderr ?? string.Empty,
                TimedOut: result.TimedOut,
                Cancelled: false,
                ErrorCode: result.TimedOut ? "sandbox_timeout" : null,
                ErrorDetail: result.TimedOut ? "sandbox container timed out" : null,
                ResidualAces: residuals);
        }
        catch (OperationCanceledException)
        {
            var residuals = FindResidualAppContainerAces(request.RunTempDir);
            return new SandboxExecutionResult(
                Succeeded: false,
                ExitCode: -1,
                Stdout: string.Empty,
                Stderr: string.Empty,
                TimedOut: false,
                Cancelled: true,
                ErrorCode: "sandbox_cancelled",
                ErrorDetail: "sandbox execution cancelled by emergency stop or gaming yield",
                ResidualAces: residuals);
        }
        catch (MxcException ex)
        {
            var residuals = FindResidualAppContainerAces(request.RunTempDir);
            return new SandboxExecutionResult(
                Succeeded: false,
                ExitCode: -1,
                Stdout: string.Empty,
                Stderr: string.Empty,
                TimedOut: false,
                Cancelled: false,
                ErrorCode: "sandbox_mxc_error",
                ErrorDetail: $"MxcException Code={ex.Code} Native={ex.NativeCode} Op={ex.Operation} Msg={ex.Message}",
                ResidualAces: residuals);
        }
        catch (Exception ex)
        {
            var residuals = FindResidualAppContainerAces(request.RunTempDir);
            return new SandboxExecutionResult(
                Succeeded: false,
                ExitCode: -1,
                Stdout: string.Empty,
                Stderr: string.Empty,
                TimedOut: false,
                Cancelled: false,
                ErrorCode: "sandbox_runtime_error",
                ErrorDetail: $"{ex.GetType().Name}: {ex.Message}",
                ResidualAces: residuals);
        }
    }

    public static ContainerRequest BuildContainerRequest(SandboxExecutionRequest request)
    {
        NetworkPolicy networkPolicy;
        if (request.NetworkMode == SandboxNetworkMode.Proxy && request.GuardProxyPort.HasValue)
        {
            networkPolicy = new NetworkPolicy
            {
                Egress = new NetworkEgressPolicy { Default = NetworkAction.Deny },
                Ingress = new NetworkIngressPolicy
                {
                    Default = NetworkAction.Allow,
                    HostLoopback = NetworkAction.Allow,
                },
                RuntimeConfig = new NetworkRuntimeConfig
                {
                    NetworkProxy = $"http://127.0.0.1:{request.GuardProxyPort.Value}",
                },
            };
        }
        else
        {
            networkPolicy = new NetworkPolicy
            {
                Egress = new NetworkEgressPolicy { Default = NetworkAction.Deny },
                Ingress = new NetworkIngressPolicy
                {
                    Default = NetworkAction.Deny,
                    HostLoopback = NetworkAction.Deny,
                },
            };
        }

        var fsPolicy = new FilesystemPolicy
        {
            ReadwritePaths = { request.PlaygroundRoot, request.RunTempDir },
        };
        foreach (var ro in request.ReadonlyPaths)
        {
            if (!string.IsNullOrWhiteSpace(ro) && Directory.Exists(ro))
            {
                fsPolicy.ReadonlyPaths.Add(ro);
            }
        }

        foreach (var denied in request.DeniedPaths)
        {
            if (!string.IsNullOrWhiteSpace(denied))
            {
                fsPolicy.DeniedPaths.Add(denied);
            }
        }

        var uiPolicy = new UiPolicy
        {
            Disable = request.UiProfile == SandboxUiProfile.Strict,
            Clipboard = ClipboardPolicy.None,
            AllowInputInjection = false,
        };

        var env = new Dictionary<string, string>(request.Environment, StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory))
        {
            Directory.CreateDirectory(request.WorkingDirectory);
        }

        var normalizedCommand = NormalizeSandboxCommand(request.Command, out var shellInstallDir);
        if (!string.IsNullOrWhiteSpace(shellInstallDir) && Directory.Exists(shellInstallDir))
        {
            fsPolicy.ReadonlyPaths.Add(shellInstallDir);
        }

        return new ContainerRequest(normalizedCommand)
        {
            Containment = new Containment.ProcessContainer
            {
                Ui = new ProcessContainerUiPolicy
                {
                    Isolation = ProcessContainerUiIsolation.Container,
                    DesktopSystemControl = false,
                    SystemSettings = ProcessContainerSystemSettings.None,
                    Ime = false,
                },
            },
            Filesystem = fsPolicy,
            Network = networkPolicy,
            Ui = uiPolicy,
            Environment = env,
            InheritDefaultEnvironment = false,
            WorkingDirectory = request.WorkingDirectory,
            TimeoutMs = request.TimeoutMs,
        };
    }

    /// <summary>扫描指定目录及其一级子目录，检测是否残留 AppContainer SID (S-1-15-2-*) 的显式 ACE。</summary>
    public IReadOnlyList<string> FindResidualAppContainerAces(string rootDir)
    {
        var residuals = new List<string>();
        if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
        {
            return residuals;
        }

        var dirs = new List<string> { rootDir };
        try
        {
            dirs.AddRange(Directory.GetDirectories(rootDir, "*", SearchOption.TopDirectoryOnly));
        }
        catch
        {
        }

        foreach (var dir in dirs)
        {
            try
            {
                var sec = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
                var rules = sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
                foreach (FileSystemAccessRule rule in rules)
                {
                    var sid = rule.IdentityReference.Value;
                    if (sid.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase))
                    {
                        residuals.Add($"{dir} -> {sid} ({rule.FileSystemRights})");
                    }
                }
            }
            catch (Exception ex)
            {
                residuals.Add($"{dir} -> ACL_READ_ERROR:{ex.Message}");
            }
        }

        return residuals;
    }

    private static string NormalizeSandboxCommand(string command, out string? shellInstallDir)
    {
        shellInstallDir = null;
        var trimmed = command.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return trimmed;
        }

        // 若命令已以绝对路径 .exe 开头（带或不带引号），直接透传给 MXC CreateProcessW
        var firstToken = trimmed.StartsWith('"')
            ? trimmed[1..].Split('"', 2)[0]
            : trimmed.Split(' ', 2)[0];
        if (Path.IsPathRooted(firstToken) && firstToken.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(firstToken))
        {
            return trimmed;
        }

        // 优先使用 PowerShell 7（如 pwsh 7.7.0），并统一输出为 UTF-8（无 BOM），避免 cmd.exe 的 GBK 乱码
        var pwshExe = ResolvePwshPath();
        if (pwshExe is not null)
        {
            shellInstallDir = Path.GetDirectoryName(pwshExe);
            var script = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding;\n" + trimmed;
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            return $"\"{pwshExe}\" -NoProfile -NonInteractive -EncodedCommand {encoded}";
        }

        var cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        return $"\"{cmdExe}\" /d /c \"chcp 65001 >nul & {trimmed}\"";
    }

    private static string? ResolvePwshPath()
    {
        var candidates = new List<string>
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7-preview", "pwsh.exe"),
        };

        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                candidates.Add(Path.Combine(dir, "pwsh.exe"));
            }
        }

        foreach (var candidate in candidates)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch
            {
            }
        }

        return null;
    }
}
