using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Mxc.Sdk.V1;

namespace Spike.VirtualDesktopQ10;

/// <summary>
/// V5: MXC 会话容器最小探活与文件共享实测（普通权限、零 UAC）。
/// 若 V0 表明当前普通权限下不可用，直接标记 OBSERVED_UNAVAILABLE，绝不尝试提权。
/// </summary>
internal static class V5MxcSessionProbe
{
    public static async Task<V5Report> RunAsync(V0Report v0, Type? sessionContainmentType, UacMonitor uacMonitor)
    {
        Directory.CreateDirectory(SpikePaths.ShareDir);

        if (!v0.IsolationSessionAvailable)
        {
            return new V5Report(
                Status: "OBSERVED_UNAVAILABLE",
                Reason: "MxcContainer.Probe(null).Probes.IsolationSessionAvailable 为 false。",
                ColdStart: null,
                WarmStart: null,
                HostToContainerReadOk: false,
                ContainerToHostWriteOk: false,
                ResidualAppContainerAces: FindResidualAppContainerAces(SpikePaths.ShareDir),
                UacDetectedDuringV5: false);
        }

        if (sessionContainmentType is null)
        {
            return new V5Report(
                Status: "OBSERVED_UNAVAILABLE",
                Reason: v0.ProbeSessionError ?? "Microsoft.Mxc.Sdk 1.1.0 中未找到会话容器 Containment 子类。",
                ColdStart: null,
                WarmStart: null,
                HostToContainerReadOk: false,
                ContainerToHostWriteOk: false,
                ResidualAppContainerAces: FindResidualAppContainerAces(SpikePaths.ShareDir),
                UacDetectedDuringV5: false);
        }

        // SDK 1.1.0 的 request-aware Probe(req) 仅支持 ProcessContainer；
        // 当 Probe(null) 已报告 IsolationSessionAvailable=true 且错误仅为 UnsupportedContainment 时，
        // 仍直接执行最小 RunAsync 实测以获取真实运行期反馈（全程普通权限、零提权、200ms UAC 监控）。
        var isRequestAwareProbeLimitation = !string.IsNullOrEmpty(v0.ProbeSessionError)
            && v0.ProbeSessionError.Contains("UnsupportedContainment", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrEmpty(v0.ProbeSessionError) && !isRequestAwareProbeLimitation)
        {
            return new V5Report(
                Status: "OBSERVED_UNAVAILABLE",
                Reason: $"MxcContainer.Probe(SessionRequest) 返回错误：{v0.ProbeSessionError}",
                ColdStart: null,
                WarmStart: null,
                HostToContainerReadOk: false,
                ContainerToHostWriteOk: false,
                ResidualAppContainerAces: FindResidualAppContainerAces(SpikePaths.ShareDir),
                UacDetectedDuringV5: false);
        }

        var containment = V0MxcReflectionProbe.CreateContainmentInstance(sessionContainmentType);
        if (containment is null)
        {
            return new V5Report(
                Status: "OBSERVED_UNAVAILABLE",
                Reason: $"无法构造 {sessionContainmentType.FullName} 实例。",
                ColdStart: null,
                WarmStart: null,
                HostToContainerReadOk: false,
                ContainerToHostWriteOk: false,
                ResidualAppContainerAces: FindResidualAppContainerAces(SpikePaths.ShareDir),
                UacDetectedDuringV5: false);
        }

        // 准备宿主机共享目录金丝雀文件
        var hostFile = Path.Combine(SpikePaths.ShareDir, "host-to-container.txt");
        var containerOutFile = Path.Combine(SpikePaths.ShareDir, "container-to-host.txt");
        var canaryToken = $"VD0-HOST-CANARY-{Guid.NewGuid():N}";
        File.WriteAllText(hostFile, canaryToken);
        if (File.Exists(containerOutFile))
        {
            File.Delete(containerOutFile);
        }

        var exePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve current executable path.");
        var probeCmd = $"\"{exePath}\" --probe --share-dir \"{SpikePaths.ShareDir}\"";

        var uacHitsBefore = uacMonitor.HitCount;
        var cold = await RunOnceAsync("cold", containment, probeCmd).ConfigureAwait(false);

        SessionRunMetric? warm = null;
        if (cold.Succeeded)
        {
            warm = await RunOnceAsync("warm", containment, probeCmd).ConfigureAwait(false);
        }

        var uacDuringV5 = uacMonitor.HitCount > uacHitsBefore;
        var hostToContainerOk = !string.IsNullOrEmpty(cold.StdoutPreview)
            && cold.StdoutPreview.Contains(canaryToken, StringComparison.Ordinal);
        var containerToHostOk = File.Exists(containerOutFile)
            && File.ReadAllText(containerOutFile).Contains("VD0-CONTAINER-OK", StringComparison.Ordinal);
        var residualAces = FindResidualAppContainerAces(SpikePaths.ShareDir);

        string status;
        string reason;
        if (uacDuringV5)
        {
            status = "FAIL_UAC_DETECTED";
            reason = "运行 V5 期间监测到 consent.exe（触发了 UAC），违反零 UAC 红线。";
        }
        else if (!cold.Succeeded)
        {
            status = "OBSERVED_UNAVAILABLE";
            reason = cold.Error ?? $"冷启动失败（exit={cold.ExitCode}, timedOut={cold.TimedOut}）。";
        }
        else
        {
            status = "PASS";
            reason = $"MXC 会话容器在普通权限下冷/热启动成功（cold={cold.ElapsedMs}ms, warm={warm?.ElapsedMs ?? -1}ms），文件互通 host->container={hostToContainerOk}、container->host={containerToHostOk}，残留 ACE={residualAces.Count}。";
        }

        return new V5Report(
            Status: status,
            Reason: reason,
            ColdStart: cold,
            WarmStart: warm,
            HostToContainerReadOk: hostToContainerOk,
            ContainerToHostWriteOk: containerToHostOk,
            ResidualAppContainerAces: residualAces,
            UacDetectedDuringV5: uacDuringV5);
    }

    private static async Task<SessionRunMetric> RunOnceAsync(string phase, Containment containment, string command)
    {
        var req = V0MxcReflectionProbe.BuildMinimalSessionRequest(containment, command, 30000);
        var sw = Stopwatch.StartNew();
        try
        {
            var result = await MxcContainer.RunAsync(req).ConfigureAwait(false);
            sw.Stop();
            using var curProc = Process.GetCurrentProcess();
            var stdout = result.Stdout ?? string.Empty;
            var stderr = result.Stderr ?? string.Empty;
            var ok = !result.TimedOut && result.ExitCode == 0;
            return new SessionRunMetric(
                Phase: phase,
                Succeeded: ok,
                ElapsedMs: sw.ElapsedMilliseconds,
                ExitCode: result.ExitCode,
                TimedOut: result.TimedOut,
                WorkingSetBytes: curProc.WorkingSet64,
                StdoutPreview: Truncate(stdout, 600),
                StderrPreview: Truncate(stderr, 600),
                Error: ok ? null : $"exit={result.ExitCode}, timedOut={result.TimedOut}");
        }
        catch (MxcException ex)
        {
            sw.Stop();
            return new SessionRunMetric(
                Phase: phase,
                Succeeded: false,
                ElapsedMs: sw.ElapsedMilliseconds,
                ExitCode: -1,
                TimedOut: false,
                WorkingSetBytes: 0,
                StdoutPreview: null,
                StderrPreview: null,
                Error: $"MxcException Code={ex.Code} Native={ex.NativeCode} Op={ex.Operation} Msg={ex.Message} Remediation={ex.Remediation}");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new SessionRunMetric(
                Phase: phase,
                Succeeded: false,
                ElapsedMs: sw.ElapsedMilliseconds,
                ExitCode: -1,
                TimedOut: false,
                WorkingSetBytes: 0,
                StdoutPreview: null,
                StderrPreview: null,
                Error: $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    public static int RunContainerProbeMode(string? shareDir)
    {
        string? hostReadContent = null;
        string? hostReadError = null;
        var containerWriteOk = false;
        string? containerWriteError = null;

        if (!string.IsNullOrWhiteSpace(shareDir))
        {
            var hostFile = Path.Combine(shareDir, "host-to-container.txt");
            try
            {
                if (File.Exists(hostFile))
                {
                    hostReadContent = File.ReadAllText(hostFile).Trim();
                }
                else
                {
                    hostReadError = "host-to-container.txt not visible";
                }
            }
            catch (Exception ex)
            {
                hostReadError = $"{ex.GetType().Name}: {ex.Message}";
            }

            var outFile = Path.Combine(shareDir, "container-to-host.txt");
            try
            {
                File.WriteAllText(outFile, $"VD0-CONTAINER-OK pid={Environment.ProcessId} user={Environment.UserName} utc={DateTime.UtcNow:O}");
                containerWriteOk = true;
            }
            catch (Exception ex)
            {
                containerWriteError = $"{ex.GetType().Name}: {ex.Message}";
            }
        }

        var payload = new
        {
            probe = "vd0-mxc-session-probe",
            pid = Environment.ProcessId,
            user = Environment.UserName,
            machine = Environment.MachineName,
            utc = DateTime.UtcNow.ToString("O"),
            share_dir = shareDir,
            host_read_content = hostReadContent,
            host_read_error = hostReadError,
            container_write_ok = containerWriteOk,
            container_write_error = containerWriteError,
        };
        Console.WriteLine(JsonSerializer.Serialize(payload));
        return 0;
    }

    private static IReadOnlyList<string> FindResidualAppContainerAces(string rootDir)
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

    private static string Truncate(string s, int maxLen) =>
        s.Length <= maxLen ? s : s[..maxLen] + "...";
}
