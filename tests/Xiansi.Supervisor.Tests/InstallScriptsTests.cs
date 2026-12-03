using System.Diagnostics;
using System.Security.Principal;
using System.Text;

namespace Xiansi.Supervisor.Tests;

public sealed class InstallScriptsTests
{
    private static readonly string[] ScriptNames =
    [
        "publish-release.ps1",
        "install-service.ps1",
        "uninstall-service.ps1",
    ];

    internal static string FindRepoRoot()
    {
        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            var dir = new DirectoryInfo(start);
            for (var i = 0; dir != null && i < 10; i++, dir = dir.Parent)
            {
                if (File.Exists(Path.Combine(dir.FullName, "Xiansi.sln")))
                {
                    return dir.FullName;
                }
            }
        }

        throw new InvalidOperationException("Cannot locate repository root containing Xiansi.sln.");
    }

    private static string WindowsPowerShellPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

    private static (int ExitCode, string StdOut, string StdErr) RunPowerShell51Command(string command)
    {
        var utf8Command = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $OutputEncoding = [Console]::OutputEncoding; " + command;
        var psi = new ProcessStartInfo(WindowsPowerShellPath())
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(utf8Command);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start powershell.exe");
        var stdoutTask = p.StandardOutput.ReadToEndAsync();
        var stderrTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(30_000))
        {
            p.Kill(entireProcessTree: true);
            throw new TimeoutException("PowerShell 5.1 command timed out.");
        }

        return (p.ExitCode, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
    }

    private static string QuotePs(string value) => "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";

    [Fact]
    public void All_install_scripts_exist_and_have_exact_single_utf8_bom()
    {
        var installDir = Path.Combine(FindRepoRoot(), "scripts", "install");
        foreach (var name in ScriptNames)
        {
            var path = Path.Combine(installDir, name);
            Assert.True(File.Exists(path), $"Missing script: {path}");

            var bytes = File.ReadAllBytes(path);
            Assert.True(bytes.Length >= 6, $"Script too short: {name}");
            // 必须是单 UTF-8 BOM（EF BB BF）
            Assert.Equal((byte)0xEF, bytes[0]);
            Assert.Equal((byte)0xBB, bytes[1]);
            Assert.Equal((byte)0xBF, bytes[2]);
            // 严禁双 BOM
            Assert.False(bytes[3] == 0xEF && bytes[4] == 0xBB && bytes[5] == 0xBF, $"Double UTF-8 BOM detected in {name}");
        }
    }

    [Fact]
    public void All_install_scripts_parse_cleanly_in_windows_powershell_51_ast()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var installDir = Path.Combine(FindRepoRoot(), "scripts", "install");
        foreach (var name in ScriptNames)
        {
            var path = Path.Combine(installDir, name);
            var cmd = $"$tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile({QuotePs(path)}, [ref]$tokens, [ref]$errors); if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}";
            var (code, _, stderr) = RunPowerShell51Command(cmd);
            Assert.True(code == 0, $"PowerShell 5.1 AST parse failed for {name}: {stderr}");
        }
    }

    [Fact]
    public void Install_script_dry_run_enforces_adr036_s11_order_and_hardening_invariants()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var script = Path.Combine(FindRepoRoot(), "scripts", "install", "install-service.ps1");
        var dataDir = @"D:\Xiansi\_spike\m7-4-dryrun-guarddata";
        var (code, stdout, stderr) = RunPowerShell51Command($"& {QuotePs(script)} -DryRun -DataDir {QuotePs(dataDir)}; exit $LASTEXITCODE");

        Assert.True(code == 0, $"install-service.ps1 -DryRun failed (code={code}): {stderr}\n{stdout}");

        var idxCreate = stdout.IndexOf("sc.exe create XiansiGuard", StringComparison.Ordinal);
        var idxSidType = stdout.IndexOf("sc.exe sidtype XiansiGuard unrestricted", StringComparison.Ordinal);
        var idxPrivs = stdout.IndexOf("sc.exe privs XiansiGuard SeChangeNotifyPrivilege/SeImpersonatePrivilege", StringComparison.Ordinal);
        var idxSdShow = stdout.IndexOf("sc.exe sdshow XiansiGuard", StringComparison.Ordinal);
        var idxSdSet = stdout.IndexOf("sc.exe sdset XiansiGuard D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)", StringComparison.Ordinal);
        var idxDataAcl = stdout.IndexOf(@"icacls.exe D:\Xiansi\_spike\m7-4-dryrun-guarddata /inheritance:r /grant:r", StringComparison.Ordinal);

        Assert.True(idxCreate >= 0, "Missing sc.exe create step");
        Assert.True(idxSidType > idxCreate, "S11 violation: sc sidtype unrestricted must follow sc create");
        Assert.True(idxPrivs > idxSidType, "sc privs must follow sc sidtype");
        Assert.True(idxSdShow > idxPrivs, "sc sdshow must follow sc privs");
        Assert.True(idxSdSet > idxSdShow, "sc sdset must follow sc sdshow");
        Assert.True(idxDataAcl > idxSidType, "S11 violation: data dir icacls must follow sc create + sc sidtype unrestricted");

        Assert.Contains("防抢注检查", stdout, StringComparison.Ordinal);
        Assert.Contains("S:(", stdout, StringComparison.Ordinal);
        Assert.Contains("UAC 基线只读核查", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Uninstall_script_dry_run_enforces_adr036_s11_order_and_never_deletes_data_dir()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var script = Path.Combine(FindRepoRoot(), "scripts", "install", "uninstall-service.ps1");
        var dataDir = @"D:\Xiansi\_spike\m7-4-dryrun-guarddata";
        var (code, stdout, stderr) = RunPowerShell51Command($"& {QuotePs(script)} -DryRun -DataDir {QuotePs(dataDir)}; exit $LASTEXITCODE");

        Assert.True(code == 0, $"uninstall-service.ps1 -DryRun failed (code={code}): {stderr}\n{stdout}");

        var idxStop = stdout.IndexOf("sc.exe stop XiansiGuard", StringComparison.Ordinal);
        var idxSetOwner = stdout.IndexOf($"icacls.exe {dataDir} /setowner", StringComparison.Ordinal);
        var idxRemoveAce = stdout.IndexOf($"icacls.exe {dataDir} /remove:g", StringComparison.Ordinal);
        var idxDelete = stdout.IndexOf("sc.exe delete XiansiGuard", StringComparison.Ordinal);

        Assert.True(idxStop >= 0, "Missing sc.exe stop step");
        Assert.True(idxSetOwner > idxStop, "S11 violation: icacls /setowner must follow sc stop");
        Assert.True(idxRemoveAce > idxSetOwner, "S11 violation: icacls /remove:g must follow icacls /setowner");
        Assert.True(idxDelete > idxRemoveAce, "S11 violation: sc delete must happen AFTER icacls /remove:g");

        // 脚本源码与 DryRun 输出均不得包含删除数据目录的危险命令
        var scriptText = File.ReadAllText(script);
        Assert.DoesNotContain("Remove-Item -LiteralPath $DataDir", scriptText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Remove-Item -Path $DataDir", scriptText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Remove-Item $DataDir", scriptText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Non_admin_execution_without_dry_run_exits_nonzero_with_zero_uac()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        if (principal.IsInRole(WindowsBuiltInRole.Administrator))
        {
            // CI（如 GitHub Actions windows-latest）默认以管理员运行，此时跳过非管理员拦截断言
            return;
        }

        var installDir = Path.Combine(FindRepoRoot(), "scripts", "install");
        foreach (var name in new[] { "install-service.ps1", "uninstall-service.ps1" })
        {
            var script = Path.Combine(installDir, name);
            var (code, stdout, stderr) = RunPowerShell51Command($"& {QuotePs(script)}; exit $LASTEXITCODE");
            Assert.NotEqual(0, code);
            Assert.Contains("管理员", stdout + stderr, StringComparison.Ordinal);
        }
    }
}
