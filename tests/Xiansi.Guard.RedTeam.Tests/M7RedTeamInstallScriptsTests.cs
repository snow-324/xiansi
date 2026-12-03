using System.Text;
using Xiansi.Guard.Platform.Commands;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M7 独立红队 — 攻击面 6 &amp; 7：安装/卸载脚本静态与 DryRun 审计、UTF-8 BOM 与 PS 5.1 AST 语法核验、BinScan 覆盖检查。
/// 全程免管理员、零系统修改、零 UAC。
/// </summary>
public sealed class M7RedTeamInstallScriptsTests(M7PowerShellParserFixture psFixture)
    : IClassFixture<M7PowerShellParserFixture>
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Xiansi.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Cannot locate repository root containing Xiansi.sln");
    }

    [Fact]
    public void Defense_AllPs1Scripts_HaveSingleUtf8Bom_AndZeroPs51AstErrors()
    {
        var scriptsDir = Path.Combine(RepoRoot(), "scripts");
        var ps1Files = Directory.GetFiles(scriptsDir, "*.ps1", SearchOption.AllDirectories);
        Assert.NotEmpty(ps1Files);

        foreach (var file in ps1Files)
        {
            var bytes = File.ReadAllBytes(file);
            Assert.True(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF,
                $"Missing UTF-8 BOM: {file}");
            Assert.False(bytes.Length >= 6 && bytes[3] == 0xEF && bytes[4] == 0xBB && bytes[5] == 0xBF,
                $"Double UTF-8 BOM detected: {file}");

            var text = Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
            var parsed = psFixture.Parser.Parse(text, CancellationToken.None);
            Assert.True(parsed.Tree != null && parsed.FailureRule == null,
                $"PowerShell 5.1 AST parse error in {file}: {parsed.FailureRule} {parsed.FailureDetail}");
        }
    }

    [Fact]
    public void Defense_InstallScript_EnforcesS11Order_TwoPrivs_SaclPreservation_AndReadOnlyUac()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "scripts", "install", "install-service.ps1"), Encoding.UTF8);

        // 防抢注检查：DataDir 已存在或为重解析点中止
        Assert.Contains("Test-IsReparsePoint -Path $DataDir", text, StringComparison.Ordinal);
        Assert.Contains("if ($dataExists -or $dataReparse)", text, StringComparison.Ordinal);

        // S11 顺序：sc create -> sc sidtype unrestricted -> DataDir icacls
        var idxCreate = text.IndexOf("\"create\", $ServiceName", StringComparison.Ordinal);
        var idxSidType = text.IndexOf("\"sidtype\", $ServiceName, \"unrestricted\"", StringComparison.Ordinal);
        var idxDataAcl = text.IndexOf("@($DataDir, \"/setowner\"", StringComparison.Ordinal);
        Assert.True(idxCreate > 0 && idxSidType > idxCreate && idxDataAcl > idxSidType,
            "install-service.ps1 违反 S11 顺序（sc create -> sc sidtype unrestricted -> DataDir icacls）");

        // 仅 2 项特权
        Assert.Contains("$RequiredPrivileges = \"SeChangeNotifyPrivilege/SeImpersonatePrivilege\"", text, StringComparison.Ordinal);

        // 保留默认 S: SACL
        Assert.Contains("sdshow", text, StringComparison.Ordinal);
        Assert.Contains("$appliedSddl = $StandardServiceDacl + $saclPart", text, StringComparison.Ordinal);

        // UAC 只读不改注册表
        Assert.DoesNotContain("Set-ItemProperty", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("New-ItemProperty", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("reg add", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Defense_UninstallScript_EnforcesS11Order_SameDirGuard_AndNeverDeletesDataDir()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "scripts", "install", "uninstall-service.ps1"), Encoding.UTF8);

        // S11 顺序：sc stop -> icacls /remove:g -> sc delete
        var idxStop = text.IndexOf("\"stop\", $ServiceName", StringComparison.Ordinal);
        var idxRemoveAce = text.IndexOf("\"/remove:g\"", StringComparison.Ordinal);
        var idxDelete = text.IndexOf("\"delete\", $ServiceName", StringComparison.Ordinal);
        Assert.True(idxStop > 0 && idxRemoveAce > idxStop && idxDelete > idxRemoveAce,
            "uninstall-service.ps1 违反 S11 顺序（sc stop -> icacls /remove:g -> sc delete）");

        // ProgramDir == DataDir 防护
        Assert.Contains("$normProgram -ieq $normData", text, StringComparison.Ordinal);

        // 绝不含删除 DataDir 的指令
        Assert.DoesNotContain("Remove-Item -LiteralPath $DataDir", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Remove-Item $DataDir", text, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // 实测打穿项 PoC（按修复后应有行为断言；当前 master 预期 FAIL）
    // =========================================================================

    [Fact]
    public void RT_M7_10_UninstallScript_MustRefuse_WhenProgramDir_ContainsDataDir()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "scripts", "install", "uninstall-service.ps1"), Encoding.UTF8);
        // 仅检查 $normProgram -ieq $normData 不足以阻止 ProgramDir 为 DataDir 父目录时递归误删 DataDir
        var checksContainment =
            text.Contains("StartsWith($normProgram + '\\'", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("StartsWith(\"$normProgram\\\"", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("StartsWith($normProgram", StringComparison.OrdinalIgnoreCase);
        Assert.True(checksContainment, "[RT-M7-10] uninstall-service.ps1 未校验 ProgramDir 是否为 DataDir 的父目录，传入父目录将递归删除 DataDir");
    }

    [Fact]
    public void RT_M7_11_InstallScript_MustCheck_ProgramDir_ForReparsePointSquatting()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "scripts", "install", "install-service.ps1"), Encoding.UTF8);
        Assert.Contains("Test-IsReparsePoint -Path $ProgramDir", text, StringComparison.Ordinal);
    }

    [Fact]
    public void RT_M7_12_BuildScript_BinScan_MustCover_AllSixComponents()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "scripts", "build.ps1"), Encoding.UTF8);
        Assert.Contains("Xiansi.Agent", text, StringComparison.Ordinal);
        Assert.Contains("Xiansi.Confirm", text, StringComparison.Ordinal);
    }
}
