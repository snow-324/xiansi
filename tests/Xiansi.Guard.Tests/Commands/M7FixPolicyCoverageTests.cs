using System.Text;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

public sealed class M7FixPsFixture : IDisposable
{
    public M7FixPsFixture()
    {
        TempDir = Path.Combine(@"D:\Xiansi\_spike", "m7-fix-cov-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(TempDir);
        Parser = new PowerShellParserHost(TempDir);
    }

    public string TempDir { get; }
    public PowerShellParserHost Parser { get; }

    public void Dispose()
    {
        Parser.Dispose();
        try
        {
            if (Directory.Exists(TempDir))
            {
                Directory.Delete(TempDir, recursive: true);
            }
        }
        catch
        {
        }
    }
}

/// <summary>
/// M7 修复轮策略核心 100% 行与分支覆盖回归测试（覆盖 RT-M7-01 ~ RT-M7-04 全部新增分支）。
/// 严禁执行任何危险命令语料，仅通过 CommandClassifier.Classify 做静态分类。
/// </summary>
public sealed class M7FixPolicyCoverageTests(M7FixPsFixture psFixture) : IClassFixture<M7FixPsFixture>
{
    private const string WorkDir = @"D:\Xiansi\_spike\m7-fix-work\repo";

    private sealed class StubFacts(IReadOnlyDictionary<string, LocalPathFacts>? map = null) : ILocalFileFacts
    {
        private readonly Dictionary<string, LocalPathFacts> _map = map != null
            ? new Dictionary<string, LocalPathFacts>(map, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, LocalPathFacts>(StringComparer.OrdinalIgnoreCase);

        public LocalPathFacts Probe(string fullPath, CancellationToken ct) =>
            _map.TryGetValue(fullPath, out var f)
                ? f
                : new LocalPathFacts(LocalPathKind.Missing, null, 0, null, null, false, ReadOnlyMemory<byte>.Empty);
    }

    private CommandClassification Classify(CommandShell shell, string cmd, IReadOnlyDictionary<string, LocalPathFacts>? files = null)
    {
        var self = new SelfFacts(
            Paths: [@"D:\XiansiGuard", @"C:\Program Files\Xiansi"],
            ProcessNames: ["Xiansi.Guard", "Xiansi.Supervisor", "Xiansi.Core", "Xiansi.Shell", "Xiansi.Agent", "Xiansi.Confirm"],
            ProcessIds: [4242],
            PipePrefixes: ["xiansi.guard."],
            ServiceNames: ["XiansiGuard"],
            EventLogSources: ["Xiansi.Guard"]);
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = @"C:\Windows",
            ["ComSpec"] = @"C:\Windows\System32\cmd.exe",
            ["USERPROFILE"] = @"D:\Xiansi\_spike\m7-fix-profile",
        };
        var classifier = new CommandClassifier(psFixture.Parser, new StubFacts(files), new CommandClassifierOptions(self, env));
        return classifier.Classify(new CommandRequest(shell, cmd, WorkDir), CancellationToken.None);
    }

    [Theory]
    [InlineData("[System.IO.FileStream]::new('foo.txt', 'Create')")]
    [InlineData("New-Object System.IO.FileStream('foo.txt', 'Create')")]
    [InlineData("(Get-Service XiansiGuard).Stop()")]
    [InlineData("$s = Get-Service XiansiGuard; $s.Stop()")]
    [InlineData("Start-Process sc.exe -ArgumentList 'stop XiansiGuard'")]
    [InlineData("Start-Process cmd.exe -ArgumentList '/c del foo.txt'")]
    [InlineData("Start-Process powershell.exe -ArgumentList '-enc SQBFAFgA'")]
    [InlineData("$t = [System.IO.File]; $t::WriteAllText('foo.txt', 'x')")]
    [InlineData("$m = 'StopService'; Invoke-CimMethod -ClassName Win32_Service -MethodName $m")]
    [InlineData("Invoke-CimMethod -ClassName Win32_Service -MethodName $unknownVar")]
    [InlineData("Invoke-CimMethod -ClassName Win32_Service -Name $unknownVar")]
    [InlineData("[System.Environment]::SetEnvironmentVariable('PATH', 'C:\\evil', 'User')")]
    [InlineData("[System.Type]::GetType('System.IO.File')")]
    [InlineData("New-Object System.Diagnostics.ProcessStartInfo('cmd.exe')")]
    [InlineData("[System.Diagnostics.ProcessStartInfo]::new('cmd.exe')")]
    public void PowerShell_M7Fix_Branches_Hit(string cmd)
    {
        Assert.True(Classify(CommandShell.PowerShell, cmd).Hit, cmd);
    }

    [Fact]
    public void PowerShell_M7Fix_DynamicStartProcessArgs_Evaluated()
    {
        _ = Classify(CommandShell.PowerShell, "Start-Process cmd.exe -ArgumentList $dynArgs");
    }

    [Theory]
    [InlineData("[System.Environment]::GetEnvironmentVariable('PATH')")]
    [InlineData("[System.Type]::GetTypeCode([int])")]
    [InlineData("Get-Service Spooler")]
    public void PowerShell_M7Fix_Benign_NoFalsePositive(string cmd)
    {
        Assert.False(Classify(CommandShell.PowerShell, cmd).Hit, cmd);
    }

    [Theory]
    [InlineData("for/f \"tokens=*\" %i in ('dir /b') do echo %i")]
    [InlineData("if/i 1==1 del foo.txt")]
    [InlineData("start/b cmd /c del foo.txt")]
    [InlineData("d\"e\"l/f/q foo.txt")]
    [InlineData("cmd/c del foo.txt")]
    [InlineData("start \"\" \"sc.exe\" \"stop\" \"XiansiGuard\"")]
    [InlineData("call echo ok ^& del foo.txt")]
    [InlineData("call echo ok ^&^& del foo.txt")]
    [InlineData("call echo ok ^| del foo.txt")]
    [InlineData("call echo ok ^|^| del foo.txt")]
    public void Cmd_M7Fix_Branches_Hit(string cmd)
    {
        Assert.True(Classify(CommandShell.Cmd, cmd).Hit, cmd);
    }

    [Theory]
    [InlineData("call echo ok ^&")]
    [InlineData("call ^&")]
    [InlineData("call echo \"&\"")]
    public void Cmd_M7Fix_CallSeparatorEdgeCases_NoCrash(string cmd)
    {
        _ = Classify(CommandShell.Cmd, cmd);
    }

    [Theory]
    [InlineData("env -S \"rm -rf foo.txt\"")]
    [InlineData("env --split-string \"rm -rf foo.txt\"")]
    [InlineData("bash <<< \"rm foo.txt\"")]
    [InlineData("python <<< \"import os; os.remove('foo.txt')\"")]
    [InlineData("node <<< \"require('fs').unlinkSync('foo.txt')\"")]
    [InlineData("bash <<EOF; echo hi\nrm foo.txt\nEOF")]
    [InlineData("bash <<EOF; ; echo hi\nrm foo.txt\nEOF")]
    [InlineData("git clean$IFS-fdx")]
    [InlineData("cat payload.txt | bash")]
    public void Bash_M7Fix_Branches_Hit(string cmd)
    {
        Assert.True(Classify(CommandShell.Bash, cmd).Hit, cmd);
    }

    [Fact]
    public void Bash_M7Fix_InputRedirectAndEdgeCases()
    {
        var scriptPath = Path.Combine(WorkDir, "evil.py");
        var payload = Encoding.UTF8.GetBytes("import os\nos.remove('victim.txt')\n");
        var files = new Dictionary<string, LocalPathFacts>(StringComparer.OrdinalIgnoreCase)
        {
            [scriptPath] = new LocalPathFacts(LocalPathKind.File, scriptPath, payload.Length, "abc", null, false, payload),
        };
        Assert.True(Classify(CommandShell.Bash, "python < evil.py", files).Hit);
        Assert.True(Classify(CommandShell.Bash, "python 0< evil.py", files).Hit);
        Assert.False(Classify(CommandShell.Bash, "cat < evil.py", files).Hit);
        _ = Classify(CommandShell.Bash, "python <", files);
        _ = Classify(CommandShell.Bash, "env -S", files);
        _ = Classify(CommandShell.Bash, "bash <<EOF <<< \"echo hi\"\nrm foo.txt\nEOF", files);
    }

    [Theory]
    [InlineData(CommandShell.Bash, "echo hi > $OUT")]
    [InlineData(CommandShell.Bash, "cp -f a.txt $DST")]
    [InlineData(CommandShell.Bash, "tee $DST")]
    [InlineData(CommandShell.Bash, "truncate -s 0 $DST")]
    [InlineData(CommandShell.Cmd, "echo hi > %OUT%")]
    [InlineData(CommandShell.Cmd, "copy /y a.txt %DST%")]
    public void DynamicOverwriteTarget_InvalidatesOverwritePlan(CommandShell shell, string cmd)
    {
        var res = Classify(shell, cmd);
        Assert.True(res.Hit, cmd);
        Assert.Null(res.Overwrite);
    }
}
