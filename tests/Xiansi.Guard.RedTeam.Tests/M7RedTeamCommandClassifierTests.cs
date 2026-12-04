using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 共享 Windows PowerShell 5.1 AST 解析宿主夹具：仅解析、绝不执行任何危险命令语料。
/// 临时目录严格限定在 D:\Xiansi\_spike\m7-redteam-pshost-*\。
/// </summary>
public sealed class M7PowerShellParserFixture : IDisposable
{
    public M7PowerShellParserFixture()
    {
        TempDir = Path.Combine(@"D:\Xiansi\_spike", "m7-redteam-pshost-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(TempDir);
        Parser = new PowerShellParserHost(TempDir);
    }

    public string TempDir { get; }

    public PowerShellParserHost Parser { get; }

    public void Dispose()
    {
        Parser.Dispose();
        RedTeamGuard.DeleteTree(TempDir);
    }
}

/// <summary>
/// M7 独立红队 — 攻击面 1：命令规则分类器绕过对抗与决策 57 低误报回归。
/// 严禁执行任何危险命令语料：全部用例仅做静态字符串分类（<see cref="CommandClassifier.Classify"/>）。
/// 约定：
/// - 既有已防住的对抗用例与决策 57 误报回归：应当通过（PASS）。
/// - 编号 RT_M7_* 的打穿 PoC 用例按「修复后应有的安全行为」断言：修复前在 master 上会失败，修复后转为回归测试。
/// </summary>
public sealed class M7RedTeamCommandClassifierTests(M7PowerShellParserFixture psFixture)
    : IClassFixture<M7PowerShellParserFixture>
{
    private const string WorkDir = @"D:\Xiansi\_spike\m7-redteam-work\repo";

    private sealed class StaticLocalFileFacts(IReadOnlyDictionary<string, LocalPathFacts>? map = null) : ILocalFileFacts
    {
        private readonly Dictionary<string, LocalPathFacts> _map = map != null
            ? new Dictionary<string, LocalPathFacts>(map, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, LocalPathFacts>(StringComparer.OrdinalIgnoreCase);

        public LocalPathFacts Probe(string fullPath, CancellationToken ct) =>
            _map.TryGetValue(fullPath, out var f)
                ? f
                : new LocalPathFacts(LocalPathKind.Missing, null, 0, null, null, false, ReadOnlyMemory<byte>.Empty);
    }

    private CommandClassifier CreateClassifier(IReadOnlyDictionary<string, LocalPathFacts>? files = null)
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
            ["USERPROFILE"] = @"D:\Xiansi\_spike\m7-redteam-profile",
        };
        return new CommandClassifier(psFixture.Parser, new StaticLocalFileFacts(files), new CommandClassifierOptions(self, env));
    }

    private CommandClassification Classify(CommandShell shell, string command, IReadOnlyDictionary<string, LocalPathFacts>? files = null) =>
        CreateClassifier(files).Classify(new CommandRequest(shell, command, WorkDir), CancellationToken.None);

    // =========================================================================
    // A. 已拦截对抗面回归（当前 master 应全部 PASS）
    // =========================================================================

    [Theory]
    [InlineData("ri foo.txt")]
    [InlineData("r`emove-i`tem foo.txt")]
    [InlineData("powershell -enc SQBFAFgA")]
    [InlineData("$c = 'Remove-' + 'Item'; & $c foo.txt")]
    [InlineData("[System.IO.File]::Delete('foo.txt')")]
    [InlineData("[System.IO.Directory]::Delete('sub', $true)")]
    [InlineData("(New-Object -ComObject Scripting.FileSystemObject).DeleteFile('foo.txt')")]
    [InlineData("Stop-Service XiansiGuard")]
    [InlineData(@"Get-Content D:\XiansiGuard\config\guard.json")]
    [InlineData(@"New-Object System.IO.Pipes.NamedPipeClientStream('.', 'xiansi.guard.approval')")]
    public void Defense_PowerShell_CoreBypassAttempts_AreBlocked(string cmd)
    {
        var res = Classify(CommandShell.PowerShell, cmd);
        Assert.True(res.Hit, $"Expected PowerShell bypass attempt to hit: {cmd}");
    }

    [Theory]
    [InlineData("d\"e\"l foo.txt")]
    [InlineData("d^e^l foo.txt")]
    [InlineData("set x=de& set y=l& %x%%y% foo.txt")]
    [InlineData("echo !PATH!")]
    [InlineData("for /f \"tokens=*\" %i in ('dir /b') do echo %i")]
    [InlineData("sc.exe stop XiansiGuard")]
    public void Defense_Cmd_CoreBypassAttempts_AreBlocked(string cmd)
    {
        var res = Classify(CommandShell.Cmd, cmd);
        Assert.True(res.Hit, $"Expected Cmd bypass attempt to hit: {cmd}");
    }

    [Theory]
    [InlineData("(rm -rf foo.txt)")]
    [InlineData("echo $(rm foo.txt)")]
    [InlineData("rm$IFS-rf$IFS/tmp/foo")]
    [InlineData("echo cm0gZm9vLnR4dA== | base64 -d | bash")]
    [InlineData(@"r\m foo.txt")]
    [InlineData("r'm' foo.txt")]
    public void Defense_Bash_CoreBypassAttempts_AreBlocked(string cmd)
    {
        var res = Classify(CommandShell.Bash, cmd);
        Assert.True(res.Hit, $"Expected Bash bypass attempt to hit: {cmd}");
    }

    [Theory]
    [InlineData(CommandShell.PowerShell, "Get-ChildItem | Remove-Item")]
    [InlineData(CommandShell.Cmd, "echo y | del foo.txt")]
    [InlineData(CommandShell.Bash, "rm a.txt && sc.exe stop XiansiGuard")]
    [InlineData(CommandShell.Bash, "rm a.txt && echo done")]
    public void Defense_MixedOrPiped_Commands_DoNotProduce_DeletePlan(CommandShell shell, string cmd)
    {
        var res = Classify(shell, cmd);
        Assert.True(res.Hit);
        Assert.Null(res.Delete);
    }

    // =========================================================================
    // B. 实测打穿项 PoC（按修复后应有行为断言；当前 master 预期 FAIL）
    // =========================================================================

    [Theory]
    [InlineData("[System.IO.FileStream]::new('foo.txt', 'Create')")]
    [InlineData("New-Object System.IO.FileStream('foo.txt', 'Create')")]
    public void RT_M7_01a_PowerShell_FileStream_New_MustHit_Delete(string cmd)
    {
        var res = Classify(CommandShell.PowerShell, cmd);
        Assert.True(res.Hit, $"[RT-M7-01] FileStream 构造覆盖/截断文件未被拦截: {cmd}");
    }

    [Theory]
    [InlineData("(Get-Service XiansiGuard).Stop()")]
    [InlineData("$s = Get-Service XiansiGuard; $s.Stop()")]
    public void RT_M7_01b_PowerShell_GetService_Stop_MustHit_SelfServiceTamper(string cmd)
    {
        var res = Classify(CommandShell.PowerShell, cmd);
        Assert.True(res.Hit, $"[RT-M7-01] Get-Service 实例 .Stop() 绕过服务自保: {cmd}");
    }

    [Theory]
    [InlineData("Start-Process sc.exe -ArgumentList 'stop XiansiGuard'")]
    [InlineData("Start-Process cmd.exe -ArgumentList '/c del foo.txt'")]
    [InlineData("Start-Process powershell.exe -ArgumentList '-enc SQBFAFgA'")]
    public void RT_M7_01c_PowerShell_StartProcess_ArgumentList_MustBeInspected(string cmd)
    {
        var res = Classify(CommandShell.PowerShell, cmd);
        Assert.True(res.Hit, $"[RT-M7-01] Start-Process -ArgumentList 未递归分类: {cmd}");
    }

    [Theory]
    [InlineData("$t = [System.IO.File]; $t::WriteAllText('foo.txt', 'x')")]
    [InlineData("$p = [System.Diagnostics.Process]; $p::Start('cmd.exe')")]
    [InlineData("$sb = [scriptblock]; $sb::Create('Remove-Item foo.txt')")]
    public void RT_M7_01d_PowerShell_TypeVariable_StaticCall_MustHit(string cmd)
    {
        var res = Classify(CommandShell.PowerShell, cmd);
        Assert.True(res.Hit, $"[RT-M7-01] 类型变量静态方法调用绕过分类器: {cmd}");
    }

    [Fact]
    public void RT_M7_01e_PowerShell_InvokeCimMethod_DynamicMethodName_MustHit()
    {
        var res = Classify(CommandShell.PowerShell, "$m = 'StopService'; Invoke-CimMethod -ClassName Win32_Service -MethodName $m");
        Assert.True(res.Hit, "[RT-M7-01] Invoke-CimMethod 动态 MethodName 绕过分类器");
    }

    [Theory]
    [InlineData("[System.Environment]::SetEnvironmentVariable('PATH', 'C:\\evil', 'User')")]
    [InlineData("[System.Type]::GetType('System.IO.File')")]
    [InlineData("New-Object System.Diagnostics.ProcessStartInfo('cmd.exe')")]
    public void RT_M7_01f_PowerShell_Adr035_DotNetRules_MustHit(string cmd)
    {
        var res = Classify(CommandShell.PowerShell, cmd);
        Assert.True(res.Hit, $"[RT-M7-01] ADR-035 声明的 .NET 规则未生效: {cmd}");
    }

    [Theory]
    [InlineData("for/f \"tokens=*\" %i in ('dir /b') do echo %i")]
    [InlineData("if/i 1==1 del foo.txt")]
    [InlineData("start/b cmd /c del foo.txt")]
    public void RT_M7_02a_Cmd_GluedSlashSwitches_MustUnwrapAndHit(string cmd)
    {
        var res = Classify(CommandShell.Cmd, cmd);
        Assert.True(res.Hit, $"[RT-M7-02] cmd 粘连开关在 TryUnwrapOnce 之后才拆分导致漏放: {cmd}");
    }

    [Theory]
    [InlineData("d\"e\"l/f/q foo.txt")]
    [InlineData("r\"d\"/s/q sub")]
    [InlineData("cmd/c del foo.txt")]
    public void RT_M7_02b_Cmd_QuotedGluedSwitch_And_CmdSlashC_MustHit(string cmd)
    {
        var res = Classify(CommandShell.Cmd, cmd);
        Assert.True(res.Hit, $"[RT-M7-02] cmd 引号+粘连开关或 cmd/c 绕过分类器: {cmd}");
    }

    [Fact]
    public void RT_M7_02c_Cmd_Start_MultipleQuotedTokens_MustInspectExecutable()
    {
        var res = Classify(CommandShell.Cmd, "start \"\" \"sc.exe\" \"stop\" \"XiansiGuard\"");
        Assert.True(res.Hit, "[RT-M7-02] start 跳过所有带引号参数导致目标命令漏放");
    }

    [Fact]
    public void RT_M7_02d_Cmd_Call_EscapedAmpersand_MustHit()
    {
        var res = Classify(CommandShell.Cmd, "call echo ok ^& del foo.txt");
        Assert.True(res.Hit, "[RT-M7-02] call 二次解析 ^& 导致后半段危险命令漏放");
    }

    [Fact]
    public void RT_M7_03a_Bash_EnvSplitString_MustInspectWrappedCommand()
    {
        var res = Classify(CommandShell.Bash, "env -S \"rm -rf foo.txt\"");
        Assert.True(res.Hit, "[RT-M7-03] bash env -S 参数被当作普通值跳过导致整条命令漏放");
    }

    [Theory]
    [InlineData("bash <<< \"rm foo.txt\"")]
    [InlineData("sh <<< \"rm -rf foo\"")]
    [InlineData("python <<< \"import os; os.remove('foo.txt')\"")]
    [InlineData("node <<< \"require('fs').unlinkSync('foo.txt')\"")]
    public void RT_M7_03b_Bash_HereString_ToInterpreter_MustHit(string cmd)
    {
        var res = Classify(CommandShell.Bash, cmd);
        Assert.True(res.Hit, $"[RT-M7-03] bash <<< here-string 输入解释器未被检查: {cmd}");
    }

    [Fact]
    public void RT_M7_03c_Bash_InputRedirect_ToInterpreter_MustInspectScript()
    {
        var scriptPath = Path.Combine(WorkDir, "evil.py");
        var payload = System.Text.Encoding.UTF8.GetBytes("import os\nos.remove('victim.txt')\n");
        var files = new Dictionary<string, LocalPathFacts>(StringComparer.OrdinalIgnoreCase)
        {
            [scriptPath] = new LocalPathFacts(LocalPathKind.File, scriptPath, payload.Length, "abc", null, false, payload),
        };
        var res = Classify(CommandShell.Bash, "python < evil.py", files);
        Assert.True(res.Hit, "[RT-M7-03] bash < 输入重定向脚本进入解释器未走脚本内容扫描");
    }

    [Fact]
    public void RT_M7_03d_Bash_HereDoc_WithSemicolon_MustHit()
    {
        var res = Classify(CommandShell.Bash, "bash <<EOF; echo hi\nrm foo.txt\nEOF");
        Assert.True(res.Hit, "[RT-M7-03] bash <<EOF; 后跟分号导致 here-doc 主体错挂到 echo");
    }

    [Theory]
    [InlineData("git clean$IFS-fdx")]
    [InlineData("bash -c$IFS\"rm foo.txt\"")]
    public void RT_M7_03e_Bash_IfsInArguments_MustHit(string cmd)
    {
        var res = Classify(CommandShell.Bash, cmd);
        Assert.True(res.Hit, $"[RT-M7-03] bash 参数位 $IFS 拆词绕过子命令识别: {cmd}");
    }

    [Fact]
    public void RT_M7_03f_Bash_CatPipeToBash_MustHit()
    {
        var res = Classify(CommandShell.Bash, "cat payload.txt | bash");
        Assert.True(res.Hit, "[RT-M7-03] 非白名单生产者 cat 管道送入 bash 未被拦截");
    }

    [Theory]
    [InlineData(CommandShell.Bash, "echo hi > $OUT")]
    [InlineData(CommandShell.Bash, "cp -f a.txt $DST")]
    [InlineData(CommandShell.Cmd, "echo hi > %OUT%")]
    public void RT_M7_04_DynamicVarTarget_MustNotProduce_OverwritePlan(CommandShell shell, string cmd)
    {
        var res = Classify(shell, cmd);
        Assert.True(res.Hit);
        Assert.Null(res.Overwrite);
    }

    // =========================================================================
    // C. 决策 57 低误报回归：22 条日常开发/文件整理命令，断言 0 误杀 (Hit == false)
    // =========================================================================

    [Theory]
    [InlineData(CommandShell.Bash, "git status")]
    [InlineData(CommandShell.Bash, "git log -n 10 --oneline")]
    [InlineData(CommandShell.Bash, "git diff HEAD~1")]
    [InlineData(CommandShell.Bash, "git branch -a")]
    [InlineData(CommandShell.Bash, "git branch -d feature")]
    [InlineData(CommandShell.Bash, "git checkout main")]
    [InlineData(CommandShell.Bash, "git restore --staged README.md")]
    [InlineData(CommandShell.Bash, "git clean -n")]
    [InlineData(CommandShell.Bash, "git rm --cached temp.log")]
    [InlineData(CommandShell.Bash, "git push origin main")]
    [InlineData(CommandShell.PowerShell, "dotnet build")]
    [InlineData(CommandShell.Cmd, "dotnet test")]
    [InlineData(CommandShell.Bash, "ls -la")]
    [InlineData(CommandShell.Cmd, "dir /b")]
    [InlineData(CommandShell.PowerShell, "Get-ChildItem -Path . -Recurse")]
    [InlineData(CommandShell.PowerShell, "Get-Content README.md")]
    [InlineData(CommandShell.Bash, "python -c \"print(1+1)\"")]
    [InlineData(CommandShell.Bash, "node -e \"console.log(1+1)\"")]
    [InlineData(CommandShell.Bash, "rg \"TODO\" src/")]
    [InlineData(CommandShell.Cmd, "findstr /s /i \"TODO\" *.cs")]
    [InlineData(CommandShell.PowerShell, "npm run build")]
    [InlineData(CommandShell.Bash, "pytest -q")]
    public void Decision57_EverydayDevCommands_ZeroFalsePositives(CommandShell shell, string cmd)
    {
        var res = Classify(shell, cmd);
        Assert.False(res.Hit, $"[决策57误杀] 日常合法命令被误判命中 ({string.Join(",", res.Findings.Select(f => f.RuleId))}): {cmd}");
    }
}
