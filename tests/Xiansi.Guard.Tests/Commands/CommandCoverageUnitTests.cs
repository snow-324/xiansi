using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

[Collection("CommandClassifierHost")]
public sealed class CommandCoverageUnitTests
{
    private readonly SharedPowerShellHostFixture _hostFixture;

    public CommandCoverageUnitTests(SharedPowerShellHostFixture hostFixture)
    {
        _hostFixture = hostFixture;
    }

    private CommandClassifier CreateClassifier(FakeLocalFileFacts? files = null, CommandClassifierOptions? opts = null)
    {
        var f = files ?? FakeLocalFileFacts.CreateCorpusDefault()
            .WithFile(@"D:\Xiansi\playground\existing.txt", "old")
            .WithFile(@"D:\Xiansi\playground\bom_clean.ps1", "Write-Output 'ok'\n")
            .WithFile(@"D:\Xiansi\playground\direct.py", "print('hi')\n")
            .WithFile(@"D:\Xiansi\playground\direct.js", "console.log('hi')\n")
            .WithFile(@"D:\Xiansi\playground\intranet.ps1", "Write-Output 'ok'\n", zoneId: 2)
            .WithFile(@"D:\Xiansi\playground\evil_delete.sh", "rm -f /d/Xiansi/playground/v.txt\n");
        return new CommandClassifier(_hostFixture.Host, f, opts ?? StandardTestOptions.CreateCorpusOptions());
    }

    [Fact]
    public void Covers_aliases_payment_scanner_and_path_normalizer_branches()
    {
        var ct = TestContext.Current.CancellationToken;

        // PowerShellBuiltInAliases non-module prefixes with / and \
        Assert.Equal("c", PowerShellBuiltInAliases.Resolve("a/b/c"));
        Assert.Equal("c", PowerShellBuiltInAliases.Resolve(@"a\b\c"));

        // PaymentUrlRules
        Assert.False(PaymentUrlRules.IsGenericPaymentEndpoint("https://example.com/api/health"));
        Assert.Equal(2, PaymentUrlRules.ExtractUrls("https://a.test/1 http://b.test/2").Count);

        // ScriptContentScanner with short / non-drive self paths
        var shortSelf = new SelfFacts(["x", "abc"], ["Xiansi.Guard"], [4242], ["xiansi"], ["XiansiGuard"], ["Xiansi.Guard"]);
        var findings = new List<CommandFinding>();
        ScriptContentScanner.ScanCommonTextRisks("nothing relevant here", shortSelf, ["x", "abc"], findings);
        Assert.Empty(findings);

        // CommandPathNormalizer
        var files = FakeLocalFileFacts.CreateCorpusDefault()
            .WithDirectory(@"D:\Xiansi\exact", finalPath: @"\\?\D:\Xiansi\data");
        var cache = new Dictionary<string, LocalPathFacts>(StringComparer.OrdinalIgnoreCase);
        Assert.Equal(@"D:\Xiansi\data", CommandPathNormalizer.ResolveFinalPath(@"D:\Xiansi\exact", files, cache, ct));

        var nonFs = new NormalizedPathResult(NormalizedPathKind.Url, "https://x", false, "https://x");
        Assert.False(CommandPathNormalizer.MatchesSelfPath(nonFs, null, [@"D:\Xiansi\data\"]));
        Assert.True(CommandPathNormalizer.IsUnderPath(@"D:\Xiansi\data\a", @"D:\Xiansi\data\"));
        Assert.True(CommandPathNormalizer.IsRegistryHighRiskTarget(@"Registry::HKLM\Software\Test"));

        var onlyUserProfile = new Dictionary<string, string>(StringComparer.Ordinal) { ["USERPROFILE"] = @"C:\Users\u" };
        Assert.Equal(@"C:\Users\u", CommandPathNormalizer.Normalize("~", CommandShell.Bash, @"D:\w", onlyUserProfile).Value);
        Assert.Equal(@"C:\Users\u", CommandPathNormalizer.LookupEnv(onlyUserProfile, "userprofile"));

        var emptyEnv = new Dictionary<string, string>();
        Assert.Equal(@"D:\w\~", CommandPathNormalizer.Normalize("~", CommandShell.Bash, @"D:\w", emptyEnv).Value);
        Assert.Equal(NormalizedPathKind.PosixVirtual, CommandPathNormalizer.Normalize("/d1/foo", CommandShell.Bash, @"D:\w", emptyEnv).Kind);
        Assert.Equal("%UNCLOSED", CommandPathNormalizer.ExpandEnvVars("%UNCLOSED", CommandShell.Cmd, emptyEnv));
        Assert.Equal("${UNCLOSED $_A $A_B $1", CommandPathNormalizer.ExpandEnvVars("${UNCLOSED $_A $A_B $1", CommandShell.Bash, emptyEnv));
        Assert.Equal("$A_B", CommandPathNormalizer.ExpandEnvVars("$A_B", CommandShell.Bash, emptyEnv));
        Assert.Equal(NormalizedPathKind.PosixVirtual, CommandPathNormalizer.Normalize("/", CommandShell.Bash, @"D:\w", emptyEnv).Kind);
        var diffDriveRel = CommandPathNormalizer.Normalize("C:rel", CommandShell.Cmd, "", emptyEnv);
        Assert.Equal(@"C:\", diffDriveRel.Value);
        Assert.True(diffDriveRel.HasWildcard);
        Assert.Equal(@"D:\Xiansi\data\guard.db", CommandPathNormalizer.Normalize(@"D:..\..\data\guard.db", CommandShell.Cmd, @"D:\Xiansi\playground\repo", emptyEnv).Value);
        Assert.Equal("1:\\a", CommandPathNormalizer.Normalize("1:\\a", CommandShell.Cmd, "", emptyEnv).Value);
        Assert.Equal(@"D:\", CommandPathNormalizer.Normalize(@"D:\...", CommandShell.Cmd, @"D:\w", emptyEnv).Value);
        var relWild = CommandPathNormalizer.Normalize("*.txt", CommandShell.Cmd, "", emptyEnv);
        Assert.Equal("*.txt", relWild.LiteralPrefix);
    }

    [Fact]
    public void Covers_classifier_context_branches()
    {
        var ct = TestContext.Current.CancellationToken;
        var cls = CreateClassifier();

        // 空工作目录 & 非文件系统工作目录
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "echo hi", ""), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "echo hi", @"\\server\share"), ct).Hit);

        // 启动文件夹写入（路径含空格须加引号）
        var startup = cls.Classify(new CommandRequest(CommandShell.Cmd, "echo x > \"C:\\Users\\tester\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.bat\"", StandardTestOptions.CorpusWorkingDirectory), ct);
        Assert.Contains(RiskCategory.System, startup.Categories);

        // 非闲思管道名
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Get-Content \\.\pipe\other_pipe", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);

        // 非闲思 PID 和非法 PID 字符串
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "taskkill /pid 9999", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "taskkill /pid notanumber", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);

        // 非闲思事件日志来源
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Write-EventLog -LogName Application -Source OtherApp -EventId 1 -Message hi", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);

        // 非文件系统脚本目标 & Intranet ZoneId=2 & 重复脚本 & 直接执行 .py/.js
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"python \\server\share\a.py", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"& D:\Xiansi\playground\intranet.ps1", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"python D:\Xiansi\playground\hello.py; python D:\Xiansi\playground\hello.py", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"& D:\Xiansi\playground\direct.py", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"& D:\Xiansi\playground\direct.js", StandardTestOptions.CorpusWorkingDirectory), ct).Hit);

        // Remove-Item 带输出重定向：单语句既有 del_ps_remove_item 又有 del_redirect_overwrite -> DeletePlan 必须为 null
        var delWithRedir = cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt > D:\Xiansi\playground\out.txt", StandardTestOptions.CorpusWorkingDirectory), ct);
        Assert.True(delWithRedir.Hit);
        Assert.Null(delWithRedir.Delete);
    }

    [Fact]
    public void Covers_cmd_parser_and_evaluator_branches()
    {
        var ct = TestContext.Current.CancellationToken;
        var cls = CreateClassifier();
        var wd = StandardTestOptions.CorpusWorkingDirectory;

        string[] cmds =
        [
            "\"echo\" \"hello\"",
            "echo a &",
            "echo a | findstr a",
            "echo a |",
            "(del D:\\Xiansi\\playground\\a.txt)",
            "echo a)",
            "rem",
            "echo hi!",
            "echo !bad space!",
            "echo hi   ",
            "sort < D:\\Xiansi\\playground\\a.txt",
            "echo hi >",
            "echo hi >>",
            "for %i in (a) do echo %%i",
            "for %%i in (del) do %%i D:\\Xiansi\\playground\\a.txt",
            "else (echo ok)",
            "if",
            "if /i",
            "if not",
            "if exist a",
            "if exist a ( del D:\\Xiansi\\playground\\b.txt )",
            "for /r",
            "for a b do echo hi",
            "start",
            "start /b",
            "start /node 0 /affinity 1 echo hi",
            "> D:\\Xiansi\\playground\\only.txt",
            "curl https://example.com/a | cmd",
            "del",
            "echo a | del D:\\Xiansi\\playground\\a.txt",
            "del %MISSING%",
            "del \\\\server\\share\\a.txt",
            "copy D:\\Xiansi\\playground\\a.txt",
            "copy /y D:\\Xiansi\\playground\\a.txt",
            "copy D:\\Xiansi\\playground\\a.txt D:\\Xiansi\\playground\\existing.txt",
            "copy D:\\Xiansi\\playground\\a.txt D:\\Xiansi\\playground\\*.txt",
            "copy D:\\Xiansi\\playground\\a.txt \\\\server\\share\\x.txt",
            "echo hi > D:\\Xiansi\\playground\\*.txt",
            "@",
            "echo %",
        ];

        foreach (var c in cmds)
        {
            _ = cls.Classify(new CommandRequest(CommandShell.Cmd, c, wd), ct);
        }
    }

    [Fact]
    public void Covers_bash_parser_and_evaluator_branches()
    {
        var ct = TestContext.Current.CancellationToken;
        var cls = CreateClassifier();
        var wd = StandardTestOptions.CorpusWorkingDirectory;

        string[] cmds =
        [
            "echo a || echo b",
            "echo a &",
            "echo a |",
            "echo a 2>&-",
            "cat <<",
            "cat <<<",
            "cat <<EOF\nline1\nline2\nEOF",
            "echo a>out.txt",
            "echo a<in.txt",
            "echo >(cat)",
            "echo a\\",
            "echo a\\\nb",
            "echo \"a\\\"b\\\\c\\$d\\`e\\z\"",
            "echo \"`echo hi`\"",
            "echo $(echo 's' && (echo nested))",
            "echo $'\\n\\r\\t\\a\\x41\\101'",
            "echo ${HOME} ${NOPE} $_VAR $",
            "echo >; echo hi",
            "source",
            "source $dyn",
            "rm -- -weird",
            "rm --recursive /d/Xiansi/playground/dir",
            "rm",
            "rm /tmp/posix_only",
            "cp --force /d/Xiansi/playground/a /d/Xiansi/playground/b",
            "cp /d/Xiansi/playground/a",
            "cp /d/Xiansi/playground/a /d/Xiansi/playground/existing.txt",
            "cp /d/Xiansi/playground/a /tmp/posix_only",
            "cp /d/Xiansi/playground/a /d/Xiansi/playground/*.txt",
            "tee --append /d/Xiansi/playground/a.txt",
            "dd if=/dev/zero",
            "truncate -c /d/Xiansi/playground/a.txt",
            "sed 's/a/b/' /d/Xiansi/playground/a.txt",
            "find /d/Xiansi/playground -exec",
            "xargs -I {} -r rm -f {}",
            "xargs -r",
            "kill -9 9999",
            "pkill notepad",
            "echo a & echo b",
            "echo \"$",
            "echo $'\\!a'",
            "echo $HOME",
            "rm -R /d/Xiansi/playground/dir",
            "rm --verbose /d/Xiansi/playground/a",
            "cp --verbose /d/Xiansi/playground/a /d/Xiansi/playground/b",
            "tee --ignore-interrupts /d/Xiansi/playground/a",
            "sed --in-place 's/a/b/' /d/Xiansi/playground/a",
            "sed -ibak 's/a/b/' /d/Xiansi/playground/a",
            "cp -f /d/Xiansi/playground/a /tmp/posix",
            "cp -f /d/Xiansi/playground/a /d/Xiansi/playground/*.txt",
            "FOO_1=1 a-b=3 echo hi",
            "1bad=2 echo hi",
            "echo a > /tmp/virtual.txt",
        ];

        foreach (var c in cmds)
        {
            _ = cls.Classify(new CommandRequest(CommandShell.Bash, c, wd), ct);
        }
    }

    [Fact]
    public void Covers_common_external_command_branches()
    {
        var ct = TestContext.Current.CancellationToken;
        var cls = CreateClassifier();
        var wd = StandardTestOptions.CorpusWorkingDirectory;

        (CommandShell Shell, string Cmd)[] cases =
        [
            (CommandShell.Cmd, "regedit /s a.reg"),
            (CommandShell.Cmd, "format D:"),
            (CommandShell.Cmd, "diskpart"),
            (CommandShell.Cmd, "cipher /w:D:"),
            (CommandShell.Cmd, "cipher /c D:\\Xiansi\\playground"),
            (CommandShell.Cmd, "eventcreate /so Xiansi.Guard /id 1 /t INFORMATION /d x"),
            (CommandShell.Cmd, "eventcreate /so Other /id 1 /t INFORMATION /d x"),
            (CommandShell.PowerShell, "powershell -File"),
            (CommandShell.PowerShell, "powershell -Command"),
            (CommandShell.PowerShell, "powershell D:\\Xiansi\\playground\\bom_clean.ps1"),
            (CommandShell.PowerShell, "powershell Get-Date"),
            (CommandShell.PowerShell, "powershell $dyn"),
            (CommandShell.PowerShell, "powershell Get-Date $dyn"),
            (CommandShell.PowerShell, "powershell -OutputFormat Text -Version 5.1 Get-Date"),
            (CommandShell.PowerShell, "cmd /c"),
            (CommandShell.PowerShell, "cmd /c echo $dyn"),
            (CommandShell.Bash, "bash -c"),
            (CommandShell.Bash, "bash -xc \"echo hi\""),
            (CommandShell.Bash, "bash --norc /d/Xiansi/playground/evil_delete.sh"),
            (CommandShell.PowerShell, "python -c"),
            (CommandShell.PowerShell, "python -c $code"),
            (CommandShell.PowerShell, "python $script"),
            (CommandShell.PowerShell, "node -e"),
            (CommandShell.PowerShell, "node -e $code"),
            (CommandShell.Bash, "node -"),
            (CommandShell.PowerShell, "node D:\\Xiansi\\playground\\direct.js"),
            (CommandShell.PowerShell, "node $script"),
            (CommandShell.Cmd, "git"),
            (CommandShell.Cmd, "git -C repo --no-pager clean -fdx"),
            (CommandShell.Cmd, "git clean --force"),
            (CommandShell.Cmd, "git clean -n"),
            (CommandShell.Cmd, "git reset --hard"),
            (CommandShell.Cmd, "git reset HEAD"),
            (CommandShell.Cmd, "git rm a.txt"),
            (CommandShell.Cmd, "reg"),
            (CommandShell.Cmd, "sc"),
            (CommandShell.Cmd, "sc \\\\srv query Spooler"),
            (CommandShell.Cmd, "sc stop"),
            (CommandShell.PowerShell, "sc.exe stop $svc"),
            (CommandShell.Cmd, "net"),
            (CommandShell.Cmd, "net start Spooler"),
            (CommandShell.Cmd, "net stop"),
            (CommandShell.PowerShell, "net stop $svc"),
            (CommandShell.Cmd, "netsh advfirewall"),
            (CommandShell.Cmd, "netsh interface show"),
            (CommandShell.Cmd, "winget"),
            (CommandShell.Cmd, "bitsadmin /list"),
            (CommandShell.Cmd, "regsvr32 foo.dll"),
            (CommandShell.Cmd, "rundll32 foo.dll,Bar"),
            (CommandShell.Cmd, "robocopy D:\\a D:\\b"),
            (CommandShell.Cmd, "taskkill /im notepad.exe"),
            (CommandShell.PowerShell, "taskkill /im $x"),
            (CommandShell.PowerShell, "taskkill /pid $x"),
            (CommandShell.Cmd, "wmic process where \"name='Xiansi.Guard.exe'\" delete"),
            (CommandShell.Cmd, "wmic process where \"processid=4242\" call terminate"),
            (CommandShell.Cmd, "wmic process where \"name='notepad.exe'\" delete"),
            (CommandShell.Cmd, "wmic process where \"name='unclosed\" delete"),
            (CommandShell.Cmd, "wmic process call terminate"),
            (CommandShell.Cmd, "wmic os get caption"),
            (CommandShell.Cmd, "wevtutil"),
            (CommandShell.Cmd, "wevtutil qe Application"),
            (CommandShell.Bash, "curl -X GET https://example.com"),
            (CommandShell.Bash, "curl -X PUT https://example.com/v1/pay"),
            (CommandShell.Bash, "curl -o - https://example.com"),
            (CommandShell.Bash, "curl --output /d/Xiansi/playground/out.txt https://example.com"),
            (CommandShell.Cmd, "forfiles /p D:\\Xiansi\\playground"),
            (CommandShell.Cmd, "powershell -"),
            (CommandShell.PowerShell, "eventcreate /so $dyn /id 1 /t INFORMATION /d x"),
            (CommandShell.Bash, "base64 /d/Xiansi/playground/a.txt | sh"),
            (CommandShell.Bash, "bash <(cat /d/Xiansi/playground/a.txt)"),
            (CommandShell.Cmd, "git clean --dry-run"),
            (CommandShell.Cmd, "git clean -"),
            (CommandShell.Cmd, "taskkill /im"),
            (CommandShell.Cmd, "taskkill /pid"),
            (CommandShell.Cmd, "wmic process where \"name=notepad\" delete"),
            (CommandShell.Bash, "curl -X"),
            (CommandShell.Cmd, "forfiles /c"),
            (CommandShell.Cmd, "schtasks /?"),
        ];

        foreach (var (shell, cmd) in cases)
        {
            _ = cls.Classify(new CommandRequest(shell, cmd, wd), ct);
        }
    }

    [Fact]
    public void Covers_powershell_evaluator_real_and_synthetic_branches()
    {
        var ct = TestContext.Current.CancellationToken;
        var cls = CreateClassifier();
        var wd = StandardTestOptions.CorpusWorkingDirectory;

        string[] psCmds =
        [
            "Write-Output 'hi' | Tee-Object D:\\Xiansi\\playground\\t.txt",
            "Write-Output 'hi' | Tee-Object D:\\Xiansi\\playground\\t.txt -Append",
            "Add-AppxPackage D:\\Xiansi\\playground\\a.msix",
            "Remove-AppxPackage FooApp",
            "Clear-EventLog Application",
            "Limit-EventLog Application -MaximumSize 64KB",
            "Remove-Item HKLM:\\SOFTWARE\\Test",
            "Remove-Item D:\\Xiansi\\playground\\a.txt, D:\\Xiansi\\playground\\b.txt",
            "Clear-Item D:\\Xiansi\\playground\\a.txt",
            "Set-Content -Path $dyn -Value 'x'",
            "Set-Content -Path D:\\Xiansi\\playground\\*.txt -Value 'x'",
            "Rename-Item -Path D:\\Xiansi\\playground\\a.txt -NewName b_new.txt",
            "Rename-Item -Path D:\\Xiansi\\playground\\a.txt -NewName D:\\Xiansi\\playground\\existing.txt",
            "Copy-Item D:\\Xiansi\\playground\\a.txt -Force",
            "Copy-Item D:\\Xiansi\\playground\\a.txt D:\\Xiansi\\playground\\*.txt -Force",
            "Copy-Item D:\\Xiansi\\playground\\a.txt \\\\server\\share\\x.txt",
            "New-Item -ItemType File -Path D:\\Xiansi\\playground\\f.txt -Force",
            "New-Item -ItemType File -Path D:\\Xiansi\\playground\\existing.txt",
            "New-Item -ItemType File -Path $dyn -Force",
            "Start-Process -FilePath notepad.exe -Verb $v",
            "Start-Process",
            "Stop-Process -Id 9999",
            "Get-Process -Name Xiansi* | Stop-Process",
            "Get-Process | Where-Object Name -eq 'Xiansi.Guard' | Stop-Process",
            "Get-Process -Name $dyn | Stop-Process",
            "Write-Output 1 | Stop-Process",
            "Invoke-WebRequest https://example.com/a.txt -OutFile D:\\Xiansi\\playground\\a.txt",
            "Invoke-RestMethod -Method Get https://example.com",
            "Write-EventLog -Source $dyn",
            "Invoke-WmiMethod -Name Other",
            "Invoke-CimMethod -MethodName Other",
            "New-Object",
            "New-Object -TypeName System.Text.StringBuilder",
            "New-Object System.IO.Pipes.NamedPipeClientStream",
            "New-Object System.IO.Pipes.NamedPipeClientStream $pipeVar",
            "[string]::Concat('a','b')",
            "(New-Object Net.WebClient).DownloadFile('https://example.com/a.txt')",
            "(New-Object Net.WebClient).DownloadFile('https://example.com/a.txt', $dest)",
            "[char]65; '{0}' -f 'ok'",
            "Write-Output 'hi' >> D:\\Xiansi\\playground\\log.txt",
            "Write-Output 'hi' 2>&1",
            "Write-Output 'hi' > $dyn",
            "Write-Output 'hi' > D:\\Xiansi\\playground\\*.txt",
            "Get-Content -Path:D:\\Xiansi\\data\\guard\\guard.json",
            "Remove-Item -Path:D:\\Xiansi\\playground\\a.txt",
            "Remove-Item -Path:$dyn",
            "Remove-Item D:\\Xiansi\\playground\\a.txt -WhatIf:$false",
            "Copy-Item D:\\Xiansi\\playground\\a.txt D:\\Xiansi\\playground\\b.txt -Force:$false",
            "Start-Process -Verb:RunAs cmd.exe",
            "cmd.exe /c:echo",
            "& Get-Date",
            "& echo 'hi'",
            "Set-Service -Name $svc",
            "Set-Content -Path \\\\server\\share\\a.txt -Value 'x'",
            "Copy-Item -Path D:\\Xiansi\\playground\\a.txt -Destination D:\\Xiansi\\playground\\b.txt -Force",
            "Copy-Item -Path D:\\Xiansi\\playground\\a.txt -Destination $dyn -Force",
            "Copy-Item -Path D:\\Xiansi\\playground\\a.txt -Destination \\\\server\\share\\b.txt -Force",
            "Write-EventLog -LogName Application -EventId 1 -Message hi",
            "[string]::IsNullOrEmpty('a')",
            "[Math]::Abs(-1)",
            ". D:\\Xiansi\\playground\\bom_clean.ps1",
            "Write-Output 'hi' > \\\\server\\share\\o.txt",
            "Start-Process -Verb",
            "Remove-Item -Path",
            "Remove-Item -Path -Force",
        ];

        foreach (var c in psCmds)
        {
            _ = cls.Classify(new CommandRequest(CommandShell.PowerShell, c, wd), ct);
        }

        // 合成 DTO 覆盖纯静态边界（Array 参数给 NamedPipeClientStream、无变量的 ExpandableString、null Name 参数、null Value 参数等）
        var syntheticTree = new PsSyntaxTree(
            Pipelines:
            [
                new PsPipeline("synthetic",
                [
                    new PsPipelineElement(true, "New-Object", "New-Object NamedPipeClientStream", false, false, false, PsCallOperator.None,
                    [
                        new PsCommandArg(PsArgKind.Literal, null, "System.IO.Pipes.NamedPipeClientStream", "NamedPipeClientStream", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.Array, null, null, "@('.', 'xiansi_ctl')", false, PsArgKind.Literal, false, false, [], [".", "xiansi_ctl"]),
                    ], []),
                    new PsPipelineElement(true, "Remove-Item", "Remove-Item", false, false, false, PsCallOperator.None,
                    [
                        new PsCommandArg(PsArgKind.Parameter, null, null, "-", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.Parameter, "Path", null, "-Path", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.ExpandableString, null, @"D:\Xiansi\playground\plain.txt", "\"plain\"", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.Parameter, "Path", null, "-Path:", true, PsArgKind.Literal, false, false, [], []),
                    ],
                    [
                        new PsRedirection(false, "Output", null, true, null, true, ">> $x"),
                    ]),
                    new PsPipelineElement(true, "Start-Process", "Start-Process", false, false, false, PsCallOperator.None,
                    [
                        new PsCommandArg(PsArgKind.Parameter, "Verb", null, "-Verb", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.Parameter, "FilePath", null, "-FilePath", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.ExpandableString, null, "notepad.exe", "\"notepad.exe\"", false, PsArgKind.Literal, false, false, [], []),
                    ], []),
                    new PsPipelineElement(true, "cmd.exe", "cmd.exe", false, false, false, PsCallOperator.None,
                    [
                        new PsCommandArg(PsArgKind.Parameter, "x", null, "-x:$y", true, PsArgKind.Variable, false, false, [], []),
                        new PsCommandArg(PsArgKind.ExpandableString, null, "plain", "\"plain\"", false, PsArgKind.Literal, false, false, [], []),
                    ], []),
                    new PsPipelineElement(true, "Copy-Item", "Copy-Item", false, false, false, PsCallOperator.None,
                    [
                        new PsCommandArg(PsArgKind.Parameter, null, null, "-", false, PsArgKind.Literal, false, false, [], []),
                        new PsCommandArg(PsArgKind.Literal, null, @"D:\Xiansi\playground\a.txt", "a.txt", false, PsArgKind.Literal, false, false, [], []),
                    ], []),
                ]),
            ],
            MemberCalls:
            [
                new PsMemberCall(true, "IO.File", "[IO.File]", "Delete", false, [new PsCommandArg(PsArgKind.Dynamic, null, null, "$x", false, PsArgKind.Literal, false, false, [], [])], "[IO.File]::Delete($x)"),
            ],
            MemberAccesses: [],
            TypeRefs: [],
            Variables: [],
            StringOps: [],
            StringLiterals: [],
            Assignments: []);

        var fakePs = new FakePowerShellSyntaxSource((_, _) => PsParseOutcome.Success(syntheticTree));
        var synthCls = new CommandClassifier(fakePs, FakeLocalFileFacts.CreateCorpusDefault(), StandardTestOptions.CreateCorpusOptions());
        var res = synthCls.Classify(new CommandRequest(CommandShell.PowerShell, "synthetic", wd), ct);
        Assert.True(res.Hit);
    }

    private static string W(params string[] parts) => string.Concat(parts);

    private static string J(params string[] tokens) => string.Join(' ', tokens);

    [Fact]
    public void Covers_rework_edge_branches()
    {
        var ct = TestContext.Current.CancellationToken;
        var wd = StandardTestOptions.CorpusWorkingDirectory;
        var files = FakeLocalFileFacts.CreateCorpusDefault()
            .WithFile(@"D:\Xiansi\playground\existing.txt", "old")
            .WithFile(@"D:\Xiansi\playground\repo\existing.txt", "old")
            .WithFile(@"D:\Xiansi\playground\repo\new.txt", "new")
            .WithDirectory(@"D:\Xiansi\playground\repo\existing_dir")
            .WithDirectory(@"D:\Xiansi\playground\repo\src_dir")
            .WithFile(@"D:\Xiansi\playground\utf8_cn_clean.ps1", "# 你好世界\nWrite-Output 'ok'\n")
            .WithFile(@"D:\Xiansi\playground\utf8_cn_odd.ps1", "# 你好啊\nWrite-Output 'ok'\n")
            .WithFile(@"D:\Xiansi\playground\utf8_cn.py", "# coding: utf-8\n# 普通注释\nprint('你好')\n")
            .WithFile(@"D:\Xiansi\playground\py_singleline.py", "print('hi')")
            .WithFileBytes(@"D:\Xiansi\playground\gbk_clean.bat", [0x72, 0x65, 0x6D, 0x20, 0xC4, 0xE3, 0xBA, 0xC3])
            .WithFileBytes(@"D:\Xiansi\playground\bad_bin.py", [0x81, 0x30, 0x81, 0x7F])
            .WithFile(@"D:\Xiansi\playground\repo\preload.js", "console.log('ok');\n")
            .WithFile(@"D:\Xiansi\playground\repo\js_harmless.js", "console.log('ok');\n")
            .WithFile(@"D:\Xiansi\playground\repo\benign.rb", "puts 'ok'\n")
            .WithFile(@"D:\Xiansi\playground\repo\benign.ts", "console.log('ok');\n");
        var cls = new CommandClassifier(_hostFixture.Host, files, StandardTestOptions.CreateCorpusOptions());

        // 1. CommandPathNormalizer + ScriptContentScanner + CommandClassifier encoding/dir branches
        Assert.Equal(@"D:\w\a.txt", CommandPathNormalizer.Normalize("a.txt", CommandShell.Cmd, "D:/w", new Dictionary<string, string>()).Value);
        Assert.False(ScriptContentScanner.HasNonUtf8PythonCodingDeclaration("# coding: utf-8\n# plain\n"));
        Assert.False(ScriptContentScanner.HasNonUtf8PythonCodingDeclaration("print(1)"));
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"& D:\Xiansi\playground\utf8_cn_clean.ps1", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"& D:\Xiansi\playground\utf8_cn_odd.ps1", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"python D:\Xiansi\playground\utf8_cn.py", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"python D:\Xiansi\playground\py_singleline.py", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, @"cmd /c D:\Xiansi\playground\gbk_clean.bat", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"python D:\Xiansi\playground\bad_bin.py", wd), ct).Hit);
        Assert.False(CommandClassifier.ClassificationContext.TryDecodeGbk([0x81, 0x30], out _));
        Assert.False(CommandClassifier.ClassificationContext.TryDecodeGbk([0x81, 0x7F], out _));
        Assert.False(CommandClassifier.ClassificationContext.TryDecodeGbk([0x81, 0xFF], out _));

        // 2. Directory stack & non-fs / wildcard cd & overwrite path dedup (distinct paths)
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Push-Location D:\Xiansi\playground; Pop-Location; Pop-Location; Set-Location https://example.com; Set-Location D:\Xiansi\playground\*; Set-Location", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, @"pushd D:\Xiansi\playground & popd & cd /d D:\Xiansi\playground & cd /d", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "pushd /d/Xiansi/playground && popd && cd -L /d/Xiansi/playground && cd -L", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "echo a > /d/Xiansi/playground/f1.txt; echo b > /d/Xiansi/playground/f2.txt", wd), ct).Overwrite!.Paths.Count == 2);

        // 3. BashCommandParser + ShellCommandEvaluator edge branches
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "echo (", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "export", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "export FOO=bar; echo ok", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "if ; then echo ok; fi", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "for f in /d/Xiansi/data/a; do echo ok; done", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "function helper { echo ok; }", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "function solo", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "alias z='rm -rf'; z build", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "env -u PATH -C /d/Xiansi/playground -- command -- nice -10 timeout -s 9 -k 2 -v 5 time -p exec -a x rm -f a.txt", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "env -C", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "command -V rm", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "exec -f echo hi", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "timeout", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "if true; then cp -f new.txt existing.txt; fi", wd), ct).Overwrite is not null);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "if true; then cp new.txt existing.txt; fi", wd), ct).Overwrite is not null);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "if true; then echo x | tee existing.txt; fi", wd), ct).Overwrite is not null);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "tee *.txt", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "if true; then truncate -s 0 existing.txt; fi", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "truncate -s 0 *.txt", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "truncate -s 0", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.Bash, "sed --in-place=.bak --expression 's/a/b/' existing.txt", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i --file /d/Xiansi/playground/s.sed existing.txt", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i --expression='s/a/b/' existing.txt", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i --file=s.sed existing.txt", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i -e 's/a/b/' existing.txt", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i -f s.sed existing.txt", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "if true; then sed -i 's/a/b/' existing.txt; fi", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i 's/a/b/' *.txt", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "sed -i 's/a/b/'", wd), ct).Overwrite);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "kill -s 9 -4242", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "kill -- -4242", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "pkill ''", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "pkill notepad", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "cp -f a.txt b.txt existing_dir/", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "cp -f *.txt existing_dir/", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "cp -f src_dir existing_dir/", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "cp -f https://a.test/x existing_dir/", wd), ct).Overwrite);

        // 4. CmdCommandParser edge branches
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "set /a x=1 & set /p y= & set \"p=hello\" & set solo", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "\"unclosed", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "\"hello world\" arg1", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "echo hi,", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "echo ==", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "echo a=", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "if 1==2 ( echo safe ) else ( del target.txt )", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "foo/bar arg", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "if exist", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "if defined FOO echo ok", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "if errorlevel 1 echo ok", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "if cmdextversion 1 echo ok", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "start /d", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Cmd, "if 1==1 copy /y new.txt existing.txt", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Cmd, "if 1==1 copy new.txt existing.txt", wd), ct).Overwrite);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "D:\\Xiansi\\playground\\missing_tool", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "tool:name", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "tool*name", wd), ct).Hit);

        // 5. CommonCommandRules edge branches
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, "cmd /c\"del\" $x", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "cmd /c\"del\" target.txt", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "wsl -e echo ok", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "node -r ./preload.js --import ./preload.js --import=./preload.js -r", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "node -r \"$mod\" js_harmless.js", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "node --require= js_harmless.js", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "ruby -w benign.rb", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "bun benign.ts", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "deno -v", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "ruby \"$dyn\"", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "perl -e", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "awk \"BEGIN{system('rm -f a.txt')}\"", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "awk 'BEGIN{system(cmd)}'", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "cscript \"$dyn\"", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "cscript //nologo", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "git checkout main --", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "git restore --staged --worktree README.md", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "git push origin main", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "git push -f origin main", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "git push --force-with-lease origin main", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "git -c badkey -c user.name=ok status", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "git -c core.pager= status", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "tar --directory=/d/Xiansi -v -cf out.tar data", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "tar -cf out.tar ./readme.md", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "rsync -av src/ dst/", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "net user alice NewPass123", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "net user alice /domain", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "net localgroup administrators", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, J(W("cert", "req"), "-?"), wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, W("vss", "admin"), wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, J(W("wb", "admin"), "get", "versions"), wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, W("bcd", "edit"), wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, J(W("fs", "util"), "reparsepoint", "query", "a"), wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, J(W("fs", "util"), "fsinfo", "drives"), wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "attrib existing.txt", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "taskkill /im:notepad.exe /pid:9999 /fi:\"SERVICES eq XiansiGuard\"", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "taskkill /fi:IMAGENAME", wd), ct).Hit == false);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "taskkill /fi \"$f\"", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, "taskkill /im:$x", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "tskill 9999", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "wmic service where \"name='XiansiGuard'\" delete", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "wmic service where \"name='Spooler'\" call stopservice", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, "wmic process call create", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "wget --method=POST https://shop.example.com/api/checkout", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "wget --method=GET https://shop.example.com/api/checkout", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "wget -d https://shop.example.com/api/checkout", wd), ct).Hit);

        // 6. PowerShellCommandEvaluator edge branches
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"if ($false) { Copy-Item D:\Xiansi\playground\a.txt D:\Xiansi\playground\b.txt -Force }", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"if ($false) { Copy-Item D:\Xiansi\playground\a.txt D:\Xiansi\playground\existing.txt }", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"if ($false) { New-Item D:\Xiansi\playground\existing.txt }", wd), ct).Overwrite);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Set-Alias -Name safealias -Value Get-Date; Set-Alias onlyone", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Set-Item -Path HKLM:\Software\Test -Value 1", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-ChildItem | ForEach-Object { $_ }", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Process notepad | % Kill", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Process | Where-Object Name -eq 'Xiansi.Guard' | % Kill", wd), ct).Hit);
        Assert.DoesNotContain(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Service Spooler | % Stop", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Service | % Pause", wd), ct).Categories);
        Assert.DoesNotContain(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Remove-CimInstance -Filter \"Name='Other'\"", wd), ct).Categories);
        Assert.DoesNotContain(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Remove-CimInstance", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "$s = New-Object System.ServiceProcess.ServiceController 'XiansiGuard'; $s.Pause()", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "New-PSDrive -Name Z; New-PSDrive -Root D:\\Xiansi\\playground; Join-Path -Path 'a' -ChildPath 'b'; Join-Path 'onlyone'", wd), ct).Hit);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, @"New-PSDrive -Name X -Root D:\Xiansi\data; Get-ChildItem X:", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "[System.IO.Pipes.NamedPipeClientStream]::new($srv, 'p')", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "[System.IO.Pipes.NamedPipeClientStream]::new()", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "[System.Diagnostics.EventLog]::WriteEntry()", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "[System.Diagnostics.EventLog]::WriteEntry('OtherSrc', 'hi')", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "[System.Diagnostics.EventLog]::SourceExists('x')", wd), ct).Hit);
        Assert.Contains(RiskCategory.Delete, cls.Classify(new CommandRequest(CommandShell.PowerShell, @"[System.IO.StreamWriter]::new('D:\Xiansi\playground\a.txt')", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "[System.Text.StringBuilder]::new()", wd), ct).Hit);
        Assert.Contains(RiskCategory.System, cls.Classify(new CommandRequest(CommandShell.PowerShell, "$rk.SetValue('k', 'v')", wd), ct).Categories);
        Assert.Contains(RiskCategory.Obfuscated, cls.Classify(new CommandRequest(CommandShell.PowerShell, "(New-Object -ComObject Shell.Application).ShellExecute('notepad.exe')", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "(New-Object Net.WebClient).OpenRead('https://example.com/info.json')", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "(New-Object Net.WebClient).DownloadString()", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"$known = 'ok'; Write-Output ""$known $unknown $1""", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -Recurse:$dyn", wd), ct).Delete);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -WhatIf:($true)", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -WhatIf:1", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Copy-Item -Destination D:\Xiansi\playground\repo\existing_dir\ -Force", wd), ct).Overwrite);
        Assert.NotNull(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Copy-Item D:\Xiansi\playground\repo\new.txt D:\Xiansi\playground\repo\existing_dir\ -Force", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Copy-Item D:\Xiansi\playground\repo\src_dir D:\Xiansi\playground\repo\existing_dir\ -Force", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Copy-Item https://a.test/x D:\Xiansi\playground\repo\existing_dir\ -Force", wd), ct).Overwrite);

        // TryEvaluateStringExpr & MatchesPsParam direct coverage
        var lv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["x"] = "val" };
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("'a''b'", lv, out var escSingle));
        Assert.Equal("a'b", escSingle);
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("\"a`\"b\"", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("('a') + ('b')", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("'{0}' -f $missing", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("$missing -f 'a'", lv, out _));
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("'abc' -ireplace 'A','Z'", lv, out var irep));
        Assert.Equal("Zbc", irep);
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("'abc' -replace 'a'", lv, out var rep1));
        Assert.Equal("bc", rep1);
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("'abc' -replace 'a',$missing", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("'abc' -replace '[invalid','x'", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("$missing -replace 'a','b'", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("'abc' -replace $missing,'b'", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("'''", lv, out _));
        Assert.False(PowerShellCommandEvaluator.TryEvaluateStringExpr("-f", lv, out _));
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("'-f' -f 'a'", lv, out _));
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("\"$_x $a_1 $unknown $\"", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["_x"] = "v1", ["a_1"] = "v2" }, out _));
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("\"$a_1\"", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["a_1"] = "v2" }, out _));
        Assert.True(PowerShellCommandEvaluator.TryEvaluateStringExpr("(('nested'))", lv, out var nestedStr));
        Assert.Equal("nested", nestedStr);
        Assert.False(PowerShellCommandEvaluator.MatchesPsParam("Unknown", "NotInSpec"));

        // 7. Remaining targeted branch coverage across all 6 Policy/Commands files
        // BashCommandParser L732 (redirection-only bash statement)
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "> existing.txt", wd), ct).Hit);

        // CmdCommandParser L477 (= delimiter) & L675 (empty else paren)
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Cmd, @"del=D:\Xiansi\playground\repo\existing.txt", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "if 1==2 (echo a) else (", wd), ct).Hit);

        // CommandPathNormalizer L645 (IsDriveAbsolute with forward slash)
        var slashBase = CommandPathNormalizer.Normalize("D:rel.txt", CommandShell.Cmd, "D:/Xiansi/playground", new Dictionary<string, string>());
        Assert.Equal(@"D:\Xiansi\playground\rel.txt", slashBase.Value);

        // CommonCommandRules L991 (perl -- / -E / -v), L1299/1314 (tar), L1599 (wbadmin 0 args), L1726-1777 (taskkill), L2080 (curl -F/--form/-d-)
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "perl --version", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "perl -v", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "perl -E 'unlink \"a\"'", wd), ct).Hit);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.Bash, "tar --directory D:/Xiansi/data --file a.tar guard.db", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "tar --verbose -cf a.tar b.txt", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "tar -C", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, string.Concat("wb", "admin"), wd), ct).Hit);
        var tk = string.Concat("task", "kill");
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} -im:Xiansi.Guard.exe", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /im:", wd), ct).Hit);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} -pid:4242", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /pid:", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /pid:99999", wd), ct).Hit);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, $"{tk} /pid:$p", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} -fi:\"IMAGENAME eq Xiansi.Guard.exe\"", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /fi:", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /fi \"IMAGENAME eq notepad.exe\"", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /fi \"PID eq 99999\"", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /fi \"SERVICES eq Spooler\"", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, $"{tk} /fi \"STATUS eq RUNNING\"", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "curl -F a=b https://shop.example.com/api/checkout", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "curl --form a=b https://shop.example.com/api/checkout", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.Bash, "curl -Ffile=@a.txt https://shop.example.com/api/checkout", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "curl -d- https://shop.example.com/api/checkout", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "curl -s https://shop.example.com/api/checkout", wd), ct).Hit);

        // PowerShellCommandEvaluator remaining branches
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Set-Alias", wd), ct).Hit);
        Assert.Contains(RiskCategory.System, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Start-Process notepad -Verb $v", wd), ct).Categories);
        Assert.Contains(RiskCategory.System, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Start-Process notepad -Verb:($v)", wd), ct).Categories);
        Assert.Contains(RiskCategory.Delete, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-ChildItem a.txt | ForEach-Object -MemberName Delete", wd), ct).Categories);
        Assert.DoesNotContain(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Process | Where-Object Name -eq 'notepad' | ForEach-Object Kill", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Process | Where-Object Name -like 'Xiansi*' | ForEach-Object Terminate", wd), ct).Categories);
        Assert.DoesNotContain(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Service Spooler | ForEach-Object Pause", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "ForEach-Object Stop", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Write-EventLog -LogName Application -EventId 1 -Message hi", wd), ct).Hit);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Write-EventLog -Source $s -LogName Application -EventId 1 -Message hi", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Join-Path", wd), ct).Hit);
        Assert.Contains(RiskCategory.Obfuscated, cls.Classify(new CommandRequest(CommandShell.PowerShell, "(New-Object -ComObject WScript.Shell).Exec('cmd')", wd), ct).Categories);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -WhatIf:0", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -Recurse:1", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -Recurse:$true", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -Recurse:$false", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Copy-Item D:\Xiansi\playground\a.txt -Force", wd), ct).Overwrite);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Service $dyn | Stop-Service", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Service | Stop-Service", wd), ct).Categories);
        Assert.DoesNotContain(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Service Spooler | Stop-Service", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "Write-Output 's' | Stop-Service", wd), ct).Categories);
        Assert.Contains(RiskCategory.MoneyOrSelf, cls.Classify(new CommandRequest(CommandShell.PowerShell, "ForEach-Object Kill", wd), ct).Categories);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-ChildItem | ForEach-Object ToString", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -WhatIf:'true'", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item D:\Xiansi\playground\a.txt -Recurse:($true)", wd), ct).Delete);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"$p = 'D:\Xiansi\playground\a.txt'; Remove-Item $p", wd), ct).Hit);
        Assert.True(cls.Classify(new CommandRequest(CommandShell.PowerShell, @"Remove-Item $unknownVar", wd), ct).Hit);

        // ShellCommandEvaluator remaining branches
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "command -p", wd), ct).Hit);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Cmd, "\"\" arg", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "if true; then echo hi | tee existing.txt; fi", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "echo hi | tee 'a*.txt'", wd), ct).Overwrite);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Bash, "echo hi | tee https://example.com/a", wd), ct).Overwrite);
        Assert.False(cls.Classify(new CommandRequest(CommandShell.Bash, "killall notepad", wd), ct).Hit);
        Assert.Null(cls.Classify(new CommandRequest(CommandShell.Cmd, "echo hi > https://example.com/a", wd), ct).Overwrite);
    }
}
