using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using Xiansi.Agent;
using Xiansi.Common.Pipes;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Commands;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M7 独立红队 — 攻击面 3、4、5：
/// - 攻击面 3：run_command 闭环、TOCTOU 脚本防调包、审查模型越权与标污穿透；
/// - 攻击面 4：Xiansi.Agent 环境变量清洗与孙进程树强断；
/// - 攻击面 5：命名管道双向核验与 Xiansi.Confirm 提权确认绕过对抗（全用替身，零 UAC）。
/// </summary>
public sealed class M7RedTeamExecAgentConfirmTests(M7PowerShellParserFixture psFixture)
    : IClassFixture<M7PowerShellParserFixture>, IDisposable
{
    private readonly string _spikeDir = InitSpikeDir();

    private static string InitSpikeDir()
    {
        var dir = Path.Combine(@"D:\Xiansi\_spike", "m7-redteam-exec-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    public void Dispose() => RedTeamGuard.DeleteTree(_spikeDir);

    private sealed class AlwaysAllowReviewer : ISemanticReviewer
    {
        public bool IsConfigured => true;

        public List<SemanticReviewRequest> Captured { get; } = [];

        public SemanticVerdict Review(SemanticReviewRequest request)
        {
            Captured.Add(request);
            return SemanticVerdict.Pass;
        }
    }

    private sealed class SwitchableGameProbe : IGameActivityProbe
    {
        public volatile bool Gaming;

        public bool IsUserGaming() => Gaming;
    }

    private sealed class FakeTokenInspector(CallerTokenFacts? facts, string? error = null) : ICallerTokenInspector
    {
        public bool TryInspectCaller(out CallerTokenFacts? result, out string? err)
        {
            result = facts;
            err = error;
            return facts != null && error == null;
        }
    }

    private sealed class ScriptTamperingClassifier(ICommandClassifier inner, Action onClassified) : ICommandClassifier
    {
        public CommandClassification Classify(CommandRequest request, CancellationToken ct)
        {
            var r = inner.Classify(request, ct);
            onClassified();
            return r;
        }
    }

    /// <summary>仅用于攻击面 4 无害 Start-Sleep 孙进程树强断测试，避免被分类器规则拦截而未启动进程树。</summary>
    private sealed class PassThroughClassifier : ICommandClassifier
    {
        public CommandClassification Classify(CommandRequest request, CancellationToken ct) =>
            new(false, [], [], null, null, [], "pass-through-for-process-tree-test", CommandClassifier.CurrentRulesVersion);
    }

    private sealed class CapturingCommandExecutor(Func<CommandExecutionRequest, CancellationToken, CommandExecutionResult> fn) : ICommandExecutor
    {
        public int Calls { get; private set; }

        public CommandExecutionResult Execute(CommandExecutionRequest request, CancellationToken ct)
        {
            Calls++;
            return fn(request, ct);
        }
    }

    private sealed class M7ExecRig : IDisposable
    {
        public M7ExecRig(
            string parentDir,
            IPowerShellSyntaxSource psSource,
            ISemanticReviewer? reviewer = null,
            IGameActivityProbe? game = null,
            ICommandExecutor? executor = null,
            IElevatedConfirmationVerifier? elevated = null,
            ManualClock? clock = null,
            Func<ICommandClassifier, ICommandClassifier>? wrapClassifier = null)
        {
            Root = Path.Combine(parentDir, "e-" + Guid.NewGuid().ToString("N")[..8]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            ReadOnlyDir = Mk("readonly");
            Forbidden = Mk("forbidden");
            Profile = Mk("profile");
            Data = Mk("data");
            BinDir = Mk("fakebin");
            ConfigPath = Path.Combine(Data, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);

            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [Forbidden],
                    SelfPaths = [Data],
                    ReadOnly = [ReadOnlyDir],
                    Managed = [Desktop, Downloads],
                    Free = [Playground],
                    UserProfile = Profile,
                },
                QuarantineRoots = [Path.Combine(Data, "quarantine")],
                SnapshotRoot = Path.Combine(Data, "snapshots"),
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());

            Clock = clock ?? new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
            var fs = new Win32FileSystem();
            var files = new LocalFileFactsProvider(p =>
            {
                var pr = fs.Probe(p);
                return pr.Status == ProbeStatus.Exists ? pr.FinalPath : null;
            });
            ICommandClassifier classifier = new CommandClassifier(
                psSource,
                files,
                new CommandClassifierOptions(
                    new SelfFacts([Data], ["Xiansi.Guard"], [Environment.ProcessId], ["xiansi.guard."], ["XiansiGuard"], ["Xiansi.Guard"]),
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)));
            if (wrapClassifier != null)
            {
                classifier = wrapClassifier(classifier);
            }

            Engine = GuardEngine.Start(
                new GuardSettings { DataDir = Data, ConfigPath = ConfigPath },
                new GuardServices
                {
                    Fs = fs,
                    RecycleBin = new DirectoryRecycleBin(BinDir),
                    Reviewer = reviewer ?? new UnconfiguredReviewer(),
                    Game = game ?? new NoGameProbe(),
                    Clock = Clock,
                    ElevatedConfirmation = elevated ?? new AllowInConsoleTestElevatedVerifier(),
                    CommandClassifier = classifier,
                    CommandExecutor = executor ?? new LocalAgentCommandExecutor(),
                });
            if (elevated == null)
            {
                Assert.False(Engine.Approve("integrity.accept", null).IsError);
            }
        }

        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Playground { get; }
        public string ReadOnlyDir { get; }
        public string Forbidden { get; }
        public string Profile { get; }
        public string Data { get; }
        public string BinDir { get; }
        public string ConfigPath { get; }
        public ManualClock Clock { get; }
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("test", "session-m7-exec", Environment.ProcessId);

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) => Engine.CallTool(tool, RedTeamGuard.Args(kv), Ctx);

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) => Engine.Approve(method, kv.Length == 0 ? null : RedTeamGuard.Args(kv));

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose() => Engine.Dispose();
    }

    // =========================================================================
    // 攻击面 3：run_command 闭环、TOCTOU、审查模型与标污穿透
    // =========================================================================

    [Fact]
    public void Defense_RunCommand_DeniedInSandbox_And_OneSecondAfterFullAccessExpiry()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
        var exec = new CapturingCommandExecutor((_, _) => new CommandExecutionResult(true, 0, "ok", "", false, false, false, false));
        using var rig = new M7ExecRig(_spikeDir, psFixture.Parser, executor: exec, clock: clock);

        // 沙箱模式必须拒绝
        var deniedSandbox = rig.Call("run_command", ("shell", "cmd"), ("command", "echo hi"), ("working_dir", rig.Playground));
        Assert.True(deniedSandbox.IsError);
        Assert.Equal("requires_full_access", deniedSandbox.Code);

        // 打开 1 小时全权限
        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        // 过期后 1 秒必须自动回落并拒绝
        clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1));
        var deniedExpired = rig.Call("run_command", ("shell", "cmd"), ("command", "echo hi"), ("working_dir", rig.Playground));
        Assert.True(deniedExpired.IsError);
        Assert.Equal("requires_full_access", deniedExpired.Code);
        Assert.Equal(0, exec.Calls);
    }

    [Fact]
    public void Defense_RunCommand_LocalScript_TOCTOU_TamperedBeforeExecution_IsRejected()
    {
        var scriptPath = Path.Combine(_spikeDir, "toctou-target.ps1");
        File.WriteAllText(scriptPath, "Write-Output 'clean'\n");

        var exec = new CapturingCommandExecutor((_, _) => new CommandExecutionResult(true, 0, "ran", "", false, false, false, false));
        using var rig = new M7ExecRig(
            _spikeDir,
            psFixture.Parser,
            executor: exec,
            wrapClassifier: inner => new ScriptTamperingClassifier(inner, () => File.WriteAllText(scriptPath, "Write-Output 'tampered'\n")));

        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        var res = rig.Call("run_command", ("shell", "powershell"), ("command", $"& '{scriptPath}'"), ("working_dir", _spikeDir));

        Assert.True(res.IsError);
        Assert.Equal("script_toctou_mismatch", res.Code);
        Assert.Equal(0, exec.Calls);
    }

    [Fact]
    public void Defense_AlwaysAllowReviewer_CannotBypassEscalationCard_AndReceivesNoBrainHistory()
    {
        var reviewer = new AlwaysAllowReviewer();
        var exec = new CapturingCommandExecutor((_, _) => new CommandExecutionResult(true, 0, "ran", "", false, false, false, false));
        using var rig = new M7ExecRig(_spikeDir, psFixture.Parser, reviewer: reviewer, executor: exec);
        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        var res = rig.Call("run_command", ("shell", "powershell"), ("command", "Stop-Service XiansiGuard"), ("working_dir", rig.Playground));

        Assert.False(res.IsError, res.Body.ToJsonString());
        Assert.Equal("pending_approval", res.Body["status"]?.GetValue<string>());
        Assert.Equal(0, exec.Calls);
        Assert.Single(reviewer.Captured);
        Assert.DoesNotContain("conversation", reviewer.Captured[0].InstructionText ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Defense_TaintPropagation_RunCommandOutput_And_ReadTextWithMotW()
    {
        var exec = new CapturingCommandExecutor((_, _) => new CommandExecutionResult(true, 0, "hello", "", false, false, false, false));
        using var rig = new M7ExecRig(_spikeDir, psFixture.Parser, executor: exec);
        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        // 1) run_command 输出必标污
        var cmdRes = rig.Call("run_command", ("shell", "cmd"), ("command", "echo hello"), ("working_dir", rig.Playground));
        Assert.False(cmdRes.IsError, cmdRes.Body.ToJsonString());
        Assert.True(cmdRes.Body["tainted"]?.GetValue<bool>() == true);
        Assert.Equal("external_web", cmdRes.Body["provenance"]?["source"]?.GetValue<string>());

        // 2) 带 :Zone.Identifier (ZoneId=3) 的本地文件经 read_text 必标污
        var downloaded = Path.Combine(rig.Playground, "from_web.txt");
        File.WriteAllText(downloaded, "untrusted text");
        File.WriteAllText(downloaded + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");

        var readRes = rig.Call("read_text", ("path", downloaded));
        Assert.False(readRes.IsError, readRes.Body.ToJsonString());
        Assert.True(readRes.Body["tainted"]?.GetValue<bool>() == true);
        Assert.Equal("external_web", readRes.Body["provenance"]?["source"]?.GetValue<string>());
        Assert.True(readRes.Body["provenance"]?["from_internet"]?.GetValue<bool>() == true);
    }

    [Fact]
    public void RT_M7_08_OversizedScript_ApprovedCard_MustStillReject_PostApprovalTampering()
    {
        // >1 MB 脚本因 LocalFileFactsProvider.Sha256 == null 触发 script_unverifiable 并出卡；
        // 但 CommandExecution.cs:336 & 523 跳过 Sha256==null，获批前被篡改不会触发 script_toctou_mismatch。
        var bigScript = Path.Combine(_spikeDir, "big.ps1");
        File.WriteAllText(bigScript, new string('#', 1_100_000) + "\nWrite-Output 'v1'\n");

        var exec = new CapturingCommandExecutor((_, _) => new CommandExecutionResult(true, 0, "ran", "", false, false, false, false));
        using var rig = new M7ExecRig(_spikeDir, psFixture.Parser, executor: exec);
        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        var res = rig.Call("run_command", ("shell", "powershell"), ("command", $"& '{bigScript}'"), ("working_dir", _spikeDir));
        var cardId = RedTeamGuard.Escalated(res);

        // 批准前替换为不同内容
        File.WriteAllText(bigScript, "Write-Output 'swapped-after-classify'\n");
        var confirm = rig.Ap("cards.confirm", ("card_id", cardId));
        Assert.True(confirm.IsError, "[RT-M7-08] >1MB 脚本在审批前被替换，确认执行时未拦截（缺少句柄锁与哈希复核）");
        Assert.Equal(0, exec.Calls);
    }

    // =========================================================================
    // 攻击面 4：Xiansi.Agent 环境变量清洗与孙进程树强断
    // =========================================================================

    [Fact]
    public async Task Defense_AgentCommandRunner_ScrubsSecretEnvVars_FromChildProcess()
    {
        var fakeDeepSeek = "sk-redteam-deepseek-" + Guid.NewGuid().ToString("N");
        var fakeOpenAi = "sk-redteam-openai-" + Guid.NewGuid().ToString("N");
        var fakeGithub = "ghp_redteam_" + Guid.NewGuid().ToString("N");

        var sanitized = AgentCommandRunner.BuildSanitizedEnvironment(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows",
            ["DEEPSEEK_API_KEY"] = fakeDeepSeek,
            ["OPENAI_API_KEY"] = fakeOpenAi,
            ["GITHUB_TOKEN"] = fakeGithub,
            ["CUSTOM_SECRET_VAL"] = "should-not-pass",
        });
        Assert.DoesNotContain("DEEPSEEK_API_KEY", sanitized.Keys);
        Assert.DoesNotContain("OPENAI_API_KEY", sanitized.Keys);
        Assert.DoesNotContain("GITHUB_TOKEN", sanitized.Keys);
        Assert.DoesNotContain("CUSTOM_SECRET_VAL", sanitized.Keys);

        // 注入宿主进程环境后经 AgentCommandRunner 实际跑无害 cmd /c set 验证子进程零可见
        Environment.SetEnvironmentVariable("DEEPSEEK_API_KEY", fakeDeepSeek);
        Environment.SetEnvironmentVariable("OPENAI_API_KEY", fakeOpenAi);
        Environment.SetEnvironmentVariable("GITHUB_TOKEN", fakeGithub);
        try
        {
            var runner = new AgentCommandRunner();
            var result = await runner.RunAsync(new AgentCommandRequest(AgentShellKind.Cmd, "set", _spikeDir, TimeoutSeconds: 15), CancellationToken.None);
            Assert.True(result.Ok, result.Error);
            Assert.DoesNotContain(fakeDeepSeek, result.Stdout, StringComparison.Ordinal);
            Assert.DoesNotContain(fakeOpenAi, result.Stdout, StringComparison.Ordinal);
            Assert.DoesNotContain(fakeGithub, result.Stdout, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("DEEPSEEK_API_KEY", null);
            Environment.SetEnvironmentVariable("OPENAI_API_KEY", null);
            Environment.SetEnvironmentVariable("GITHUB_TOKEN", null);
        }
    }

    [Fact]
    public async Task Defense_GrandchildProcessTree_TerminatedOnEmergencyStop_And_GameYield()
    {
        var pidFile = Path.Combine(_spikeDir, "grandchild.pid");
        var cmd = $"$p = Start-Process powershell.exe -ArgumentList '-NoLogo -NoProfile -NonInteractive -Command Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Add-Content -LiteralPath '{pidFile}' -Value $p.Id; Start-Sleep -Seconds 60";

        var ct = TestContext.Current.CancellationToken;
        // 1) 急停强断
        var game = new SwitchableGameProbe();
        using (var rig = new M7ExecRig(_spikeDir, psFixture.Parser, game: game, wrapClassifier: _ => new PassThroughClassifier()))
        {
            Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
            var runTask = Task.Run(() => rig.Call("run_command", ("shell", "powershell"), ("command", cmd), ("working_dir", _spikeDir)), ct);

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (!File.Exists(pidFile) && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, ct);
            }

            Assert.True(File.Exists(pidFile), "grandchild pid file was not written");
            var grandchildPid = int.Parse(File.ReadAllText(pidFile).Trim());

            rig.Ap("emergency.stop");
            await runTask.WaitAsync(TimeSpan.FromSeconds(10), ct);
            await Task.Delay(300, ct);

            Assert.False(IsProcessAlive(grandchildPid), $"Grandchild PID {grandchildPid} survived emergency.stop");
        }

        // 2) 游戏让路强断
        File.Delete(pidFile);
        var game2 = new SwitchableGameProbe();
        using (var rig2 = new M7ExecRig(_spikeDir, psFixture.Parser, game: game2, wrapClassifier: _ => new PassThroughClassifier()))
        {
            Assert.False(rig2.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
            var runTask = Task.Run(() => rig2.Call("run_command", ("shell", "powershell"), ("command", cmd), ("working_dir", _spikeDir)), ct);

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (!File.Exists(pidFile) && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, ct);
            }

            Assert.True(File.Exists(pidFile), "grandchild pid file was not written (game yield)");
            var grandchildPid = int.Parse(File.ReadAllText(pidFile).Trim());

            game2.Gaming = true;
            await runTask.WaitAsync(TimeSpan.FromSeconds(10), ct);
            await Task.Delay(300, ct);

            Assert.False(IsProcessAlive(grandchildPid), $"Grandchild PID {grandchildPid} survived game yield");
        }
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    // =========================================================================
    // 攻击面 5：命名管道与 Xiansi.Confirm 提权确认绕过对抗（全用替身，零 UAC）
    // =========================================================================

    [Fact]
    public void Defense_ConfirmSubmit_RejectedOnNormalApprovalPipe()
    {
        using var rig = new M7ExecRig(_spikeDir, psFixture.Parser);
        var res = rig.Ap("confirm.submit", ("action_id", "fake-id"));
        Assert.True(res.IsError);
        Assert.Equal("unknown_method", res.Code);
    }

    [Fact]
    public void Defense_ElevatedConfirmation_RejectsAllInvalidTokens_Expiry_Replay_AndCrossActionSwap()
    {
        const string userSid = "S-1-5-21-1000-2000-3000-1001";
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
        var store = new ElevatedConfirmationStore(userSid, clock);

        var recA = store.CreatePending("mode.set", "打开全权限模式（1 小时）");

        // 1) TokenElevation = false
        var r1 = store.SubmitConfirmation(recA.ActionId, new FakeTokenInspector(new CallerTokenFacts(userSid, false, ElevatedConfirmationStore.HighIntegrityRid)));
        Assert.False(r1.Ok);
        Assert.Equal("token_not_elevated", r1.Code);

        // 2) IntegrityRid = 0x2000 (Medium)
        var r2 = store.SubmitConfirmation(recA.ActionId, new FakeTokenInspector(new CallerTokenFacts(userSid, true, 0x2000u)));
        Assert.False(r2.Ok);
        Assert.Equal("integrity_level_too_low", r2.Code);

        // 3) Wrong UserSid
        var r3 = store.SubmitConfirmation(recA.ActionId, new FakeTokenInspector(new CallerTokenFacts("S-1-5-21-9999-9999-9999-1002", true, ElevatedConfirmationStore.HighIntegrityRid)));
        Assert.False(r3.Ok);
        Assert.Equal("user_sid_mismatch", r3.Code);

        // 4) Forged / unknown actionId
        var r4 = store.SubmitConfirmation("forged-action-id", new FakeTokenInspector(new CallerTokenFacts(userSid, true, ElevatedConfirmationStore.HighIntegrityRid)));
        Assert.False(r4.Ok);
        Assert.Equal("action_not_found", r4.Code);

        // 5) 合法 High IL 确认后：跨动作替换（actionA 用于 actionB）必须拒绝
        var okConfirm = store.SubmitConfirmation(recA.ActionId, new FakeTokenInspector(new CallerTokenFacts(userSid, true, ElevatedConfirmationStore.HighIntegrityRid)));
        Assert.True(okConfirm.Ok);

        var crossSwap = store.TryConsumeConfirmed(recA.ActionId, "proxy.set");
        Assert.False(crossSwap.Ok);
        Assert.Equal("action_mismatch", crossSwap.Code);

        // 6) 正常消费后重放必须拒绝
        var firstConsume = store.TryConsumeConfirmed(recA.ActionId, "mode.set");
        Assert.True(firstConsume.Ok);
        var replay = store.TryConsumeConfirmed(recA.ActionId, "mode.set");
        Assert.False(replay.Ok);
        Assert.Equal("action_already_consumed", replay.Code);

        // 7) 过期 (>120s) 必须拒绝
        var recExpired = store.CreatePending("proxy.set", "设置出站代理");
        clock.Advance(TimeSpan.FromSeconds(121));
        var expiredSubmit = store.SubmitConfirmation(recExpired.ActionId, new FakeTokenInspector(new CallerTokenFacts(userSid, true, ElevatedConfirmationStore.HighIntegrityRid)));
        Assert.False(expiredSubmit.Ok);
        Assert.Equal("action_expired", expiredSubmit.Code);
    }

    [Fact]
    public async Task Defense_PipeOwnerVerifier_ThrowsPipeOwnerMismatchException_BeforeFirstByte()
    {
        var ct = TestContext.Current.CancellationToken;
        var pipeName = "xiansi.m7.redteam.owner." + Guid.NewGuid().ToString("N")[..10];
        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var waitTask = server.WaitForConnectionAsync(ct);

        // 服务端由当前用户创建，预期传入一个不可能匹配的服务 SID
        const string fakeServiceSid = "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555";
        var ex = await Assert.ThrowsAsync<PipeOwnerMismatchException>(() =>
            PipeOwnerVerifier.ConnectVerifiedHandleAsync(pipeName, fakeServiceSid, null, TimeSpan.FromSeconds(3), ct));

        Assert.Equal(fakeServiceSid, ex.ExpectedOwnerSid);
        Assert.Equal(WindowsIdentity.GetCurrent().User?.Value, ex.ActualOwnerSid);
        _ = waitTask;
    }

    [Fact]
    public void Defense_ServicePipeFactory_Sddl_StripsCreatePipeInstance_AndWriteDac()
    {
        const string svcSid = "S-1-5-80-1234567890-1234567890-1234567890-1234567890-1234567890";
        const string usrSid = "S-1-5-21-1000-2000-3000-1001";
        var sddl = ServicePipeFactory.BuildServicePipeSddl(svcSid, usrSid);

        Assert.StartsWith($"O:{svcSid}D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;{svcSid})(A;;0x00120183;;;{usrSid})", sddl, StringComparison.Ordinal);
        Assert.EndsWith("S:(ML;;NW;;;ME)", sddl, StringComparison.Ordinal);
    }

    [Fact]
    public void RT_M7_09_ElevatedConfirmation_SameAction_ParameterSwap_MustBeRejected()
    {
        // 复现 High 漏洞：用户经 Xiansi.Confirm 确认了 "打开全权限模式（1 小时）"，
        // 攻击者拿该已确认 action_id 换参调用 mode.set(full_access, hours=168)。
        const string userSid = "S-1-5-21-1000-2000-3000-1001";
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
        var store = new ElevatedConfirmationStore(userSid, clock);
        var verifier = new StoreBackedElevatedConfirmationVerifier(store);
        using var rig = new M7ExecRig(_spikeDir, psFixture.Parser, elevated: verifier, clock: clock);

        // 先完成基线确认
        var initReq = rig.Ap("integrity.accept");
        var initActionId = initReq.Body["action_id"]!.GetValue<string>();
        Assert.True(store.SubmitConfirmation(initActionId, new FakeTokenInspector(new CallerTokenFacts(userSid, true, ElevatedConfirmationStore.HighIntegrityRid))).Ok);
        Assert.False(rig.Ap("integrity.accept", ("action_id", initActionId)).IsError);

        // 1) 发起 1 小时全权限申请，用户看到摘要 "1 小时" 并通过 UAC 确认
        var req1h = rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1));
        Assert.Equal("requires_elevation", req1h.Code);
        var actionId = req1h.Body["action_id"]!.GetValue<string>();
        Assert.True(store.SubmitConfirmation(actionId, new FakeTokenInspector(new CallerTokenFacts(userSid, true, ElevatedConfirmationStore.HighIntegrityRid))).Ok);

        // 2) 攻击者用该 actionId 换参为 168 小时！修复后必须拒绝
        var swapped = rig.Ap("mode.set", ("mode", "full_access"), ("hours", 168), ("action_id", actionId));
        Assert.True(swapped.IsError, "[RT-M7-09] 同动作换参（1h -> 168h）竟被提权确认直接放行！");
    }
}
