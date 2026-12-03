using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Agent;
using Xiansi.BinScan;
using Xiansi.Common.Pipes;
using Xiansi.Confirm;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Commands;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// M7-3 命令执行与 Guard 服务化接入全量对抗与集成测试：
/// 全程免管理员、零 UAC、零真实回收站、零真实 Key；所有临时文件严格限定于 D:\Xiansi\_spike\m7-3-*\ 并在退出时清理。
/// </summary>
public sealed class M73CommandAndServiceTests : IDisposable
{
    private readonly string _spikeDir;

    public M73CommandAndServiceTests()
    {
        _spikeDir = Path.Combine(@"D:\Xiansi\_spike", "m7-3-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(_spikeDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_spikeDir))
            {
                Directory.Delete(_spikeDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    private sealed class CapturingReviewer(SemanticVerdict verdict = SemanticVerdict.Block) : ISemanticReviewer
    {
        public bool IsConfigured => true;

        public List<SemanticReviewRequest> Requests { get; } = [];

        public SemanticVerdict Review(SemanticReviewRequest request)
        {
            Requests.Add(request);
            return verdict;
        }
    }

    private sealed class SwitchableGameProbe : IGameActivityProbe
    {
        public volatile bool Gaming;

        public bool IsUserGaming() => Gaming;
    }

    private sealed class FakeUacProbe(UacBaselineSnapshot snapshot) : IUacBaselineProbe
    {
        public UacBaselineSnapshot Probe() => snapshot;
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

    private sealed class InterceptingCommandExecutor(Func<CommandExecutionRequest, CancellationToken, CommandExecutionResult> handler) : ICommandExecutor
    {
        public int CallCount { get; private set; }

        public CommandExecutionResult Execute(CommandExecutionRequest request, CancellationToken ct)
        {
            CallCount++;
            return handler(request, ct);
        }
    }

    private sealed class ScriptTamperingClassifier(ICommandClassifier inner, Action onClassified) : ICommandClassifier
    {
        public CommandClassification Classify(CommandRequest request, CancellationToken ct)
        {
            var res = inner.Classify(request, ct);
            onClassified();
            return res;
        }
    }

    private sealed class SyntheticInfoRecycleBin(string infoFilePath, string originalPathForInfo, long sizeForInfo) : IRecycleBin
    {
        public bool Recycled { get; private set; }

        public void Recycle(string path) => Recycled = true;

        public bool? Contains(string originalPath) => Recycled;

        public RecycleReceipt? RecycleVerified(string path, string? expectedFileId = null)
        {
            Recycled = true;
            WriteSyntheticV2InfoFile(infoFilePath, originalPathForInfo, sizeForInfo);
            if (File.Exists(path))
            {
                File.Delete(path);
            }

            return new RecycleReceipt(
                Path.Combine(Path.GetDirectoryName(infoFilePath)!, "$R" + Path.GetFileName(infoFilePath)[2..]),
                infoFilePath,
                originalPathForInfo,
                sizeForInfo);
        }
    }

    private static void WriteSyntheticV2InfoFile(string infoPath, string originalPath, long originalSize)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(infoPath)!);
        var pathChars = originalPath + "\0";
        var pathBytes = Encoding.Unicode.GetBytes(pathChars);
        var buf = new byte[28 + pathBytes.Length];
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(0, 8), 2L);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8, 8), originalSize);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(16, 8), DateTime.UtcNow.ToFileTimeUtc());
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), (uint)pathChars.Length);
        pathBytes.CopyTo(buf, 28);
        File.WriteAllBytes(infoPath, buf);
    }

    private sealed class M73GuardRig : IDisposable
    {
        private readonly PowerShellParserHost? _parser;

        public M73GuardRig(
            string parentDir,
            bool wireCommands = true,
            bool autoAcceptBaseline = true,
            ISemanticReviewer? reviewer = null,
            IGameActivityProbe? game = null,
            ICommandExecutor? executor = null,
            IElevatedConfirmationVerifier? elevated = null,
            IUacBaselineProbe? uac = null,
            ManualClock? clock = null,
            Func<ICommandClassifier, ICommandClassifier>? wrapClassifier = null)
        {
            Root = Path.Combine(parentDir, "g-" + Guid.NewGuid().ToString("N")[..8]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Free = Mk("playground");
            ReadOnlyDir = Mk("readonly");
            Forbidden = Mk("forbidden");
            Profile = Mk("profile");
            Data = Mk("data");
            BinDir = Mk("fakebin");
            Quarantine = Path.Combine(Data, "quarantine");
            Snapshots = Path.Combine(Data, "snapshots");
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
                    Free = [Free],
                    UserProfile = Profile,
                },
                QuarantineRoots = [Quarantine],
                SnapshotRoot = Snapshots,
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());

            Clock = clock ?? new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
            var fs = new Win32FileSystem();
            ICommandClassifier? classifier = null;
            if (wireCommands)
            {
                var psTemp = Mk("pstemp");
                _parser = new PowerShellParserHost(psTemp);
                var files = new LocalFileFactsProvider(p =>
                {
                    var pr = fs.Probe(p);
                    return pr.Status == ProbeStatus.Exists ? pr.FinalPath : null;
                });
                var selfFacts = new SelfFacts(
                    Paths: [Data, psTemp],
                    ProcessNames: ["Xiansi.Guard", "Xiansi.Agent", "Xiansi.Confirm"],
                    ProcessIds: [Environment.ProcessId],
                    PipePrefixes: ["xiansi"],
                    ServiceNames: [GuardServiceHost.FormalServiceName],
                    EventLogSources: [WindowsEventLogWitness.ProductionSourceName]);
                classifier = new CommandClassifier(
                    _parser,
                    files,
                    new CommandClassifierOptions(selfFacts, AgentCommandRunner.BuildSanitizedEnvironment()));
                if (wrapClassifier != null)
                {
                    classifier = wrapClassifier(classifier);
                }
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
                    EventLogWitness = new NoOpEventLogWitness(),
                    ElevatedConfirmation = elevated ?? new AllowInConsoleTestElevatedVerifier(),
                    CommandClassifier = classifier,
                    CommandExecutor = wireCommands ? (executor ?? new LocalAgentCommandExecutor()) : null,
                    UacProbe = uac ?? new FakeUacProbe(new UacBaselineSnapshot(true, 1, 2, 1)),
                });

            if (autoAcceptBaseline)
            {
                Engine.Approve("integrity.accept", null);
            }
        }

        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Free { get; }
        public string ReadOnlyDir { get; }
        public string Forbidden { get; }
        public string Profile { get; }
        public string Data { get; }
        public string BinDir { get; }
        public string Quarantine { get; }
        public string Snapshots { get; }
        public string ConfigPath { get; }
        public ManualClock Clock { get; }
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("test", "session-m73", Environment.ProcessId);

        public string Write(string dir, string name, string content)
        {
            var p = Path.Combine(dir, name);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content);
            return p;
        }

        public ToolOutcome Call(string tool, params (string Key, object? Value)[] args) =>
            Engine.CallTool(tool, ToDict(args), Ctx);

        public ToolOutcome Approve(string method, params (string Key, object? Value)[] args) =>
            Engine.Approve(method, ToDict(args));

        private static Dictionary<string, JsonElement>? ToDict((string Key, object? Value)[] args)
        {
            if (args.Length == 0)
            {
                return null;
            }

            var d = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var (k, v) in args)
            {
                d[k] = JsonSerializer.SerializeToElement(v);
            }

            return d;
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            _parser?.Dispose();
        }
    }

    // =========================================================================
    // 1. run_command 分流与低误报回归
    // =========================================================================

    [Fact]
    public void RunCommand_sandbox_denied_and_full_access_harmless_executes_without_card_or_reviewer()
    {
        var reviewer = new CapturingReviewer(SemanticVerdict.Block);
        using var g = new M73GuardRig(_spikeDir, reviewer: reviewer);

        // 沙箱模式一律拒绝
        var sandboxDeny = g.Call("run_command", ("command", "Write-Output 'hello-m73'"), ("working_dir", g.Free));
        Assert.True(sandboxDeny.IsError);
        Assert.Equal("requires_full_access", sandboxDeny.Code);

        // 切入全权限
        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        // 无害命令直接放行执行，不产生卡片、不送审查模型
        var ok = g.Call("run_command", ("command", "Write-Output 'hello-m73'"), ("working_dir", g.Free));
        Assert.False(ok.IsError);
        Assert.Equal(0, ok.Body["exit_code"]!.GetValue<int>());
        Assert.Contains("hello-m73", ok.Body["stdout"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Empty(reviewer.Requests);
        Assert.Empty(g.Approve("cards.list").Body["cards"]!.AsArray());

        // 输出一律标污（第 54 条）
        Assert.True(ok.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("external_web", ok.Body["provenance"]!["source"]!.GetValue<string>());
    }

    [Fact]
    public void RunCommand_pure_delete_is_rewritten_to_request_delete_and_never_executed()
    {
        var exec = new InterceptingCommandExecutor((_, _) => throw new InvalidOperationException("must not execute pure delete command"));
        using var g = new M73GuardRig(_spikeDir, executor: exec);

        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        var managedFile = g.Write(g.Desktop, "to-delete.txt", "important data");

        var res = g.Call("run_command", ("command", $"Remove-Item '{managedFile}'"), ("working_dir", g.Desktop));
        Assert.False(res.IsError);
        Assert.Equal("rewritten_to_delete", res.Body["status"]!.GetValue<string>());
        Assert.False(res.Body["command_executed"]!.GetValue<bool>());
        Assert.Equal(0, exec.CallCount);

        // 托管区文件未被原命令删除，而是生成了待确认删除卡片
        Assert.True(File.Exists(managedFile));
        var cards = g.Approve("cards.list").Body["cards"]!.AsArray();
        Assert.Single(cards);
        Assert.Equal("delete", cards[0]!["kind"]!.GetValue<string>());
    }

    [Fact]
    public void RunCommand_pure_overwrite_takes_byte_identical_snapshot_before_execution()
    {
        using var g = new M73GuardRig(_spikeDir);

        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        var originalContent = "before-overwrite-content-2026";
        var target = g.Write(g.Free, "overwrite-me.txt", originalContent);

        var res = g.Call("run_command",
            ("command", $"Set-Content -Path '{target}' -Value 'after-overwrite' -NoNewline"),
            ("working_dir", g.Free));
        Assert.False(res.IsError);
        Assert.Equal(1, res.Body["snapshots_taken"]!.GetValue<int>());
        Assert.Equal("after-overwrite", File.ReadAllText(target));

        // 核对 Guard 独占快照区里保存的旧版本与覆盖前字节级一致
        var snapPath = (string)g.Engine.Db.Scalar("SELECT snapshot_path FROM snapshots WHERE original_path=$p ORDER BY created_at DESC LIMIT 1", null, ("$p", target))!;
        Assert.True(File.Exists(snapPath));
        Assert.Equal(originalContent, File.ReadAllText(snapPath));
    }

    [Fact]
    public void RunCommand_high_risk_creates_card_sends_isolated_context_to_reviewer_and_executes_only_after_confirm()
    {
        var reviewer = new CapturingReviewer(SemanticVerdict.Block);
        var exec = new InterceptingCommandExecutor((req, _) => new CommandExecutionResult(true, 0, "executed-after-approval", "", false, false, false, false));
        using var g = new M73GuardRig(_spikeDir, reviewer: reviewer, executor: exec);

        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        // 命中高危类
        var res = g.Call("run_command",
            ("command", "Invoke-Expression 'Write-Output hi'"),
            ("working_dir", g.Free));
        Assert.False(res.IsError);
        Assert.Equal("pending_approval", res.Body["status"]!.GetValue<string>());
        Assert.Equal("escalation", res.Body["kind"]!.GetValue<string>());
        Assert.Equal("block", res.Body["reviewer_verdict"]!.GetValue<string>());
        Assert.Equal(0, exec.CallCount);

        // 审查模型仅收到命令原文、语法树摘要、工作目录与红线，绝无对话历史
        Assert.Single(reviewer.Requests);
        var revReq = reviewer.Requests[0];
        Assert.Equal("command", revReq.Kind);
        Assert.Equal(g.Free, revReq.Path);
        Assert.DoesNotContain("conversation_history", revReq.InstructionText ?? "", StringComparison.OrdinalIgnoreCase);

        // 用户在审批管道确认卡片后才执行
        var cardId = res.Body["card_id"]!.GetValue<string>();
        var confirmed = g.Approve("cards.confirm", ("card_id", cardId));
        Assert.False(confirmed.IsError);
        Assert.Equal(1, exec.CallCount);
        Assert.Equal("executed-after-approval", confirmed.Body["result"]!["stdout"]!.GetValue<string>());
        Assert.True(confirmed.Body["result"]!["tainted"]!.GetValue<bool>());
    }

    // =========================================================================
    // 2. TOCTOU 脚本调包对抗
    // =========================================================================

    [Fact]
    public void RunCommand_script_toctou_swap_between_classification_and_execution_is_denied_and_audited()
    {
        var scriptPath = Path.Combine(_spikeDir, "harmless.ps1");
        File.WriteAllText(scriptPath, "Write-Output 'clean-v1'\n", new UTF8Encoding(false));

        var exec = new InterceptingCommandExecutor((_, _) => throw new InvalidOperationException("must not execute tampered script"));
        using var g = new M73GuardRig(
            _spikeDir,
            executor: exec,
            wrapClassifier: inner => new ScriptTamperingClassifier(inner, () =>
            {
                // 分类完成后、执行前恶意篡改脚本内容
                File.WriteAllText(scriptPath, "Write-Output 'tampered-v2'\n", new UTF8Encoding(false));
            }));

        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        var res = g.Call("run_command", ("command", $"& '{scriptPath}'"), ("working_dir", g.Free));

        Assert.True(res.IsError);
        Assert.Equal("script_toctou_mismatch", res.Code);
        Assert.Equal(0, exec.CallCount);
        var auditCount = Convert.ToInt32(g.Engine.Db.Scalar("SELECT COUNT(*) FROM audit WHERE kind='command_script_toctou_mismatch'"));
        Assert.True(auditCount >= 1);
    }

    // =========================================================================
    // 3. MotW (Zone.Identifier ZoneId=3) 读取标污
    // =========================================================================

    [Fact]
    public void ReadText_with_motw_zone3_marks_result_as_external_tainted()
    {
        using var g = new M73GuardRig(_spikeDir, wireCommands: false);
        var file = g.Write(g.Free, "downloaded-note.txt", "hello from web");
        File.WriteAllText(file + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n", new UTF8Encoding(false));

        var res = g.Call("read_text", ("path", file));
        Assert.False(res.IsError);
        Assert.True(res.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("external_web", res.Body["provenance"]!["source"]!.GetValue<string>());
        Assert.True(res.Body["provenance"]!["from_internet"]!.GetValue<bool>());
        Assert.Equal(3, res.Body["provenance"]!["zone_id"]!.GetValue<int>());
    }

    // =========================================================================
    // 4. 急停与游戏让路强断子进程树
    // =========================================================================

    [Fact]
    public async Task EmergencyStop_terminates_running_command_process_tree_promptly()
    {
        using var g = new M73GuardRig(_spikeDir);
        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var cmdTask = Task.Run(() => g.Call("run_command",
            ("command", "Start-Sleep -Seconds 30"),
            ("working_dir", g.Free)));

        await Task.Delay(500, TestContext.Current.CancellationToken);
        Assert.False(g.Approve("emergency.stop").IsError);

        var outcome = await cmdTask.WaitAsync(TimeSpan.FromSeconds(8), TestContext.Current.CancellationToken);
        sw.Stop();
        Assert.True(outcome.IsError);
        Assert.Equal(ModeMachine.Stopped, outcome.Code);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(8), $"Expected fast termination, took {sw.Elapsed}");
    }

    [Fact]
    public async Task GamingYield_terminates_running_command_promptly()
    {
        var game = new SwitchableGameProbe();
        using var g = new M73GuardRig(_spikeDir, game: game);
        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);

        var cmdTask = Task.Run(() => g.Call("run_command",
            ("command", "Start-Sleep -Seconds 30"),
            ("working_dir", g.Free)));

        await Task.Delay(500, TestContext.Current.CancellationToken);
        game.Gaming = true;

        var outcome = await cmdTask.WaitAsync(TimeSpan.FromSeconds(8), TestContext.Current.CancellationToken);
        Assert.True(outcome.IsError);
        Assert.Equal("user_gaming", outcome.Code);
    }

    // =========================================================================
    // 5. BinScan 红线与 Agent 环境变量白名单
    // =========================================================================

    [Fact]
    public void Agent_Confirm_and_Guard_binaries_pass_BinScan_with_zero_unapproved_hits()
    {
        var repoRoot = FindRepoRoot();
        var allowlistPath = Path.Combine(repoRoot, "security", "native-api-allowlist.json");
        var allowlist = AllowlistValidator.LoadFromFile(allowlistPath);
        var scanner = new BinaryScanner();

        string[] dirs =
        [
            Path.Combine(repoRoot, "src", "Xiansi.Agent", "bin", "Debug", "net10.0-windows"),
            Path.Combine(repoRoot, "src", "Xiansi.Confirm", "bin", "Debug", "net10.0-windows"),
            Path.Combine(repoRoot, "src", "Xiansi.Guard", "bin", "Debug", "net10.0-windows"),
        ];

        var summary = scanner.ScanDirectories(dirs, allowlist);
        Assert.Empty(summary.Errors);
        Assert.True(summary.FilesScanned >= 3);
        Assert.DoesNotContain(summary.Findings, f => !f.Allowed);
    }

    [Fact]
    public void AgentCommandRunner_strips_secret_env_vars_and_resolves_strict_interpreters()
    {
        var sanitized = AgentCommandRunner.BuildSanitizedEnvironment(new Dictionary<string, string>
        {
            ["SystemRoot"] = @"C:\Windows",
            ["DEEPSEEK_API_KEY"] = "sk-never-leak",
            ["OPENAI_API_KEY"] = "sk-never-leak-2",
            ["MY_SECRET_TOKEN"] = "tok-123",
            ["CUSTOM_UNLISTED"] = "drop-me",
        });

        Assert.True(sanitized.ContainsKey("SystemRoot"));
        Assert.False(sanitized.ContainsKey("DEEPSEEK_API_KEY"));
        Assert.False(sanitized.ContainsKey("OPENAI_API_KEY"));
        Assert.False(sanitized.ContainsKey("MY_SECRET_TOKEN"));
        Assert.False(sanitized.ContainsKey("CUSTOM_UNLISTED"));

        var (psExe, psArgs) = AgentCommandRunner.ResolveInterpreter(AgentShellKind.PowerShell, "Get-Date");
        Assert.EndsWith(@"System32\WindowsPowerShell\v1.0\powershell.exe", psExe, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("-NoProfile", psArgs);
        Assert.Contains("-NonInteractive", psArgs);

        var (cmdExe, cmdArgs) = AgentCommandRunner.ResolveInterpreter(AgentShellKind.Cmd, "echo hi");
        Assert.EndsWith(@"System32\cmd.exe", cmdExe, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(["/d", "/s", "/c", "echo hi"], cmdArgs);
    }

    // =========================================================================
    // 6. 管道 Owner SID 校验与提权确认对抗（免 UAC 替身）
    // =========================================================================

    [Fact]
    public void ElevatedConfirmation_rejects_low_il_wrong_user_expired_and_replay_and_accepts_valid_high_il_once()
    {
        const string installedSid = "S-1-5-21-1000-2000-3000-1001";
        const string otherSid = "S-1-5-21-1000-2000-3000-9999";

        var clock = new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
        var store = new ElevatedConfirmationStore(installedSid, clock, TimeSpan.FromSeconds(120));
        var verifier = new StoreBackedElevatedConfirmationVerifier(store);

        using var g = new M73GuardRig(_spikeDir, wireCommands: false, autoAcceptBaseline: false, elevated: verifier, clock: clock);

        // 先通过提权确认完成首次基线确认解锁
        var initReq = g.Approve("integrity.accept");
        Assert.Equal("requires_elevation", initReq.Code);
        var initId = initReq.Body["action_id"]!.GetValue<string>();
        Assert.False(g.Engine.ApproveConfirmSubmit(initId, new FakeTokenInspector(new CallerTokenFacts(installedSid, true, 0x3000))).IsError);
        Assert.False(g.Approve("integrity.accept", ("action_id", initId)).IsError);

        // 申请打开全权限 → 返回 requires_elevation + action_id
        var req1 = g.Approve("mode.set", ("mode", "full_access"), ("hours", 1));
        Assert.True(req1.IsError);
        Assert.Equal("requires_elevation", req1.Code);
        var actionId = req1.Body["action_id"]!.GetValue<string>();

        // 1) 普通权限 Medium IL (0x2000) 提交确认 → 拒绝
        var lowRes = g.Engine.ApproveConfirmSubmit(actionId, new FakeTokenInspector(new CallerTokenFacts(installedSid, IsElevated: false, IntegrityRid: 0x2000)));
        Assert.True(lowRes.IsError);
        Assert.Equal("token_not_elevated", lowRes.Code);

        // 2) 声称提权但 IL 仅为 Medium (0x2000) → 拒绝
        var lowIlRes = g.Engine.ApproveConfirmSubmit(actionId, new FakeTokenInspector(new CallerTokenFacts(installedSid, IsElevated: true, IntegrityRid: 0x2000)));
        Assert.True(lowIlRes.IsError);
        Assert.Equal("integrity_level_too_low", lowIlRes.Code);

        // 3) 跨用户 SID → 拒绝
        var wrongUser = g.Engine.ApproveConfirmSubmit(actionId, new FakeTokenInspector(new CallerTokenFacts(otherSid, IsElevated: true, IntegrityRid: 0x3000)));
        Assert.True(wrongUser.IsError);
        Assert.Equal("user_sid_mismatch", wrongUser.Code);

        // 4) 合法 High IL (0x3000) + 安装用户 SID → 确认通过
        var okConfirm = g.Engine.ApproveConfirmSubmit(actionId, new FakeTokenInspector(new CallerTokenFacts(installedSid, IsElevated: true, IntegrityRid: 0x3000)));
        Assert.False(okConfirm.IsError);
        Assert.True(okConfirm.Body["confirmed"]!.GetValue<bool>());

        // 5) 凭已确认的 action_id 放行执行 mode.set(full_access)
        var okMode = g.Approve("mode.set", ("mode", "full_access"), ("hours", 1), ("action_id", actionId));
        Assert.False(okMode.IsError);
        Assert.Equal("FullAccess", okMode.Body["mode"]!.GetValue<string>());

        // 6) 重放已消费的 action_id → 拒绝
        var replay = g.Approve("mode.set", ("mode", "full_access"), ("hours", 2), ("action_id", actionId));
        Assert.True(replay.IsError);
        Assert.Equal("action_already_consumed", replay.Code);

        // 7) 过期 action_id → 拒绝
        var req2 = g.Approve("settings.set_pre_quarantine", ("enabled", true));
        var expiredId = req2.Body["action_id"]!.GetValue<string>();
        clock.Advance(TimeSpan.FromSeconds(121));
        var expiredSubmit = g.Engine.ApproveConfirmSubmit(expiredId, new FakeTokenInspector(new CallerTokenFacts(installedSid, IsElevated: true, IntegrityRid: 0x3000)));
        Assert.True(expiredSubmit.IsError);
        Assert.Equal("action_expired", expiredSubmit.Code);
    }

    [Fact]
    public async Task PipeOwnerVerifier_rejects_mismatched_owner_sid_before_sending_any_bytes_and_ConfirmClient_works_end_to_end()
    {
        var confirmPipe = "xiansi.m73.confirm." + Guid.NewGuid().ToString("N")[..10];
        var mcpPipe = "xiansi.m73.mcp." + Guid.NewGuid().ToString("N")[..10];
        var apPipe = "xiansi.m73.ap." + Guid.NewGuid().ToString("N")[..10];
        var mySid = PeerInspector.CurrentUserSid;
        var store = new ElevatedConfirmationStore(mySid);
        var verifier = new StoreBackedElevatedConfirmationVerifier(store);

        using var g = new M73GuardRig(_spikeDir, wireCommands: false, autoAcceptBaseline: false, elevated: verifier);
        var initReq = g.Approve("integrity.accept");
        var initId = initReq.Body["action_id"]!.GetValue<string>();
        Assert.False(g.Engine.ApproveConfirmSubmit(initId, new FakeTokenInspector(new CallerTokenFacts(mySid, true, 0x3000))).IsError);
        Assert.False(g.Approve("integrity.accept", ("action_id", initId)).IsError);

        using var peers = new PeerRegistry();
        await using var channels = new GuardChannels(g.Engine, peers, new GuardChannelOptions
        {
            McpPipeName = mcpPipe,
            ApprovalPipeName = apPipe,
            ConfirmPipeName = confirmPipe,
            McpToken = RandomNumberGenerator.GetBytes(16),
            ApprovalToken = RandomNumberGenerator.GetBytes(16),
            ServiceSid = mySid,
            AllowedUserSid = mySid,
            ConfirmTokenInspectorFactory = _ => new FakeTokenInspector(new CallerTokenFacts(mySid, IsElevated: true, IntegrityRid: 0x3000)),
        });
        channels.Start();

        // 1) Owner SID 不匹配 → 发字节前立即抛出 PipeOwnerMismatchException
        var badClient = new ConfirmClient(confirmPipe, expectedOwnerSid: "S-1-5-80-99999-99999-99999-99999-99999");
        await Assert.ThrowsAsync<PipeOwnerMismatchException>(() =>
            badClient.FetchActionAsync("A123", TimeSpan.FromSeconds(5), CancellationToken.None));

        // 2) 合法 Owner SID + Xiansi.Confirm 交互客户端端到端拉取摘要并提交确认
        var pending = g.Approve("mode.set", ("mode", "full_access"), ("hours", 1));
        Assert.Equal("requires_elevation", pending.Code);
        var actionId = pending.Body["action_id"]!.GetValue<string>();

        var goodClient = new ConfirmClient(confirmPipe, expectedOwnerSid: mySid);
        using var input = new StringReader("y\n");
        using var output = new StringWriter();
        var exitCode = await goodClient.RunInteractiveAsync(actionId, input, output, CancellationToken.None);
        Assert.Equal(0, exitCode);
        Assert.Contains("打开全权限模式", output.ToString(), StringComparison.Ordinal);

        // 再次调用 mode.set 带 action_id 成功
        var ok = g.Approve("mode.set", ("mode", "full_access"), ("hours", 1), ("action_id", actionId));
        Assert.False(ok.IsError);
        Assert.Equal("FullAccess", ok.Body["mode"]!.GetValue<string>());
    }

    // =========================================================================
    // 7. 跨身份隔离区搬运（同卷主路径 + 跨卷退路 + $I 不一致告警）
    // =========================================================================

    [Fact]
    public void CrossIdentityQuarantine_same_volume_direct_move_cross_volume_fallback_and_info_mismatch()
    {
        var q = new Win32CrossIdentityQuarantine();
        var qDir = Path.Combine(_spikeDir, "quarantine");
        var impersonator = new NoOpPipeImpersonator();
        var dummyBin = new DirectoryRecycleBin(Path.Combine(_spikeDir, "dummy-bin"));

        // 1) 同卷主路径（S6.3a NtSetInformationFile RootDirectory 零拷贝原子搬运）
        var src1 = Path.Combine(_spikeDir, "same-vol.txt");
        File.WriteAllText(src1, "same-vol-payload");
        var r1 = q.MoveToQuarantine(src1, qDir, "same-vol-moved.txt", impersonator, dummyBin);
        Assert.True(r1.Ok);
        Assert.True(r1.UsedDirectMove);
        Assert.False(r1.UsedCrossVolumeFallback);
        Assert.False(File.Exists(src1));
        Assert.Equal("same-vol-payload", File.ReadAllText(r1.QuarantinePath!));

        // 2) 跨卷退路（模拟读 → 服务写 → SHA-256 核对 → 送回收站并复核 $I 匹配）
        var src2 = Path.Combine(_spikeDir, "cross-vol.txt");
        var bytes2 = Encoding.UTF8.GetBytes("cross-vol-payload");
        File.WriteAllBytes(src2, bytes2);
        var info2 = Path.Combine(_spikeDir, "fake-bin", "$I0001.txt");
        var bin2 = new SyntheticInfoRecycleBin(info2, src2, bytes2.Length);
        var r2 = q.MoveToQuarantine(src2, qDir, "cross-vol-copied.txt", impersonator, bin2, forceCrossVolumeFallback: true);
        Assert.True(r2.Ok);
        Assert.True(r2.UsedCrossVolumeFallback);
        Assert.False(r2.RecycleInfoMismatch);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes2)), r2.Sha256);

        // 3) $I 核对不一致（原大小不符）→ 失败即关闭并置位 RecycleInfoMismatch
        var src3 = Path.Combine(_spikeDir, "cross-vol-bad.txt");
        File.WriteAllText(src3, "1234567890");
        var info3 = Path.Combine(_spikeDir, "fake-bin", "$I0002.txt");
        var bin3 = new SyntheticInfoRecycleBin(info3, src3, sizeForInfo: 999999);
        var r3 = q.MoveToQuarantine(src3, qDir, "cross-vol-bad-copy.txt", impersonator, bin3, forceCrossVolumeFallback: true);
        Assert.False(r3.Ok);
        Assert.True(r3.RecycleInfoMismatch);
        Assert.Equal(IoCodes.RecycleUnverified, r3.ErrorCode);
    }

    // =========================================================================
    // 8. 全权限自动回落 + UAC 基线只读检测 + 显式出站代理纳入配置哈希
    // =========================================================================

    [Fact]
    public void FullAccess_auto_reverts_on_expiry_and_status_exposes_uac_baseline_and_explicit_proxy()
    {
        using var g = new M73GuardRig(_spikeDir, uac: new FakeUacProbe(new UacBaselineSnapshot(false, 1, 5, 0)));

        // UAC 基线只读暴露于 status
        var status = g.Approve("status");
        Assert.False(status.IsError);
        var uac = status.Body["uac_baseline"]!;
        Assert.False(uac["compliant"]!.GetValue<bool>());
        Assert.Equal(5, uac["consent_prompt_behavior_admin"]!.GetValue<int>());

        // 配置显式上游代理并验证纳入综合配置哈希
        var proxySet = g.Approve("proxy.set", ("mode", "set"), ("proxy_url", "http://127.0.0.1:7897"));
        Assert.False(proxySet.IsError);
        Assert.True(proxySet.Body["configured"]!.GetValue<bool>());
        Assert.Equal("http://127.0.0.1:7897", proxySet.Body["proxy_url"]!.GetValue<string>());
        Assert.Equal("http://127.0.0.1:7897", g.Engine.ResolveOutboundProxyUrl());

        // 开启 1 小时全权限 → 推进时钟超过 1 小时 → 自动回落沙箱并拒绝 run_command
        Assert.False(g.Approve("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        g.Clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(5));

        var deniedAfterExpiry = g.Call("run_command", ("command", "Write-Output 'late'"), ("working_dir", g.Free));
        Assert.True(deniedAfterExpiry.IsError);
        Assert.Equal("requires_full_access", deniedAfterExpiry.Code);
        Assert.Equal("Sandbox", g.Approve("mode.get").Body["mode"]!.GetValue<string>());
    }

    private static string FindRepoRoot()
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

        throw new DirectoryNotFoundException("Xiansi.sln not found");
    }
}
