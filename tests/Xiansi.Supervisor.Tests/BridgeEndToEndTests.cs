using System.Collections.Concurrent;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Common.Pipes;
using Xiansi.Common.Protocol;
using Xiansi.Llm;
using Xiansi.M2.Testing;
using Xiansi.Supervisor.Children;

namespace Xiansi.Supervisor.Tests;

/// <summary>
/// Supervisor 桥接转发、安全模式原因以及全链路随机假 Key 零明文落盘对抗测试：
/// 真实 <see cref="Orchestrator"/> + 真实 <c>Xiansi.Guard.exe</c> + 真实 <c>Xiansi.Core.exe</c> + 进程内直连 Shell 通道，
/// 验证整条链路（控制台请求 → Shell → Supervisor → Core DPAPI 落盘）后扫描全部数据与日志目录零假 Key 明文。
/// </summary>
public sealed class BridgeEndToEndTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "bridge-e2e-" + Guid.NewGuid().ToString("N")[..8]);

    public BridgeEndToEndTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        ForceDelete(_root);
    }

    private static void ForceDelete(string dir)
    {
        if (!Directory.Exists(dir))
        {
            return;
        }

        try
        {
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task Supervisor_forwards_core_requests_without_logging_keys_and_surfaces_safe_mode_reason()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 2, 10, 0, 0, TimeSpan.Zero));
        var fakeLauncher = new FakeLauncher();
        var state = new SupervisorState(Path.Combine(_root, "sup"));
        var logs = new List<string>();
        var opts = new SupervisorOptions
        {
            DataRoot = _root,
            GuardExe = "g",
            CoreExe = "c",
            ShellExe = "s",
            Restart = new Restart.RestartOptions { Base = TimeSpan.FromMilliseconds(10), CrashLimit = 2, CrashWindow = TimeSpan.FromMinutes(10) },
        };

        using var orch = new Orchestrator(opts, fakeLauncher, clock, state, (k, d) =>
        {
            lock (logs)
            {
                logs.Add($"[{k}] {d}");
            }
        });

        await orch.StartAsync();
        await orch.DrainAsync();

        var shell = fakeLauncher.Latest("shell")!;
        var core = fakeLauncher.Latest("core")!;
        var fakeKey = "sk-sup-nolog-" + Guid.NewGuid().ToString("N");

        // 1) Shell 发 core_request（带明文 Key）→ 透传给 Core，日志中绝不出现 Key
        shell.Emit(Wire.Line(Wire.CoreRequest,
            ("id", "cr-1"),
            ("method", "models.set"),
            ("params", new JsonObject
            {
                ["tier"] = "main",
                ["config"] = new JsonObject
                {
                    ["protocol"] = "openai_compatible",
                    ["base_url"] = "https://mock.invalid",
                    ["model"] = "m",
                    ["key"] = new JsonObject { ["action"] = "set", ["value"] = fakeKey },
                    ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                    ["use_system_proxy"] = false,
                },
            })));
        await orch.DrainAsync();
        Assert.Contains(core.Written, l => l.Contains("\"cr-1\"", StringComparison.Ordinal));
        Assert.DoesNotContain(logs, l => l.Contains(fakeKey, StringComparison.Ordinal));

        // 2) Core 回 core_response 与 journal_appended → 透传给 Shell
        core.Emit(Wire.Line(Wire.CoreResponse, ("id", "cr-1"), ("ok", true), ("result", new JsonObject { ["reviewer"] = "off" })));
        core.Emit(Wire.Line(Wire.JournalAppended, ("cycle_id", "C-77")));
        await orch.DrainAsync();
        Assert.Contains(shell.Written, l => l.Contains("\"core_response\"", StringComparison.Ordinal) && l.Contains("\"cr-1\"", StringComparison.Ordinal));
        Assert.Contains(shell.Written, l => l.Contains("\"journal_appended\"", StringComparison.Ordinal) && l.Contains("\"C-77\"", StringComparison.Ordinal));

        // 3) 连续崩溃进入安全模式：status 带 safe_mode_reason；此时发 core_request 立刻回 core_unavailable
        core.Crash(1);
        await orch.DrainAsync();
        clock.Advance(TimeSpan.FromSeconds(1));
        await orch.DrainAsync();
        fakeLauncher.Latest("core")!.Crash(1);
        await orch.DrainAsync();

        Assert.True(orch.SafeMode);
        Assert.False(string.IsNullOrWhiteSpace(state.SafeModeReason));
        var safeStatusLine = shell.Written.Last(l => Wire.TryParse(l) is { } o && Wire.Type(o) == Wire.Status && o["safe_mode"]?.GetValue<bool>() == true);
        var safeStatus = Wire.TryParse(safeStatusLine)!;
        Assert.False(string.IsNullOrWhiteSpace(safeStatus["safe_mode_reason"]?.GetValue<string>()));

        // 安全模式下发 core_request 立即回 core_unavailable
        shell.Emit(Wire.Line(Wire.CoreRequest, ("id", "cr-safe"), ("method", "spend.get"), ("params", new JsonObject())));
        await orch.DrainAsync();
        var unavailLine = shell.Written.Last(l => Wire.TryParse(l) is { } o && Wire.Type(o) == Wire.CoreResponse && o["id"]?.GetValue<string>() == "cr-safe");
        var unavail = Wire.TryParse(unavailLine)!;
        Assert.False(unavail["ok"]!.GetValue<bool>());
        Assert.Equal("core_unavailable", unavail["error"]!["code"]!.GetValue<string>());

        // 4) Shell 崩溃重启后，hello 里仍然带着 safe_mode_reason
        shell.Crash(1);
        await orch.DrainAsync();
        clock.Advance(TimeSpan.FromSeconds(1));
        await orch.DrainAsync();
        var newShell = fakeLauncher.Latest("shell")!;
        var hello = Wire.TryParse(newShell.Written.First(l => Wire.TryParse(l) is { } o && Wire.Type(o) == Wire.Hello))!;
        Assert.True(hello["safe_mode"]!.GetValue<bool>());
        Assert.Equal(state.SafeModeReason, hello["safe_mode_reason"]?.GetValue<string>());
    }

    [Fact]
    public async Task Real_processes_full_chain_fake_key_never_appears_in_any_disk_file_or_log()
    {
        var guardExe = M2Paths.Exe("Xiansi.Guard");
        var guardData = Path.Combine(_root, "guard");
        var guardCfg = Path.Combine(_root, "guardcfg", "guard.json");
        Directory.CreateDirectory(Path.Combine(_root, "guardcfg"));
        Directory.CreateDirectory(Path.Combine(_root, "Desktop"));
        Directory.CreateDirectory(Path.Combine(_root, "Downloads"));
        Directory.CreateDirectory(Path.Combine(_root, "playground"));
        Directory.CreateDirectory(Path.Combine(_root, "forbidden"));
        Directory.CreateDirectory(Path.Combine(_root, "profile"));
        GuardFixture.Run(guardExe, "init-config", "--out", guardCfg, "--data", guardData,
            "--desktop", Path.Combine(_root, "Desktop"),
            "--downloads", Path.Combine(_root, "Downloads"),
            "--playground", Path.Combine(_root, "playground"),
            "--quarantine", Path.Combine(guardData, "quarantine"),
            "--forbidden", Path.Combine(_root, "forbidden"),
            "--profile", Path.Combine(_root, "profile"));

        var supLogPath = Path.Combine(_root, "supervisor", "supervisor.log");
        Directory.CreateDirectory(Path.Combine(_root, "supervisor"));
        var logLock = new object();
        void SupLog(string kind, string detail)
        {
            lock (logLock)
            {
                File.AppendAllText(supLogPath, $"{DateTimeOffset.Now:O} [{kind}] {detail}{Environment.NewLine}");
            }
        }

        using var realLauncher = new RealChildLauncher();
        var shellChild = new InProcessShellChild();
        var hybridLauncher = new HybridLauncher(realLauncher, shellChild);

        var suffix = Guid.NewGuid().ToString("N")[..8];
        var opts = new SupervisorOptions
        {
            DataRoot = _root,
            GuardExe = guardExe,
            CoreExe = M2Paths.Exe("Xiansi.Core"),
            ShellExe = M2Paths.Exe("Xiansi.Shell"),
            GuardConfig = guardCfg,
            PipeSuffix = suffix,
            StartReason = "restart",
            GuardArgs = ["--game-probe", "off", "--event-log", "off"],
            CoreArgs = ["--game-probe", "off", "--test-short-alarm", "2", "--stub-alarm-minutes", "0.5"],
        };

        var state = new SupervisorState(opts.SupervisorData);
        using var orch = new Orchestrator(opts, hybridLauncher, TimeProvider.System, state, SupLog);
        await orch.StartAsync();

        try
        {
            // 等待真实 Guard 与 Core 均就绪（收到 guard_ready 与 core_status）
            var guardReady = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.GuardReady, TimeSpan.FromSeconds(20));
            Assert.NotNull(guardReady);
            var firstStatus = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.CoreStatus, TimeSpan.FromSeconds(20));
            Assert.NotNull(firstStatus);

            // 1) 生成随机假 Key，沿 Shell → Supervisor → 真实 Core.exe 走完整条 models.set 链路
            var fakeKey = "sk-xiansi-e2e-canary-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
            shellChild.SendToSupervisor(Wire.Line(Wire.CoreRequest,
                ("id", "e2e-models-set"),
                ("method", "models.set"),
                ("params", new JsonObject
                {
                    ["tier"] = "main",
                    ["config"] = new JsonObject
                    {
                        ["protocol"] = "openai_compatible",
                        ["base_url"] = "https://mock.e2e.invalid/v1",
                        ["model"] = "canary-model",
                        ["key"] = new JsonObject { ["action"] = "set", ["value"] = fakeKey },
                        ["price"] = new JsonObject { ["input_per_mtok_cny"] = 2m, ["output_per_mtok_cny"] = 6m },
                        ["use_system_proxy"] = false,
                    },
                })));

            var setResp = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.CoreResponse && m["id"]?.GetValue<string>() == "e2e-models-set", TimeSpan.FromSeconds(15));
            Assert.NotNull(setResp);
            Assert.True(setResp!["ok"]!.GetValue<bool>(), setResp.ToJsonString());
            Assert.DoesNotContain(fakeKey, setResp.ToJsonString(), StringComparison.Ordinal);
            Assert.Equal("stored", setResp["result"]!["tiers"]!["main"]!["key_status"]!.GetValue<string>());

            // 2) models.get 绝不回传假 Key
            shellChild.SendToSupervisor(Wire.Line(Wire.CoreRequest, ("id", "e2e-models-get"), ("method", "models.get"), ("params", new JsonObject())));
            var getResp = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.CoreResponse && m["id"]?.GetValue<string>() == "e2e-models-get", TimeSpan.FromSeconds(15));
            Assert.NotNull(getResp);
            Assert.True(getResp!["ok"]!.GetValue<bool>());
            Assert.DoesNotContain(fakeKey, getResp.ToJsonString(), StringComparison.Ordinal);

            // 3) 真实审批管道建票据 + 暂停后发带 ticket_id 的用户指令 → 真实 Core 在暂停状态照常执行
            await using var apClient = await ApprovalPipeClient.ConnectAsync(
                guardReady!["approval_pipe"]!.GetValue<string>(),
                guardReady["guard_pid"]!.GetValue<int>(),
                guardReady["token"]!.GetValue<string>(),
                TimeSpan.FromSeconds(10),
                TestContext.Current.CancellationToken);

            var ticketRes = await apClient.CallAsync("tickets.create", new JsonObject { ["source"] = "console", ["text"] = "清理测试临时文件" }, TestContext.Current.CancellationToken);
            Assert.True(ticketRes["ok"]!.GetValue<bool>());
            var ticketId = ticketRes["ticket_id"]!.GetValue<string>();

            shellChild.SendToSupervisor(Wire.Line(Wire.SetMode, ("mode", "Paused")));
            var pausedStatus = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.CoreStatus && m["mode"]?.GetValue<string>() == "Paused", TimeSpan.FromSeconds(15));
            Assert.NotNull(pausedStatus);

            shellChild.SendToSupervisor(Wire.Line(Wire.UserCommand, ("id", "e2e-cmd-1"), ("text", "暂停中也请处理这条指令"), ("ticket_id", ticketId)));
            var jAppended = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.JournalAppended, TimeSpan.FromSeconds(15));
            Assert.NotNull(jAppended);

            // 查 journal.list 确认指令周期落库
            await Task.Delay(500, TestContext.Current.CancellationToken);
            shellChild.SendToSupervisor(Wire.Line(Wire.CoreRequest, ("id", "e2e-journal"), ("method", "journal.list"), ("params", new JsonObject { ["limit"] = 10 })));
            var jResp = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.CoreResponse && m["id"]?.GetValue<string>() == "e2e-journal", TimeSpan.FromSeconds(15));
            Assert.NotNull(jResp);
            Assert.True(jResp!["ok"]!.GetValue<bool>());
            Assert.Contains(jResp["result"]!["cycles"]!.AsArray(), c => c!["wake_source"]!.GetValue<string>() == "user_command");

            // 4) 优雅关闭全部真实进程，确保所有日志与 SQLite WAL 落盘
            await orch.ShutdownAsync();
            await Task.Delay(500, TestContext.Current.CancellationToken);

            // 验证 Core 的 llm.json 确实用 DPAPI 存住了假 Key，且可解密还原
            var cfgStore = LlmConfigStore.ForCoreDataDir(opts.CoreData);
            var savedCfg = cfgStore.Load();
            Assert.Equal(fakeKey, cfgStore.ResolveApiKey(savedCfg.ResolveTier(ModelTier.Main)!));

            // 验证 core.db 确实收到了 ticket_id
            using (var conn = new SqliteConnection($"Data Source={Path.Combine(opts.CoreData, "core.db")};Mode=ReadOnly;Pooling=False"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM cycles WHERE ticket_id=$t";
                cmd.Parameters.AddWithValue("$t", ticketId);
                Assert.True(Convert.ToInt32(cmd.ExecuteScalar()) >= 1);
            }

            // 5) 对抗扫描：递归扫描测试根目录下的全部文件（UTF-8 与 UTF-16LE），确认 0 处明文假 Key
            var utf8Needle = Encoding.UTF8.GetBytes(fakeKey);
            var utf16Needle = Encoding.Unicode.GetBytes(fakeKey);
            var allFiles = Directory.GetFiles(_root, "*", SearchOption.AllDirectories);
            Assert.NotEmpty(allFiles);
            foreach (var file in allFiles)
            {
                var bytes = await File.ReadAllBytesAsync(file, TestContext.Current.CancellationToken);
                Assert.True(bytes.AsSpan().IndexOf(utf8Needle) < 0, $"Found plaintext UTF-8 fake key in {file}");
                Assert.True(bytes.AsSpan().IndexOf(utf16Needle) < 0, $"Found plaintext UTF-16 fake key in {file}");
            }
        }
        finally
        {
            await orch.ShutdownAsync();
        }
    }

    private sealed class HybridLauncher(IChildLauncher realLauncher, InProcessShellChild shell) : IChildLauncher
    {
        public IChild Start(ChildSpec spec) => spec.Name == "shell" ? shell : realLauncher.Start(spec);
    }

    private sealed class InProcessShellChild : IChild
    {
        private readonly ConcurrentQueue<JsonObject> _inbox = new();

        public string Name => "shell";

        public int Pid => Environment.ProcessId;

        public bool HasExited { get; private set; }

        public event Action<IChild, int?>? Exited;

        public event Action<IChild, string>? OutputLine;

        public void Begin()
        {
        }

        public void WriteLine(string line)
        {
            if (Wire.TryParse(line) is { } msg)
            {
                _inbox.Enqueue(msg);
            }
        }

        public void SendToSupervisor(string line) => OutputLine?.Invoke(this, line);

        public async Task<JsonObject?> WaitMessageAsync(Func<JsonObject, bool> pred, TimeSpan timeout)
        {
            var end = DateTime.UtcNow + timeout;
            var seen = new List<JsonObject>();
            while (DateTime.UtcNow < end)
            {
                while (_inbox.TryDequeue(out var m))
                {
                    if (pred(m))
                    {
                        foreach (var other in seen)
                        {
                            _inbox.Enqueue(other);
                        }

                        return m;
                    }

                    seen.Add(m);
                }

                await Task.Delay(25);
            }

            foreach (var other in seen)
            {
                _inbox.Enqueue(other);
            }

            return null;
        }

        public void Kill()
        {
            if (!HasExited)
            {
                HasExited = true;
                Exited?.Invoke(this, 0);
            }
        }
    }
}
