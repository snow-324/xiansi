using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using Xiansi.Common.Protocol;
using Xiansi.M2.Testing;
using Xiansi.Supervisor.Children;

namespace Xiansi.Supervisor.Tests;

/// <summary>
/// M8-2 Supervisor ↔ Core 真实进程端到端控制线路测试：
/// 经由真实 <see cref="Orchestrator"/> + 真实 <c>Xiansi.Guard.exe</c> + 真实 <c>Xiansi.Core.exe</c>，
/// 验证 <c>memory.list</c>、<c>memory.history</c>、<c>memory.rollback</c>（含参数注入拦截与真实回滚）、
/// <c>games.list</c> 与 <c>games.set</c>（含系统进程拦截与持久化）全链路畅通。
/// </summary>
public sealed class M82ControlAndGamesTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "m82-sup-" + Guid.NewGuid().ToString("N")[..8]);

    public M82ControlAndGamesTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (!Directory.Exists(_root))
        {
            return;
        }

        try
        {
            foreach (var f in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task Supervisor_forwards_m82_memory_and_games_requests_end_to_end()
    {
        var guardExe = M2Paths.Exe("Xiansi.Guard");
        var guardData = Path.Combine(_root, "guard");
        var guardCfg = Path.Combine(_root, "guardcfg", "guard.json");
        Directory.CreateDirectory(Path.Combine(_root, "guardcfg"));
        foreach (var d in new[] { "Desktop", "Downloads", "playground", "forbidden", "profile", "deliverables" })
        {
            Directory.CreateDirectory(Path.Combine(_root, d));
        }

        GuardFixture.Run(guardExe, "init-config", "--out", guardCfg, "--data", guardData,
            "--desktop", Path.Combine(_root, "Desktop"),
            "--downloads", Path.Combine(_root, "Downloads"),
            "--playground", Path.Combine(_root, "playground"),
            "--quarantine", Path.Combine(guardData, "quarantine"),
            "--forbidden", Path.Combine(_root, "forbidden"),
            "--profile", Path.Combine(_root, "profile"));

        using var realLauncher = new RealChildLauncher();
        var shellChild = new LocalInProcessShell();
        var hybrid = new LocalHybridLauncher(realLauncher, shellChild);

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
            CoreArgs = [
                "--game-probe", "off",
                "--test-short-alarm", "60",
                "--stub-alarm-minutes", "60",
                "--playground", Path.Combine(_root, "playground"),
                "--deliverables-root", Path.Combine(_root, "deliverables"),
            ],
        };

        var state = new SupervisorState(opts.SupervisorData);
        using var orch = new Orchestrator(opts, hybrid, TimeProvider.System, state);
        await orch.StartAsync();

        try
        {
            var guardReady = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.GuardReady, TimeSpan.FromSeconds(20));
            Assert.NotNull(guardReady);
            var coreStatus = await shellChild.WaitMessageAsync(m => Wire.Type(m) == Wire.CoreStatus, TimeSpan.FromSeconds(20));
            Assert.NotNull(coreStatus);

            async Task<JsonObject> CallCoreAsync(string id, string method, JsonObject? args = null)
            {
                shellChild.Emit(Wire.Line(Wire.CoreRequest, ("id", id), ("method", method), ("params", args ?? new JsonObject())));
                var resp = await shellChild.WaitMessageAsync(
                    m => Wire.Type(m) == Wire.CoreResponse && m["id"]?.GetValue<string>() == id,
                    TimeSpan.FromSeconds(15));
                Assert.NotNull(resp);
                return resp!;
            }

            // 1) memory.list
            var listResp = await CallCoreAsync("m82-1", "memory.list", new JsonObject { ["layer"] = "core" });
            Assert.True(listResp["ok"]!.GetValue<bool>());
            Assert.Equal(1, listResp["result"]!["total"]!.GetValue<int>());

            // 2) memory.history
            var histResp = await CallCoreAsync("m82-2", "memory.history", new JsonObject { ["limit"] = 10 });
            Assert.True(histResp["ok"]!.GetValue<bool>());
            var headCommit = histResp["result"]!["current_commit"]!.GetValue<string>();
            Assert.False(string.IsNullOrWhiteSpace(headCommit));

            // 3) memory.rollback 对抗：非法参数注入必须被拒绝
            var badRb = await CallCoreAsync("m82-3", "memory.rollback", new JsonObject { ["commit"] = "--upload-pack=calc" });
            Assert.False(badRb["ok"]!.GetValue<bool>());
            Assert.Equal("invalid_params", badRb["error"]!["code"]!.GetValue<string>());

            // 4) memory.rollback 正常回滚并生成新提交保留历史
            var okRb = await CallCoreAsync("m82-4", "memory.rollback", new JsonObject
            {
                ["commit"] = headCommit[..7],
                ["reason"] = "e2e verify",
            });
            Assert.True(okRb["ok"]!.GetValue<bool>());
            Assert.Equal(headCommit, okRb["result"]!["rolled_back_to"]!.GetValue<string>());
            Assert.NotEqual(headCommit, okRb["result"]!["new_commit"]!.GetValue<string>());

            // 5) games.set 对抗：拒绝系统进程
            var badGames = await CallCoreAsync("m82-5", "games.set", new JsonObject
            {
                ["custom_processes"] = new JsonArray("explorer.exe"),
            });
            Assert.False(badGames["ok"]!.GetValue<bool>());
            Assert.Equal("invalid_params", badGames["error"]!["code"]!.GetValue<string>());

            // 6) games.set 合法设置 + 去重 + games.list 回读
            var okGames = await CallCoreAsync("m82-6", "games.set", new JsonObject
            {
                ["custom_processes"] = new JsonArray("HollowKnight.exe", "hollowknight.exe", "Hades.exe"),
            });
            Assert.True(okGames["ok"]!.GetValue<bool>());
            var setList = okGames["result"]!["custom_processes"]!.AsArray().Select(n => n!.GetValue<string>()).ToList();
            Assert.Equal(["HollowKnight.exe", "Hades.exe"], setList);

            var readGames = await CallCoreAsync("m82-7", "games.list");
            Assert.True(readGames["ok"]!.GetValue<bool>());
            Assert.Equal(setList, readGames["result"]!["custom_processes"]!.AsArray().Select(n => n!.GetValue<string>()).ToList());
        }
        finally
        {
            await orch.ShutdownAsync();
        }
    }

    private sealed class LocalHybridLauncher : IChildLauncher
    {
        private readonly IChildLauncher _real;
        private readonly LocalInProcessShell _shell;

        public LocalHybridLauncher(IChildLauncher real, LocalInProcessShell shell)
        {
            _real = real;
            _shell = shell;
        }

        public IChild Start(ChildSpec spec) => spec.Name == "shell" ? _shell : _real.Start(spec);
    }

    private sealed class LocalInProcessShell : IChild
    {
        private readonly ConcurrentQueue<JsonObject> _inbox = new();
        private readonly SemaphoreSlim _signal = new(0);

        public string Name => "shell";
        public int Pid => Environment.ProcessId;
        public bool HasExited { get; private set; }
        public event Action<IChild, string>? OutputLine;
        public event Action<IChild, int?>? Exited;

        public void Begin()
        {
        }

        public void WriteLine(string line)
        {
            if (Wire.TryParse(line) is { } obj)
            {
                _inbox.Enqueue(obj);
                _signal.Release();
            }
        }

        public void Emit(string line) => OutputLine?.Invoke(this, line);

        public async Task<JsonObject?> WaitMessageAsync(Func<JsonObject, bool> predicate, TimeSpan timeout)
        {
            var deadline = DateTime.UtcNow + timeout;
            while (DateTime.UtcNow < deadline)
            {
                while (_inbox.TryDequeue(out var msg))
                {
                    if (predicate(msg))
                    {
                        return msg;
                    }
                }

                var left = deadline - DateTime.UtcNow;
                if (left <= TimeSpan.Zero)
                {
                    break;
                }

                await _signal.WaitAsync(left);
            }

            return null;
        }

        public void CloseInput()
        {
        }

        public void Kill()
        {
            if (!HasExited)
            {
                HasExited = true;
                Exited?.Invoke(this, 0);
            }
        }

        public void Dispose() => _signal.Dispose();
    }
}
