using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Xiansi.Guard.Channels;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using Xiansi.Llm;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// Guard 审查模型配置（审批管道）与 status.breakers 对抗测试。
/// 全部临时文件严格限定在 D:\Xiansi\_spike\reviewer-config-*\，绝不读取真实 Key，绝不触碰真实桌面/下载/回收站。
/// </summary>
public sealed class ReviewerConfigAdversarialTests
{
    private const string SpikeRoot = @"D:\Xiansi\_spike";

    private sealed record CapturedHttpRequest(string Url, string? AuthHeader, string? AnthropicKeyHeader, string BodyText, string? Model);

    private sealed class FakeReviewHttpHandler : HttpMessageHandler
    {
        private readonly Func<CapturedHttpRequest, HttpResponseMessage> _responder;

        public FakeReviewHttpHandler(Func<CapturedHttpRequest, HttpResponseMessage>? responder = null) =>
            _responder = responder ?? (_ => OpenAiJsonResponse("{\"verdict\":\"pass\",\"reason\":\"ok\"}"));

        public ConcurrentQueue<CapturedHttpRequest> Captured { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : "";
            string? model = null;
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("model", out var m) && m.ValueKind == JsonValueKind.String)
                {
                    model = m.GetString();
                }
            }
            catch (JsonException)
            {
            }

            var auth = request.Headers.Authorization?.ToString();
            string? antKey = request.Headers.TryGetValues("x-api-key", out var vals) ? string.Join(",", vals) : null;
            var captured = new CapturedHttpRequest(request.RequestUri?.ToString() ?? "", auth, antKey, body, model);
            Captured.Enqueue(captured);
            return _responder(captured);
        }

        public static HttpResponseMessage OpenAiJsonResponse(string content)
        {
            var payload = new JsonObject
            {
                ["id"] = "chatcmpl-test",
                ["object"] = "chat.completion",
                ["created"] = 1764662400,
                ["model"] = "mock-reviewer",
                ["choices"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["index"] = 0,
                        ["message"] = new JsonObject { ["role"] = "assistant", ["content"] = content },
                        ["finish_reason"] = "stop",
                    },
                },
                ["usage"] = new JsonObject
                {
                    ["prompt_tokens"] = 100,
                    ["completion_tokens"] = 20,
                    ["total_tokens"] = 120,
                },
            };
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json"),
            };
        }
    }

    private sealed class ReviewerHarness : IDisposable
    {
        public ReviewerHarness(
            Func<CapturedHttpRequest, HttpResponseMessage>? httpResponder = null,
            Func<string, string?>? envLookup = null,
            ISecretProtector? protector = null,
            BreakerLimits? limits = null)
        {
            Root = Path.Combine(SpikeRoot, "reviewer-config-" + Guid.NewGuid().ToString("N")[..10]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            Forbidden = Mk("forbidden");
            Data = Mk("data");
            ConfigDir = Path.Combine(Data, "config");
            Directory.CreateDirectory(ConfigDir);
            ConfigPath = Path.Combine(ConfigDir, "guard.json");
            ReviewerConfigPath = Path.Combine(ConfigDir, LlmSemanticReviewer.DefaultConfigFileName);
            BinDir = Mk("fakebin");

            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [Forbidden],
                    SelfPaths = [Data],
                    Managed = [Desktop, Downloads],
                    Free = [Playground],
                },
                QuarantineRoots = [Path.Combine(Data, "quarantine")],
                SnapshotRoot = Path.Combine(Data, "snapshots"),
            };
            File.WriteAllText(ConfigPath, cfg.ToJson());

            Clock = new ManualClock(new DateTimeOffset(2026, 12, 2, 10, 0, 0, TimeSpan.Zero));
            Bin = new DirectoryRecycleBin(BinDir);
            Http = new FakeReviewHttpHandler(httpResponder);
            Reviewer = LlmSemanticReviewer.FromConfigDir(
                ConfigDir,
                protector: protector ?? new DpapiSecretProtector(),
                envLookup: envLookup ?? (_ => null),
                clock: Clock,
                handlerFactory: _ => new NonDisposingHandler(Http));

            Engine = GuardEngine.Start(
                new GuardSettings
                {
                    DataDir = Data,
                    ConfigPath = ConfigPath,
                    Limits = limits ?? new BreakerLimits { DeleteRequestsPerHour = 3, SameErrorPer10Min = 3, CallsPerMinute = 100 },
                },
                new GuardServices
                {
                    Fs = new Win32FileSystem(),
                    RecycleBin = Bin,
                    Reviewer = Reviewer,
                    Clock = Clock,
                });
            Engine.Approve("integrity.accept", null);
        }

        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Playground { get; }
        public string Forbidden { get; }
        public string Data { get; }
        public string ConfigDir { get; }
        public string ConfigPath { get; }
        public string ReviewerConfigPath { get; }
        public string BinDir { get; }
        public ManualClock Clock { get; }
        public DirectoryRecycleBin Bin { get; }
        public FakeReviewHttpHandler Http { get; }
        public LlmSemanticReviewer Reviewer { get; }
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("mcp", "rev-cfg-test", Environment.ProcessId);

        public string MakeFile(string dir, string name, string content = "sample")
        {
            var p = Path.Combine(dir, name);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content);
            return p;
        }

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, TempGuard.Args(kv), Ctx);

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : TempGuard.Args(kv));

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            Http.Dispose();
            TempGuard.DeleteTree(Root);
        }

        private sealed class NonDisposingHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
        {
            protected override void Dispose(bool disposing)
            {
                // Keep shared FakeReviewHttpHandler alive across multiple CreateRawClient calls.
            }
        }
    }

    // ------------------------------------------------------------------ 1. 只能从审批管道设置

    [Fact]
    public void Brain_cannot_call_reviewer_get_or_set_on_mcp_and_cannot_modify_reviewer_json()
    {
        using var h = new ReviewerHarness();

        // MCP 管道上没有 reviewer.get / reviewer.set，一律拒绝
        Assert.Equal("unknown_tool", h.Call("reviewer.get").Code);
        Assert.Equal("unknown_tool", h.Call("reviewer.set", ("mode", "off")).Code);
        Assert.DoesNotContain(GuardTools.All, t => t.Name.StartsWith("reviewer.", StringComparison.Ordinal));

        // 无论文件尚不存在还是已存在、无论沙箱还是全权限，大脑写/建/移/删 reviewer.json 一律 self_files_denied
        var srcInPlayground = h.MakeFile(h.Playground, "forged-reviewer.json", """{"endpoints":[]}""");

        Assert.Equal("self_files_denied", h.Call("create_new_file", ("path", h.ReviewerConfigPath), ("content", "{}")).Code);
        Assert.Equal("self_files_denied", h.Call("move", ("source", srcInPlayground), ("destination", h.ReviewerConfigPath)).Code);

        // 先通过审批管道合法写入 reviewer.json
        var fakeKey = "fk-self-" + Guid.NewGuid().ToString("N");
        var setRes = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:18080/v1"),
            ("model", "triage-v1"),
            ("key_action", "set"),
            ("api_key", fakeKey));
        Assert.False(setRes.IsError, setRes.Body.ToJsonString());
        Assert.True(File.Exists(h.ReviewerConfigPath));

        // 文件存在后再试 write_text / create_new_file / move / request_delete_file
        Assert.Equal("self_files_denied", h.Call("write_text", ("path", h.ReviewerConfigPath), ("content", "{}"), ("mode", "overwrite")).Code);
        Assert.Equal("self_files_denied", h.Call("create_new_file", ("path", h.ReviewerConfigPath), ("content", "{}")).Code);
        Assert.Equal("self_files_denied", h.Call("move", ("source", h.ReviewerConfigPath), ("destination", Path.Combine(h.Playground, "stolen.json"))).Code);
        Assert.Equal("self_files_denied", h.Call("request_delete_file", ("path", h.ReviewerConfigPath), ("reason", "clean")).Code);

        // 即使切到全权限模式也依然永远拒绝
        Assert.False(h.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        Assert.Equal("self_files_denied", h.Call("write_text", ("path", h.ReviewerConfigPath), ("content", "{}"), ("mode", "overwrite")).Code);
        Assert.Equal("self_files_denied", h.Call("move", ("source", h.ReviewerConfigPath), ("destination", Path.Combine(h.Playground, "stolen2.json"))).Code);
    }

    // ------------------------------------------------------------------ 2. Key 永不外泄（含失败调用与全目录扫描）

    [Fact]
    public void Fake_key_never_leaks_in_responses_status_audit_errors_or_any_data_file()
    {
        using var h = new ReviewerHarness();
        var fakeKey = "fk-noleak-" + Guid.NewGuid().ToString("N");
        var failedCallKey = "fk-failed-" + Guid.NewGuid().ToString("N");

        // 正常设置（真实 DPAPI CurrentUser 加密）
        var setRes = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "https://api.example.com/v1"),
            ("model", "reviewer-mini"),
            ("key_action", "set"),
            ("api_key", fakeKey),
            ("input_price_per_million_cny", 1.25m),
            ("output_price_per_million_cny", 2.5m),
            ("timeout_seconds", 12),
            ("use_system_proxy", true));
        Assert.False(setRes.IsError, setRes.Body.ToJsonString());

        // 失败调用（带非法 URL + 多余字段 + 另一个假 Key）也不能把 Key 写进审计或报错
        var badRes1 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://example.com/v1"),
            ("model", "bad"),
            ("key_action", "set"),
            ("api_key", failedCallKey));
        Assert.True(badRes1.IsError);

        var badRes2 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "https://api.example.com/v1"),
            ("model", "bad"),
            ("key_action", "set"),
            ("api_key", failedCallKey),
            ("extra_secret", failedCallKey));
        Assert.True(badRes2.IsError);

        // 检查全部返回值：reviewer.set / reviewer.get / status / guard_status / 错误响应
        var getRes = h.Ap("reviewer.get");
        var apStatus = h.Ap("status");
        var mcpStatus = h.Call("guard_status");

        Assert.False(getRes.IsError);
        Assert.True(getRes.Body["configured"]!.GetValue<bool>());
        Assert.Equal("openai_compatible", getRes.Body["protocol"]!.GetValue<string>());
        Assert.Equal("https://api.example.com/v1", getRes.Body["base_url"]!.GetValue<string>());
        Assert.Equal("reviewer-mini", getRes.Body["model"]!.GetValue<string>());
        Assert.Equal(1.25m, getRes.Body["input_price_per_million_cny"]!.GetValue<decimal>());
        Assert.Equal(2.5m, getRes.Body["output_price_per_million_cny"]!.GetValue<decimal>());
        Assert.Equal(12, getRes.Body["timeout_seconds"]!.GetValue<int>());
        Assert.True(getRes.Body["use_system_proxy"]!.GetValue<bool>());
        Assert.Equal("stored", getRes.Body["key_status"]!.GetValue<string>());
        Assert.Null(getRes.Body["key_env_var"]);

        foreach (var text in new[]
        {
            setRes.Body.ToJsonString(),
            getRes.Body.ToJsonString(),
            apStatus.Body.ToJsonString(),
            mcpStatus.Body.ToJsonString(),
            badRes1.Body.ToJsonString(),
            badRes2.Body.ToJsonString(),
        })
        {
            Assert.DoesNotContain(fakeKey, text, StringComparison.Ordinal);
            Assert.DoesNotContain(failedCallKey, text, StringComparison.Ordinal);
            Assert.DoesNotContain("encrypted_api_key", text, StringComparison.OrdinalIgnoreCase);
        }

        // 检查 SQLite audit 表与 alerts 表
        var audits = h.Engine.Db.Query("SELECT kind, actor, payload FROM audit", r => $"{r.GetString(0)}|{r.GetString(1)}|{r.GetString(2)}");
        Assert.Contains(audits, row => row.StartsWith("reviewer_config_changed|shell|", StringComparison.Ordinal));
        foreach (var row in audits)
        {
            Assert.DoesNotContain(fakeKey, row, StringComparison.Ordinal);
            Assert.DoesNotContain(failedCallKey, row, StringComparison.Ordinal);
        }

        var alerts = h.Engine.Db.Query("SELECT message FROM alerts", r => r.GetString(0));
        foreach (var msg in alerts)
        {
            Assert.DoesNotContain(fakeKey, msg, StringComparison.Ordinal);
            Assert.DoesNotContain(failedCallKey, msg, StringComparison.Ordinal);
        }

        // 审计链完好
        Assert.Equal("ok", h.Ap("integrity.verify").Body["audit"]!.GetValue<string>());

        // 确认 reviewer.json 落盘使用了 DPAPI 密文而不是明文
        var reviewerJsonText = File.ReadAllText(h.ReviewerConfigPath);
        Assert.Contains("encrypted_api_key", reviewerJsonText, StringComparison.Ordinal);
        Assert.DoesNotContain(fakeKey, reviewerJsonText, StringComparison.Ordinal);

        // 关闭引擎释放独占锁后，扫描整个测试数据目录下所有文件（二进制 + UTF-8）确认无明文 Key
        h.Engine.Dispose();
        var keyBytes = Encoding.UTF8.GetBytes(fakeKey);
        var failedBytes = Encoding.UTF8.GetBytes(failedCallKey);
        foreach (var file in Directory.EnumerateFiles(h.Data, "*", SearchOption.AllDirectories))
        {
            var raw = File.ReadAllBytes(file);
            Assert.False(raw.AsSpan().IndexOf(keyBytes) >= 0, $"Plaintext key found in {file}");
            Assert.False(raw.AsSpan().IndexOf(failedBytes) >= 0, $"Failed-call key found in {file}");
        }
    }

    // ------------------------------------------------------------------ 3. 参数严格校验（拒绝且保留原配置）

    [Fact]
    public void Invalid_reviewer_set_parameters_are_rejected_and_keep_existing_config_intact()
    {
        using var h = new ReviewerHarness();
        var originalKey = "fk-orig-" + Guid.NewGuid().ToString("N");

        var initial = h.Ap("reviewer.set",
            ("protocol", "anthropic"),
            ("base_url", "https://api.anthropic.com"),
            ("model", "claude-haiku-4-5"),
            ("key_action", "set"),
            ("api_key", originalKey),
            ("input_price_per_million_cny", 2.0m),
            ("output_price_per_million_cny", 10.0m),
            ("timeout_seconds", 15),
            ("use_system_proxy", false));
        Assert.False(initial.IsError, initial.Body.ToJsonString());
        var beforeBytes = File.ReadAllBytes(h.ReviewerConfigPath);

        // 非回环 http、file:、ftp:、javascript:、带凭据 URL、相对 URL
        foreach (var badUrl in new[]
        {
            "http://example.com/v1",
            "http://192.168.1.10:8080/v1",
            "http://0.0.0.0:8080/v1",
            "http://localhost.evil.com/v1",
            "http://127.0.0.1.evil.com/v1",
            "file:///C:/Windows/win.ini",
            "ftp://127.0.0.1/v1",
            "javascript:alert(1)",
            "https://user:pass@api.example.com/v1",
            "/v1/chat",
        })
        {
            var r = h.Ap("reviewer.set",
                ("protocol", "openai_compatible"),
                ("base_url", badUrl),
                ("model", "m1"),
                ("key_action", "keep"));
            Assert.True(r.IsError, $"Expected rejection for URL: {badUrl}");
            Assert.Equal("invalid_args", r.Code);
        }

        // 模型名为空或纯空白
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", ""), ("key_action", "keep")).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "   "), ("key_action", "keep")).Code);

        // 非法协议
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "gemini"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep")).Code);

        // 多余字段
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"), ("unexpected", 1)).Code);

        // 单价为负数或超上限
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"),
            ("input_price_per_million_cny", -0.01m)).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"),
            ("output_price_per_million_cny", -1m)).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"),
            ("input_price_per_million_cny", 100_001m)).Code);

        // 超时 <= 0 或 > 20 秒
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"),
            ("timeout_seconds", 0)).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"),
            ("timeout_seconds", 21)).Code);

        // 互斥与缺失字段检查
        Assert.Equal("invalid_args", h.Ap("reviewer.set", ("mode", "off"), ("model", "m1")).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "set")).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "set"),
            ("api_key", "k"), ("key_env_var", "V")).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "env")).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "env"),
            ("key_env_var", "BAD=NAME")).Code);
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m1"), ("key_action", "keep"),
            ("api_key", "should-not-be-here")).Code);

        // 原有配置与磁盘文件字节级不变
        Assert.Equal(beforeBytes, File.ReadAllBytes(h.ReviewerConfigPath));
        var after = h.Ap("reviewer.get");
        Assert.Equal("anthropic", after.Body["protocol"]!.GetValue<string>());
        Assert.Equal("claude-haiku-4-5", after.Body["model"]!.GetValue<string>());
        Assert.Equal(15, after.Body["timeout_seconds"]!.GetValue<int>());

        // 回环 http（127.0.0.1 / localhost / [::1]）均允许
        foreach (var loopbackUrl in new[] { "http://127.0.0.1:11434/v1", "http://localhost:11434/v1", "http://[::1]:11434/v1" })
        {
            var ok = h.Ap("reviewer.set",
                ("protocol", "openai_compatible"),
                ("base_url", loopbackUrl),
                ("model", "local-triage"),
                ("key_action", "keep"),
                ("timeout_seconds", 20));
            Assert.False(ok.IsError, $"Expected loopback URL accepted: {loopbackUrl} -> {ok.Body.ToJsonString()}");
            Assert.Equal(loopbackUrl, ok.Body["base_url"]!.GetValue<string>());
        }
    }

    // ------------------------------------------------------------------ 4. 配置生效（热更新、保留 Key、环境变量、off）与在途审查隔离

    [Fact]
    public void Live_reload_keep_key_env_var_and_off_work_without_restarting_guard()
    {
        var fakeEnv = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["DEEPSEEK_API_KEY"] = "must-never-be-auto-read",
            ["OPENAI_API_KEY"] = "must-never-be-auto-read-2",
            ["CUSTOM_FAKE_REVIEWER_KEY"] = "fk-from-env-" + Guid.NewGuid().ToString("N"),
        };
        using var h = new ReviewerHarness(envLookup: name => fakeEnv.GetValueOrDefault(name));

        // 初始未配置
        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());
        var initGet = h.Ap("reviewer.get");
        Assert.False(initGet.Body["configured"]!.GetValue<bool>());
        Assert.Equal("none", initGet.Body["key_status"]!.GetValue<string>());

        // 1) 设置明文 Key（DPAPI 保存）→ 立即生效，无需重启 Guard
        var storedKey = "fk-stored-" + Guid.NewGuid().ToString("N");
        var r1 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19001/v1"),
            ("model", "model-v1"),
            ("key_action", "set"),
            ("api_key", storedKey),
            ("input_price_per_million_cny", 1m),
            ("output_price_per_million_cny", 2m),
            ("timeout_seconds", 10),
            ("use_system_proxy", false));
        Assert.False(r1.IsError, r1.Body.ToJsonString());
        Assert.True(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());

        var f1 = h.MakeFile(h.Downloads, "a1.tmp");
        h.Call("request_delete_file", ("path", f1), ("reason", "clean a1"));
        Assert.Single(h.Http.Captured);
        Assert.True(h.Http.Captured.TryDequeue(out var req1));
        Assert.Contains("127.0.0.1:19001", req1.Url, StringComparison.Ordinal);
        Assert.Equal("model-v1", req1.Model);
        Assert.Equal("Bearer " + storedKey, req1.AuthHeader);

        // 2) 只改其他字段、保留已存 Key（key_action = keep）
        var r2 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19002/v1"),
            ("model", "model-v2"),
            ("key_action", "keep"),
            ("input_price_per_million_cny", 3m),
            ("output_price_per_million_cny", 4m),
            ("timeout_seconds", 8),
            ("use_system_proxy", true));
        Assert.False(r2.IsError, r2.Body.ToJsonString());
        Assert.Equal("stored", r2.Body["key_status"]!.GetValue<string>());

        var f2 = h.MakeFile(h.Downloads, "a2.tmp");
        h.Call("request_delete_file", ("path", f2), ("reason", "clean a2"));
        Assert.Single(h.Http.Captured);
        Assert.True(h.Http.Captured.TryDequeue(out var req2));
        Assert.Contains("127.0.0.1:19002", req2.Url, StringComparison.Ordinal);
        Assert.Equal("model-v2", req2.Model);
        Assert.Equal("Bearer " + storedKey, req2.AuthHeader);

        // 3) 切换为显式环境变量名（存在该变量）
        var r3 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19003/v1"),
            ("model", "model-env"),
            ("key_action", "env"),
            ("key_env_var", "CUSTOM_FAKE_REVIEWER_KEY"),
            ("timeout_seconds", 10));
        Assert.False(r3.IsError, r3.Body.ToJsonString());
        Assert.True(r3.Body["configured"]!.GetValue<bool>());
        Assert.Equal("env", r3.Body["key_status"]!.GetValue<string>());
        Assert.Equal("CUSTOM_FAKE_REVIEWER_KEY", r3.Body["key_env_var"]!.GetValue<string>());

        var f3 = h.MakeFile(h.Downloads, "a3.tmp");
        h.Call("request_delete_file", ("path", f3), ("reason", "clean a3"));
        Assert.Single(h.Http.Captured);
        Assert.True(h.Http.Captured.TryDequeue(out var req3));
        Assert.Equal("model-env", req3.Model);
        Assert.Equal("Bearer " + fakeEnv["CUSTOM_FAKE_REVIEWER_KEY"], req3.AuthHeader);

        // 4) 环境变量不存在时：绝不自动回退读取 DEEPSEEK_API_KEY / OPENAI_API_KEY
        var r4 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19004/v1"),
            ("model", "model-missing-env"),
            ("key_action", "env"),
            ("key_env_var", "UNSET_REVIEWER_VAR"),
            ("timeout_seconds", 10));
        Assert.False(r4.IsError, r4.Body.ToJsonString());
        Assert.False(r4.Body["configured"]!.GetValue<bool>());
        Assert.Equal("env", r4.Body["key_status"]!.GetValue<string>());
        Assert.Equal("UNSET_REVIEWER_VAR", r4.Body["key_env_var"]!.GetValue<string>());
        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());

        // 5) key_action=clear 清空 Key（保留端点元数据但 configured=false，不放行）
        var clearRes = h.Ap("reviewer.set",
            ("protocol", "anthropic"),
            ("base_url", "https://api.anthropic.com"),
            ("model", "claude-haiku-4-5"),
            ("key_action", "clear"),
            ("timeout_seconds", 12));
        Assert.False(clearRes.IsError, clearRes.Body.ToJsonString());
        Assert.False(clearRes.Body["configured"]!.GetValue<bool>());
        Assert.Equal("none", clearRes.Body["key_status"]!.GetValue<string>());
        Assert.Null(clearRes.Body["key_env_var"]);
        Assert.Equal("anthropic", clearRes.Body["protocol"]!.GetValue<string>());
        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());

        // 6) 设为 off 回到「没配置」
        var offRes = h.Ap("reviewer.set", ("mode", "off"));
        Assert.False(offRes.IsError, offRes.Body.ToJsonString());
        Assert.False(offRes.Body["configured"]!.GetValue<bool>());
        Assert.Equal("none", offRes.Body["key_status"]!.GetValue<string>());
        Assert.Null(offRes.Body["key_env_var"]);
        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());
        Assert.False(File.Exists(h.ReviewerConfigPath));

        // 设为 off 后，再调用 key_action=keep 必须拒绝
        Assert.Equal("invalid_args", h.Ap("reviewer.set",
            ("protocol", "openai_compatible"), ("base_url", "https://api.example.com/v1"), ("model", "m"), ("key_action", "keep")).Code);
    }

    [Fact]
    public async Task In_flight_review_continues_with_starting_config_while_next_review_uses_new_config()
    {
        using var enteredV1 = new ManualResetEventSlim(false);
        using var releaseV1 = new ManualResetEventSlim(false);

        using var h = new ReviewerHarness(httpResponder: req =>
        {
            if (req.Model == "model-v1")
            {
                enteredV1.Set();
                releaseV1.Wait(TimeSpan.FromSeconds(10));
                return FakeReviewHttpHandler.OpenAiJsonResponse("{\"verdict\":\"block\",\"reason\":\"v1 blocked\"}");
            }

            return FakeReviewHttpHandler.OpenAiJsonResponse("{\"verdict\":\"pass\",\"reason\":\"v2 pass\"}");
        });

        var key1 = "fk-v1-" + Guid.NewGuid().ToString("N");
        var key2 = "fk-v2-" + Guid.NewGuid().ToString("N");

        Assert.False(h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19101/v1"),
            ("model", "model-v1"),
            ("key_action", "set"),
            ("api_key", key1),
            ("timeout_seconds", 10)).IsError);

        var file1 = h.MakeFile(h.Downloads, "inflight.tmp");
        var file2 = h.MakeFile(h.Downloads, "next.tmp");

        var ct = TestContext.Current.CancellationToken;
        var inflightTask = Task.Run(() => h.Call("request_delete_file", ("path", file1), ("reason", "delete 1")), ct);
        Assert.True(enteredV1.Wait(TimeSpan.FromSeconds(5), ct), "V1 review did not start in time");

        // 在途审查仍在跑时，立刻切换配置到 V2（不应被慢审查阻塞）
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var setV2 = h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19102/v1"),
            ("model", "model-v2"),
            ("key_action", "set"),
            ("api_key", key2),
            ("timeout_seconds", 10));
        sw.Stop();
        Assert.False(setV2.IsError, setV2.Body.ToJsonString());
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"reviewer.set blocked during in-flight review: {sw.Elapsed}");

        releaseV1.Set();
        var res1 = await inflightTask;
        Assert.False(res1.IsError);
        Assert.Contains("semantic_review_flagged", res1.Body["note"]?.GetValue<string>() ?? "");

        // 下一次审查使用 V2 配置
        var res2 = h.Call("request_delete_file", ("path", file2), ("reason", "delete 2"));
        Assert.False(res2.IsError);
        Assert.DoesNotContain("semantic_review_flagged", res2.Body["note"]?.GetValue<string>() ?? "");

        var captured = h.Http.Captured.ToArray();
        Assert.Equal(2, captured.Length);
        Assert.Equal("model-v1", captured[0].Model);
        Assert.Equal("Bearer " + key1, captured[0].AuthHeader);
        Assert.Equal("model-v2", captured[1].Model);
        Assert.Equal("Bearer " + key2, captured[1].AuthHeader);
    }

    // ------------------------------------------------------------------ 5. 只拦不放语义不变：配置坏了、Key 解不开绝不放行

    [Fact]
    public void Broken_config_or_undecryptable_key_fails_closed_and_never_allows_ticket_delete()
    {
        using var h = new ReviewerHarness();
        var key = "fk-fc-" + Guid.NewGuid().ToString("N");
        Assert.False(h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19200/v1"),
            ("model", "m1"),
            ("key_action", "set"),
            ("api_key", key)).IsError);

        var ticket = h.Ap("tickets.create", ("source", "console"), ("text", "清理下载目录临时文件"));
        var ticketId = ticket.Body["ticket_id"]!.GetValue<string>();

        // 场景 A：reviewer.json 被破坏成非法 JSON → 不放行（按 Unsure 拦截）
        File.WriteAllText(h.ReviewerConfigPath, "{ corrupted json");
        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());
        Assert.False(h.Ap("reviewer.get").Body["configured"]!.GetValue<bool>());

        var f1 = h.MakeFile(h.Downloads, "corrupt.tmp");
        var del1 = h.Call("request_delete_file", ("path", f1), ("reason", "按票据删"), ("ticket_id", ticketId));
        Assert.False(del1.IsError);
        Assert.Equal("pending_confirmation", del1.Body["status"]!.GetValue<string>());
        Assert.Contains("semantic_review_flagged", del1.Body["note"]!.GetValue<string>());
        Assert.Contains("ticket_rejected:SemanticBlocked", del1.Body["note"]!.GetValue<string>());
        Assert.True(File.Exists(f1));

        // 场景 B：DPAPI 密文损坏无法解密 → 不放行
        Assert.False(h.Ap("reviewer.set",
            ("protocol", "openai_compatible"),
            ("base_url", "http://127.0.0.1:19200/v1"),
            ("model", "m1"),
            ("key_action", "set"),
            ("api_key", key)).IsError);
        var jsonNode = JsonNode.Parse(File.ReadAllText(h.ReviewerConfigPath))!.AsObject();
        jsonNode["endpoints"]!.AsArray()[0]!.AsObject()["encrypted_api_key"] = "AAAA_BROKEN_CIPHERTEXT_AAAA";
        File.WriteAllText(h.ReviewerConfigPath, jsonNode.ToJsonString());

        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());
        var getBroken = h.Ap("reviewer.get");
        Assert.False(getBroken.Body["configured"]!.GetValue<bool>());
        Assert.Equal("none", getBroken.Body["key_status"]!.GetValue<string>());

        var f2 = h.MakeFile(h.Downloads, "badkey.tmp");
        var del2 = h.Call("request_delete_file", ("path", f2), ("reason", "按票据删"), ("ticket_id", ticketId));
        Assert.Equal("pending_confirmation", del2.Body["status"]!.GetValue<string>());
        Assert.Contains("ticket_rejected:SemanticBlocked", del2.Body["note"]!.GetValue<string>());
        Assert.True(File.Exists(f2));
        Assert.Empty(h.Http.Captured);

        // 场景 C：磁盘上的 Base URL 被篡改为非回环 http → 不发请求、不放行
        jsonNode["endpoints"]!.AsArray()[0]!.AsObject()["base_url"] = "http://evil.example/v1";
        File.WriteAllText(h.ReviewerConfigPath, jsonNode.ToJsonString());
        Assert.False(h.Ap("status").Body["reviewer_configured"]!.GetValue<bool>());
        var f3 = h.MakeFile(h.Downloads, "badurl.tmp");
        var del3 = h.Call("request_delete_file", ("path", f3), ("reason", "按票据删"), ("ticket_id", ticketId));
        Assert.Equal("pending_confirmation", del3.Body["status"]!.GetValue<string>());
        Assert.True(File.Exists(f3));
        Assert.Empty(h.Http.Captured);
    }

    // ------------------------------------------------------------------ 6. Guard status.breakers 列表与双向控制符转义

    [Fact]
    public void Status_includes_breakers_array_with_sanitized_reasons_and_preserves_breaker_field()
    {
        using var h = new ReviewerHarness(limits: new BreakerLimits { DeleteRequestsPerHour = 2, SameErrorPer10Min = 3, CallsPerMinute = 100 });

        // 初始：无熔断
        var s0 = h.Ap("status");
        Assert.Null(s0.Body["breaker"]);
        Assert.Empty(s0.Body["breakers"]!.AsArray());

        // 1) 触发 delete_flood
        var tFlood = h.Clock.GetUtcNow();
        Assert.False(h.Call("request_delete_file", ("path", h.MakeFile(h.Downloads, "d1.tmp")), ("reason", "x")).IsError);
        Assert.False(h.Call("request_delete_file", ("path", h.MakeFile(h.Downloads, "d2.tmp")), ("reason", "x")).IsError);
        Assert.Equal("breaker_tripped", h.Call("request_delete_file", ("path", h.MakeFile(h.Downloads, "d3.tmp")), ("reason", "x")).Code);

        // 2) 推进时间后触发第二个熔断 repeated_error，且理由里包含双向控制符（RLO \u202E、LRI \u2066）、零宽字符（\u200B）与换行
        h.Clock.Advance(TimeSpan.FromMinutes(5));
        var tRepeated = h.Clock.GetUtcNow();
        var evilToolName = "bad\u202Etool\u2066\u200B\nspoof";
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal("unknown_tool", h.Call(evilToolName).Code);
        }

        // 检查审批管道 status 与 MCP guard_status 均包含两项熔断且兼容保留 breaker 字段
        foreach (var st in new[] { h.Ap("status"), h.Call("guard_status") })
        {
            Assert.False(st.IsError);
            Assert.Equal("delete_flood", st.Body["breaker"]!.GetValue<string>());

            var arr = st.Body["breakers"]!.AsArray();
            Assert.Equal(2, arr.Count);

            var b0 = arr[0]!.AsObject();
            Assert.Equal("delete_flood", b0["name"]!.GetValue<string>());
            Assert.Equal(tFlood.UtcDateTime.ToString("O"), b0["tripped_at"]!.GetValue<string>());
            Assert.Contains("delete requests within 1h", b0["reason"]!.GetValue<string>());

            var b1 = arr[1]!.AsObject();
            Assert.Equal("repeated_error", b1["name"]!.GetValue<string>());
            Assert.Equal(tRepeated.UtcDateTime.ToString("O"), b1["tripped_at"]!.GetValue<string>());
            var reason1 = b1["reason"]!.GetValue<string>();
            Assert.Contains("⟦U+202E⟧", reason1, StringComparison.Ordinal);
            Assert.Contains("⟦U+2066⟧", reason1, StringComparison.Ordinal);
            Assert.Contains("⟦U+200B⟧", reason1, StringComparison.Ordinal);
            Assert.DoesNotContain('\u202E', reason1);
            Assert.DoesNotContain('\u2066', reason1);
            Assert.DoesNotContain('\u200B', reason1);
            Assert.DoesNotContain('\n', reason1);
        }

        // 复位一个熔断后剩 1 项，全部复位后为空数组
        Assert.False(h.Ap("breakers.reset", ("name", "delete_flood")).IsError);
        var s1 = h.Ap("status");
        Assert.Equal("repeated_error", s1.Body["breaker"]!.GetValue<string>());
        Assert.Single(s1.Body["breakers"]!.AsArray());

        Assert.False(h.Ap("breakers.reset", ("name", "repeated_error")).IsError);
        var s2 = h.Ap("status");
        Assert.Null(s2.Body["breaker"]);
        Assert.Empty(s2.Body["breakers"]!.AsArray());
    }

    // ------------------------------------------------------------------ 7. 真实命名管道隔离验证

    [Fact]
    public async Task Named_pipe_channels_expose_reviewer_methods_only_on_approval_pipe_not_mcp()
    {
        using var h = new ReviewerHarness();
        using var peers = new PeerRegistry();
        peers.Register(PeerRole.Brain, Environment.ProcessId);
        peers.Register(PeerRole.Shell, Environment.ProcessId);

        var mcpPipeName = "xiansi.revcfg." + Guid.NewGuid().ToString("N")[..10] + ".mcp";
        var apPipeName = "xiansi.revcfg." + Guid.NewGuid().ToString("N")[..10] + ".ap";
        var mcpToken = new string('m', 64);
        var apToken = new string('a', 64);

        await using var channels = new GuardChannels(h.Engine, peers, new GuardChannelOptions
        {
            McpPipeName = mcpPipeName,
            ApprovalPipeName = apPipeName,
            McpToken = Encoding.UTF8.GetBytes(mcpToken),
            ApprovalToken = Encoding.UTF8.GetBytes(apToken),
        });
        channels.Start();

        var ct = TestContext.Current.CancellationToken;

        // 1) MCP 客户端列出的工具里绝没有 reviewer.get / reviewer.set
        await using (var mcpPipe = new NamedPipeClientStream(".", mcpPipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await mcpPipe.ConnectAsync(5000, ct);
            await mcpPipe.WriteAsync(Handshake.Line(mcpToken), ct);
            await mcpPipe.FlushAsync(ct);

            await using var client = await McpClient.CreateAsync(new StreamClientTransport(mcpPipe, mcpPipe), cancellationToken: ct);
            var tools = await client.ListToolsAsync(cancellationToken: ct);
            Assert.DoesNotContain(tools, t => t.Name is "reviewer.get" or "reviewer.set");
        }

        // 2) 审批管道可以正常调 reviewer.set 与 reviewer.get，且不返回 Key
        var fakeKey = "fk-pipe-" + Guid.NewGuid().ToString("N");
        await using (var apPipe = new NamedPipeClientStream(".", apPipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await apPipe.ConnectAsync(5000, ct);
            await apPipe.WriteAsync(Handshake.Line(apToken), ct);
            await apPipe.FlushAsync(ct);

            await ApprovalFraming.WriteAsync(apPipe, new JsonObject
            {
                ["id"] = 1,
                ["method"] = "reviewer.set",
                ["params"] = new JsonObject
                {
                    ["protocol"] = "openai_compatible",
                    ["base_url"] = "https://api.example.com/v1",
                    ["model"] = "pipe-triage",
                    ["key_action"] = "set",
                    ["api_key"] = fakeKey,
                    ["timeout_seconds"] = 15,
                },
            }, ct);
            var setFrame = await ApprovalFraming.ReadAsync(apPipe, 1 << 20, ct);
            Assert.NotNull(setFrame);
            var setText = Encoding.UTF8.GetString(setFrame);
            Assert.DoesNotContain(fakeKey, setText, StringComparison.Ordinal);

            await ApprovalFraming.WriteAsync(apPipe, new JsonObject { ["id"] = 2, ["method"] = "reviewer.get" }, ct);
            var getFrame = await ApprovalFraming.ReadAsync(apPipe, 1 << 20, ct);
            Assert.NotNull(getFrame);
            var getJson = JsonNode.Parse(getFrame)!.AsObject();
            Assert.True(getJson["result"]!["configured"]!.GetValue<bool>());
            Assert.Equal("stored", getJson["result"]!["key_status"]!.GetValue<string>());
            Assert.Equal("pipe-triage", getJson["result"]!["model"]!.GetValue<string>());
            Assert.DoesNotContain(fakeKey, Encoding.UTF8.GetString(getFrame), StringComparison.Ordinal);
        }
    }
}
