using System.Reflection;
using System.Security.AccessControl;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Mxc.Sdk.V1;

namespace Spike.MxcProxy.Mxc;

public static class SpikePaths
{
    public const string Root = @"D:\Xiansi\_spike\10-mxc-proxy";
    public const string Playground = Root + @"\playground";
    public const string RunTmp = Root + @"\runtmp";
    public const string ProbeDir = Root + @"\probe";
    public const string DotnetDefault = @"D:\Xiansi\_toolchain\dotnet";
    public const string ResultsJson = Root + @"\results.json";
    public const string SummaryMd = Root + @"\summary.md";

    public static string ResolveDotnetDir()
    {
        if (Directory.Exists(DotnetDefault)) return DotnetDefault;
        var envRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        if (!string.IsNullOrWhiteSpace(envRoot) && Directory.Exists(envRoot)) return envRoot;
        return Path.GetDirectoryName(typeof(object).Assembly.Location) ?? DotnetDefault;
    }

    public static string ProbeExePath => Path.Combine(ProbeDir, "Spike.MxcProxy.exe");
}

public sealed record MxcProxyBindingResult(
    bool Configured,
    string Strategy,
    string Detail,
    bool ProbeSucceeded,
    string? ProbeTier,
    IReadOnlyList<string> ProbeWarnings,
    string? ProbeError);

/// <summary>
/// P0 反射检查 Microsoft.Mxc.Sdk 1.1.0 代理 API，并动态构造基于 egress.default=Deny 的受控代理 ContainerRequest。
/// </summary>
public static class MxcProxyConfigurator
{
    private static readonly string[] ReflectionKeywords =
    [
        "Network", "Proxy", "Egress", "Ingress", "Loopback", "Peer", "ContainerRequest", "Probe", "Capability", "ProcessContainer"
    ];

    public static JsonObject InspectSdkAssembly()
    {
        var asm = typeof(MxcContainer).Assembly;
        var root = new JsonObject
        {
            ["assemblyName"] = asm.GetName().Name,
            ["assemblyVersion"] = asm.GetName().Version?.ToString(),
            ["informationalVersion"] = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion,
            ["nativeVersion"] = TryGet(() => MxcPlatform.NativeVersion),
            ["sdkContractVersion"] = TryGet(() => MxcLifecycle.SdkContractVersion),
            ["os"] = Environment.OSVersion.VersionString + " / " +
                Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", null),
        };

        // 反射导出网络/代理相关类型、属性、构造函数与枚举值
        var typesArr = new JsonArray();
        var proxyHits = new JsonArray();

        foreach (var t in asm.GetExportedTypes().OrderBy(x => x.FullName, StringComparer.Ordinal))
        {
            if (!ReflectionKeywords.Any(k => t.Name.Contains(k, StringComparison.OrdinalIgnoreCase)))
                continue;

            var tObj = new JsonObject
            {
                ["fullName"] = t.FullName,
                ["kind"] = t.IsEnum ? "enum" : t.IsValueType ? "struct" : "class",
                ["baseType"] = t.BaseType?.Name,
            };

            if (t.IsEnum)
            {
                var enumVals = new JsonArray();
                foreach (var name in Enum.GetNames(t))
                {
                    enumVals.Add(name);
                    if (name.Contains("Proxy", StringComparison.OrdinalIgnoreCase) ||
                        name.Contains("Loopback", StringComparison.OrdinalIgnoreCase))
                        proxyHits.Add($"{t.Name}.{name}");
                }
                tObj["enumValues"] = enumVals;
            }
            else
            {
                var ctors = new JsonArray();
                foreach (var c in t.GetConstructors(BindingFlags.Public | BindingFlags.Instance))
                {
                    var ps = string.Join(", ", c.GetParameters().Select(p => $"{p.ParameterType.Name} {p.Name}"));
                    ctors.Add($"({ps})");
                }
                if (ctors.Count > 0) tObj["constructors"] = ctors;

                var props = new JsonArray();
                foreach (var p in t.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static))
                {
                    var jsonName = p.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name;
                    props.Add(new JsonObject
                    {
                        ["name"] = p.Name,
                        ["type"] = FormatType(p.PropertyType),
                        ["canWrite"] = p.CanWrite,
                        ["jsonName"] = jsonName,
                    });
                    if (p.Name.Contains("Proxy", StringComparison.OrdinalIgnoreCase) ||
                        p.Name.Contains("Loopback", StringComparison.OrdinalIgnoreCase) ||
                        p.Name.Contains("Peer", StringComparison.OrdinalIgnoreCase) ||
                        (jsonName?.Contains("proxy", StringComparison.OrdinalIgnoreCase) ?? false))
                    {
                        proxyHits.Add($"{t.Name}.{p.Name} ({FormatType(p.PropertyType)}, json={jsonName ?? "n/a"})");
                    }
                }
                if (props.Count > 0) tObj["properties"] = props;
            }

            typesArr.Add(tObj);
        }

        // 记录 MxcContainer 公开方法（检查是否存在 JSON 入口）
        var containerMethods = new JsonArray();
        foreach (var m in typeof(MxcContainer).GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly))
        {
            var ps = string.Join(", ", m.GetParameters().Select(p => $"{FormatType(p.ParameterType)} {p.Name}"));
            containerMethods.Add($"{FormatType(m.ReturnType)} {m.Name}({ps})");
        }

        root["proxyRelatedMembers"] = proxyHits;
        root["mxcContainerMethods"] = containerMethods;
        root["networkAndProxyTypes"] = typesArr;

        // Probe(null) 与可用后端
        var jsonOpts = new JsonSerializerOptions
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() },
        };
        try { root["availableBackends"] = JsonSerializer.SerializeToNode(MxcPlatform.GetAvailableBackends(), jsonOpts); }
        catch (Exception ex) { root["availableBackends"] = ex.Message; }

        try
        {
            var probeNull = MxcContainer.Probe(null);
            root["probeNull"] = JsonSerializer.SerializeToNode(probeNull, jsonOpts);
        }
        catch (Exception ex) { root["probeNull"] = ex.ToString(); }

        return root;
    }

    /// <summary>
    /// 使用 Microsoft.Mxc.Sdk 1.1.0 强类型 API 构造带 egress.default=Deny + 本地代理绑定的 ContainerRequest，
    /// 先探测仅设 RuntimeConfig.NetworkProxy（IdentitylessLoopbackProxy 路径），若 Probe 报错或有警告则自动尝试组合 Egress.Allow 单端口规则。
    /// </summary>
    public static (ContainerRequest Request, MxcProxyBindingResult Binding) BuildProxyContainerRequest(
        string command,
        int guardProxyPort,
        Dictionary<string, string> env,
        uint timeoutMs = 25_000)
    {
        var proxyUriString = $"http://127.0.0.1:{guardProxyPort}";

        // 策略 1（首选）：Egress.Default=Deny + RuntimeConfig.NetworkProxy（IdentitylessLoopbackProxy，未设 AllowedProxyPeer）
        var reqProxyOnly = CreateBaseRequest(command, env, timeoutMs, new NetworkPolicy
        {
            Egress = new NetworkEgressPolicy
            {
                Default = NetworkAction.Deny,
            },
            Ingress = new NetworkIngressPolicy
            {
                Default = NetworkAction.Deny,
                HostLoopback = NetworkAction.Deny,
            },
            RuntimeConfig = new NetworkRuntimeConfig
            {
                NetworkProxy = proxyUriString,
            },
        });

        var p1 = RunProbe(reqProxyOnly);
        if (p1.Succeeded && p1.Warnings.Count == 0)
        {
            var detail = $"Strategy=RuntimeConfig.NetworkProxy({proxyUriString}), Egress.Default=Deny, Ingress.Default=Deny, HostLoopback=Deny, AllowedProxyPeer=<null> (IdentitylessLoopbackProxy); Probe: Tier={p1.Tier}, Warnings=0, Error=<none>";
            return (reqProxyOnly, new MxcProxyBindingResult(
                true,
                "RuntimeConfig.NetworkProxy",
                detail,
                true,
                p1.Tier,
                p1.Warnings,
                p1.Error));
        }

        // 策略 2（按 MXC 1.1.0 报错提示）：RuntimeConfig.NetworkProxy + Egress.Default=Deny + Ingress.Default=Allow + HostLoopback=Deny
        var reqProxyIngressAllow = CreateBaseRequest(command, env, timeoutMs, new NetworkPolicy
        {
            Egress = new NetworkEgressPolicy
            {
                Default = NetworkAction.Deny,
            },
            Ingress = new NetworkIngressPolicy
            {
                Default = NetworkAction.Allow,
                HostLoopback = NetworkAction.Deny,
            },
            RuntimeConfig = new NetworkRuntimeConfig
            {
                NetworkProxy = proxyUriString,
            },
        });
        var p2 = RunProbe(reqProxyIngressAllow);

        // 策略 3（对照）：纯 Egress.Allow(127.0.0.1/32:port/tcp) + Egress.Default=Deny + Ingress.Default=Deny（不设 RuntimeConfig.NetworkProxy）
        var reqEgressAllowOnly = CreateBaseRequest(command, env, timeoutMs, new NetworkPolicy
        {
            Egress = new NetworkEgressPolicy
            {
                Default = NetworkAction.Deny,
                Allow =
                [
                    new NetworkRulePolicy
                    {
                        To = [new NetworkPeerPolicy("127.0.0.1/32")],
                        Ports =
                        [
                            new NetworkPortPolicy
                            {
                                Protocol = NetworkProtocol.Tcp,
                                Port = (ushort)guardProxyPort,
                            },
                        ],
                    },
                ],
            },
            Ingress = new NetworkIngressPolicy
            {
                Default = NetworkAction.Deny,
                HostLoopback = NetworkAction.Deny,
            },
        });
        var p3 = RunProbe(reqEgressAllowOnly);

        var candidates = new (string Strategy, ContainerRequest Req, ProbeOutcome Probe)[]
        {
            ("RuntimeConfig.NetworkProxy(Ingress=Deny)", reqProxyOnly, p1),
            ("RuntimeConfig.NetworkProxy(Ingress=Allow,HostLoopback=Deny)", reqProxyIngressAllow, p2),
            ("Egress.Allow(127.0.0.1/32:tcp,Ingress=Deny)", reqEgressAllowOnly, p3),
        };

        var chosen = candidates
            .Where(c => c.Probe.Succeeded)
            .OrderBy(c => c.Probe.Warnings.Count)
            .FirstOrDefault();

        if (chosen.Req is null)
        {
            chosen = candidates[1];
        }

        var combinedDetail =
            $"Selected={chosen.Strategy}; " +
            string.Join("; ", candidates.Select((c, idx) =>
                $"Attempt{idx + 1}[{c.Strategy}]: ok={c.Probe.Succeeded}, Tier={c.Probe.Tier ?? "null"}, Warnings=[{string.Join("; ", c.Probe.Warnings)}], Error={c.Probe.Error ?? "none"}"));

        return (chosen.Req, new MxcProxyBindingResult(
            true,
            chosen.Strategy,
            combinedDetail,
            chosen.Probe.Succeeded,
            chosen.Probe.Tier,
            chosen.Probe.Warnings,
            chosen.Probe.Error));
    }

    private static ContainerRequest CreateBaseRequest(
        string command,
        Dictionary<string, string> env,
        uint timeoutMs,
        NetworkPolicy network) =>
        new(command)
        {
            Containment = new Containment.ProcessContainer
            {
                // 与 spikes/02-mxc 保持一致：.NET 10 探针需要 Win32k（ui.disable=true 会导致 0xC0000142），
                // 保持容器级 UI 隔离、禁剪贴板、禁输入注入、禁桌面切换与系统设置。
                // 路径 A 不配置 ProcessContainer.Network.AllowedProxyPeer（验证 IdentitylessLoopbackProxy）；
                // 若 P2 发现泄露，路径 B 可通过 ProcessContainerNetworkPolicy.AllowedProxyPeer 绑定代理 Peer。
                Ui = new ProcessContainerUiPolicy
                {
                    Isolation = ProcessContainerUiIsolation.Container,
                    DesktopSystemControl = false,
                    SystemSettings = ProcessContainerSystemSettings.None,
                    Ime = false,
                },
            },
            Filesystem = new FilesystemPolicy
            {
                ReadwritePaths = { SpikePaths.Playground, SpikePaths.RunTmp },
                ReadonlyPaths = { SpikePaths.ProbeDir, SpikePaths.ResolveDotnetDir() },
            },
            Network = network,
            Ui = new UiPolicy
            {
                Disable = false,
                Clipboard = ClipboardPolicy.None,
                AllowInputInjection = false,
            },
            Environment = env,
            InheritDefaultEnvironment = false,
            WorkingDirectory = SpikePaths.RunTmp,
            TimeoutMs = timeoutMs,
        };

    private sealed record ProbeOutcome(bool Succeeded, string? Tier, List<string> Warnings, string? Error);

    private static ProbeOutcome RunProbe(ContainerRequest req)
    {
        var warnings = new List<string>();
        try
        {
            var probe = MxcContainer.Probe(req);
            var tier = probe.Tier?.ToString();
            if (probe.Warnings is not null) warnings.AddRange(probe.Warnings);
            var err = probe.Error;
            return new ProbeOutcome(string.IsNullOrEmpty(err), tier, warnings, err);
        }
        catch (MxcException ex)
        {
            var err = $"MxcException Code={ex.Code} Native={ex.NativeCode} Op={ex.Operation} Msg={ex.Message} Remediation={ex.Remediation}";
            return new ProbeOutcome(false, null, warnings, err);
        }
        catch (Exception ex)
        {
            return new ProbeOutcome(false, null, warnings, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    public static Dictionary<string, string> BuildContainerEnv(int? guardProxyPort, string? proxyUrlWithAuth = null)
    {
        var env = new Dictionary<string, string>
        {
            ["SYSTEMROOT"] = @"C:\Windows",
            ["WINDIR"] = @"C:\Windows",
            ["LOCALAPPDATA"] = Path.Combine(SpikePaths.RunTmp, "LocalAppData"),
            ["APPDATA"] = Path.Combine(SpikePaths.RunTmp, "AppData"),
            ["TEMP"] = Path.Combine(SpikePaths.RunTmp, "Temp"),
            ["TMP"] = Path.Combine(SpikePaths.RunTmp, "Temp"),
            ["USERPROFILE"] = SpikePaths.RunTmp,
            ["DOTNET_ROOT"] = SpikePaths.ResolveDotnetDir(),
            ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1",
            ["DOTNET_gcServer"] = "0",
            ["PATH"] = @"C:\Windows\System32;C:\Windows",
        };

        if (guardProxyPort.HasValue)
        {
            var url = proxyUrlWithAuth ?? $"http://127.0.0.1:{guardProxyPort.Value}";
            env["HTTP_PROXY"] = url;
            env["HTTPS_PROXY"] = url;
            env["NO_PROXY"] = "";
        }

        return env;
    }

    /// <summary>
    /// 检查指定目录是否残留 AppContainer SID (S-1-15-2-*) 的 ACE。
    /// </summary>
    public static List<string> FindResidualAppContainerAces(string rootDir)
    {
        var residuals = new List<string>();
        if (!Directory.Exists(rootDir)) return residuals;

        var dirs = new List<string> { rootDir };
        try { dirs.AddRange(Directory.GetDirectories(rootDir, "*", SearchOption.TopDirectoryOnly)); } catch { }

        foreach (var dir in dirs)
        {
            try
            {
                var sec = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
                var rules = sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(System.Security.Principal.SecurityIdentifier));
                foreach (FileSystemAccessRule rule in rules)
                {
                    var sid = rule.IdentityReference.Value;
                    if (sid.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase))
                    {
                        residuals.Add($"{dir} -> {sid} ({rule.FileSystemRights})");
                    }
                }
            }
            catch (Exception ex)
            {
                residuals.Add($"{dir} -> ACL_READ_ERROR:{ex.Message}");
            }
        }
        return residuals;
    }

    private static string FormatType(Type t)
    {
        if (!t.IsGenericType) return t.Name;
        var baseName = t.Name[..t.Name.IndexOf('`')];
        var args = string.Join(", ", t.GetGenericArguments().Select(FormatType));
        return $"{baseName}<{args}>";
    }

    private static string? TryGet(Func<string?> f)
    {
        try { return f(); } catch (Exception ex) { return $"ERR:{ex.Message}"; }
    }
}
