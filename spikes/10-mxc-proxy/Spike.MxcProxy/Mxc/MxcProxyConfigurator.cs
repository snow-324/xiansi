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

public enum MxcProxyLoopbackMode
{
    /// <summary>
    /// 模式 1（默认补测）：RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Allow（不设 AllowedProxyPeer）。
    /// </summary>
    HostLoopbackAllow,

    /// <summary>
    /// 模式 2（--peer-mode）：RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Deny + AllowedProxyPeer。
    /// </summary>
    AllowedProxyPeer,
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
/// P0 反射检查 Microsoft.Mxc.Sdk 1.1.0 代理 API，并构造基于 egress.default=Deny 的受控代理 ContainerRequest。
/// </summary>
public static class MxcProxyConfigurator
{
    public const string DefaultAllowedProxyPeer = "Xiansi.Spike.MxcProxy.GuardPeer";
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
    /// 使用 Microsoft.Mxc.Sdk 1.1.0 强类型 API 构造带 egress.default=Deny + 本地代理绑定的 ContainerRequest。
    /// 支持两种 MXC 1.1.0 代理回环模式：
    /// - 模式 1（默认 HostLoopbackAllow）：RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Allow（不设 AllowedProxyPeer）。
    /// - 模式 2（AllowedProxyPeer / --peer-mode）：RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Deny + Containment.ProcessContainer.Network.AllowedProxyPeer。
    /// </summary>
    public static (ContainerRequest Request, MxcProxyBindingResult Binding) BuildProxyContainerRequest(
        string command,
        int guardProxyPort,
        Dictionary<string, string> env,
        uint timeoutMs = 25_000,
        MxcProxyLoopbackMode loopbackMode = MxcProxyLoopbackMode.HostLoopbackAllow,
        string? allowedProxyPeer = null)
    {
        var proxyUriString = $"http://127.0.0.1:{guardProxyPort}";

        if (loopbackMode == MxcProxyLoopbackMode.AllowedProxyPeer)
        {
            var peer = string.IsNullOrWhiteSpace(allowedProxyPeer)
                ? DefaultAllowedProxyPeer
                : allowedProxyPeer.Trim();

            var reqPeer = CreateBaseRequest(
                command,
                env,
                timeoutMs,
                new NetworkPolicy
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
                },
                new ProcessContainerNetworkPolicy
                {
                    AllowedProxyPeer = peer,
                });

            var probePeer = RunProbe(reqPeer);
            var strategyPeer = $"RuntimeConfig.NetworkProxy(Ingress=Allow,HostLoopback=Deny,AllowedProxyPeer={peer})";
            var detailPeer =
                $"Mode=AllowedProxyPeer, Strategy={strategyPeer}, Proxy={proxyUriString}, Egress.Default=Deny, Ingress.Default=Allow, HostLoopback=Deny, AllowedProxyPeer={peer}; " +
                $"Probe: ok={probePeer.Succeeded}, Tier={probePeer.Tier ?? "null"}, Warnings=[{string.Join("; ", probePeer.Warnings)}], Error={probePeer.Error ?? "none"}";

            return (reqPeer, new MxcProxyBindingResult(
                true,
                strategyPeer,
                detailPeer,
                probePeer.Succeeded,
                probePeer.Tier,
                probePeer.Warnings,
                probePeer.Error));
        }

        // 模式 1（默认补测）：RuntimeConfig.NetworkProxy + Ingress.Default=Allow + Ingress.HostLoopback=Allow（未设 AllowedProxyPeer）
        var reqLoopbackAllow = CreateBaseRequest(
            command,
            env,
            timeoutMs,
            new NetworkPolicy
            {
                Egress = new NetworkEgressPolicy
                {
                    Default = NetworkAction.Deny,
                },
                Ingress = new NetworkIngressPolicy
                {
                    Default = NetworkAction.Allow,
                    HostLoopback = NetworkAction.Allow,
                },
                RuntimeConfig = new NetworkRuntimeConfig
                {
                    NetworkProxy = proxyUriString,
                },
            });

        var probeLoopback = RunProbe(reqLoopbackAllow);
        const string strategyLoopback = "RuntimeConfig.NetworkProxy(Ingress=Allow,HostLoopback=Allow)";
        var detailLoopback =
            $"Mode=HostLoopbackAllow, Strategy={strategyLoopback}, Proxy={proxyUriString}, Egress.Default=Deny, Ingress.Default=Allow, HostLoopback=Allow, AllowedProxyPeer=<null>; " +
            $"Probe: ok={probeLoopback.Succeeded}, Tier={probeLoopback.Tier ?? "null"}, Warnings=[{string.Join("; ", probeLoopback.Warnings)}], Error={probeLoopback.Error ?? "none"}";

        return (reqLoopbackAllow, new MxcProxyBindingResult(
            true,
            strategyLoopback,
            detailLoopback,
            probeLoopback.Succeeded,
            probeLoopback.Tier,
            probeLoopback.Warnings,
            probeLoopback.Error));
    }

    private static ContainerRequest CreateBaseRequest(
        string command,
        Dictionary<string, string> env,
        uint timeoutMs,
        NetworkPolicy network,
        ProcessContainerNetworkPolicy? processContainerNetwork = null) =>
        new(command)
        {
            Containment = new Containment.ProcessContainer
            {
                // 与 spikes/02-mxc 保持一致：.NET 10 探针需要 Win32k（ui.disable=true 会导致 0xC0000142），
                // 保持容器级 UI 隔离、禁剪贴板、禁输入注入、禁桌面切换与系统设置。
                // 模式 1 不配置 ProcessContainer.Network.AllowedProxyPeer（配合 Ingress.HostLoopback=Allow）；
                // 模式 2（--peer-mode）通过 ProcessContainerNetworkPolicy.AllowedProxyPeer 绑定代理 Peer 且保持 HostLoopback=Deny。
                Network = processContainerNetwork,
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
