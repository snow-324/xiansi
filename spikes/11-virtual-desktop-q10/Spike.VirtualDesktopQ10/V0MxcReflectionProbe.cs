using System.Reflection;
using Microsoft.Mxc.Sdk.V1;
using Microsoft.Win32;

namespace Spike.VirtualDesktopQ10;

/// <summary>
/// V0: 反射枚举本地已缓存的 Microsoft.Mxc.Sdk 1.1.0 中与 IsolationSession / SessionContainer 相关的类型，
/// 并调用 MxcContainer.Probe 探测当前普通用户权限下会话容器的可用性。
/// </summary>
internal static class V0MxcReflectionProbe
{
    public static V0Report Run(out Type? sessionContainmentType)
    {
        var sdkAsm = typeof(MxcContainer).Assembly;
        var sdkVersion = sdkAsm.GetName().Version?.ToString();
        var infoVersion = sdkAsm
            .GetCustomAttributes(typeof(AssemblyInformationalVersionAttribute), false)
            .OfType<AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion;

        var osVersion = Environment.OSVersion.VersionString;
        var osUbr = Registry.GetValue(
            @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "UBR",
            null)?.ToString();

        string? nativeVersion = null;
        object? platformSupport = null;
        object? availableBackends = null;
        object? probeNull = null;
        var isolationSessionAvailable = false;

        try { nativeVersion = MxcPlatform.NativeVersion; }
        catch (Exception ex) { nativeVersion = $"ERROR: {ex.Message}"; }

        try { platformSupport = MxcPlatform.GetPlatformSupport(); }
        catch (Exception ex) { platformSupport = $"ERROR: {ex.Message}"; }

        try { availableBackends = MxcPlatform.GetAvailableBackends(); }
        catch (Exception ex) { availableBackends = $"ERROR: {ex.Message}"; }

        try
        {
            var p = MxcContainer.Probe(null);
            probeNull = p;
            isolationSessionAvailable = p.Probes?.IsolationSessionAvailable == true;
        }
        catch (Exception ex)
        {
            probeNull = $"ERROR: {ex.Message}";
        }

        // 反射枚举会话容器相关类型
        var reflected = new List<MxcTypeSummary>();
        var allTypes = sdkAsm.GetTypes()
            .Where(t => t.IsPublic || t.IsNestedPublic)
            .OrderBy(t => t.FullName, StringComparer.Ordinal)
            .ToList();

        foreach (var t in allTypes)
        {
            var full = t.FullName ?? t.Name;
            if (!full.Contains("Session", StringComparison.OrdinalIgnoreCase) &&
                !full.Contains("Isolation", StringComparison.OrdinalIgnoreCase) &&
                !full.Contains("Containment", StringComparison.OrdinalIgnoreCase) &&
                !full.Contains("Provision", StringComparison.OrdinalIgnoreCase) &&
                !full.Contains("Lifecycle", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var ctors = t.GetConstructors(BindingFlags.Public | BindingFlags.Instance)
                .Select(c => $"{t.Name}({string.Join(", ", c.GetParameters().Select(p => $"{p.ParameterType.Name} {p.Name}"))})")
                .ToArray();
            var props = t.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static)
                .Select(p => $"{p.PropertyType.Name} {p.Name}")
                .ToArray();
            var methods = t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Where(m => !m.IsSpecialName)
                .Select(m => $"{m.ReturnType.Name} {m.Name}({string.Join(", ", m.GetParameters().Select(p => $"{p.ParameterType.Name} {p.Name}"))})")
                .ToArray();

            reflected.Add(new MxcTypeSummary(full, ctors, props, methods));
        }

        // 查找继承自 Containment 且名称包含 Session 的具体类型
        sessionContainmentType = allTypes.FirstOrDefault(t =>
            !t.IsAbstract
            && typeof(Containment).IsAssignableFrom(t)
            && (t.Name.Contains("Session", StringComparison.OrdinalIgnoreCase)
                || t.Name.Contains("Isolation", StringComparison.OrdinalIgnoreCase)));

        object? probeSessionResult = null;
        string? probeSessionTier = null;
        var probeSessionWarnings = new List<string>();
        string? probeSessionError = null;

        if (sessionContainmentType is not null)
        {
            try
            {
                var containment = CreateContainmentInstance(sessionContainmentType);
                if (containment is not null)
                {
                    var req = BuildMinimalSessionRequest(containment, "cmd.exe /c echo xiansi-vd0-probe", 15000);
                    var probeRes = MxcContainer.Probe(req);
                    probeSessionResult = probeRes;
                    probeSessionTier = probeRes.Tier?.ToString();
                    if (probeRes.Warnings is not null)
                    {
                        probeSessionWarnings.AddRange(probeRes.Warnings);
                    }
                    probeSessionError = probeRes.Error;
                }
                else
                {
                    probeSessionError = $"No parameterless or default constructor found for {sessionContainmentType.FullName}.";
                }
            }
            catch (MxcException ex)
            {
                probeSessionError = $"MxcException Code={ex.Code} Native={ex.NativeCode} Op={ex.Operation} Msg={ex.Message} Remediation={ex.Remediation}";
            }
            catch (Exception ex)
            {
                probeSessionError = $"{ex.GetType().Name}: {ex.Message}";
            }
        }
        else
        {
            probeSessionError = "No Containment subclass matching Session/Isolation was found in Microsoft.Mxc.Sdk 1.1.0.";
        }

        return new V0Report(
            Status: "OBSERVED",
            OsVersion: osVersion,
            OsUbr: osUbr,
            SdkAssemblyVersion: sdkVersion,
            SdkInformationalVersion: infoVersion,
            NativeVersion: nativeVersion,
            PlatformSupport: platformSupport,
            AvailableBackends: availableBackends,
            ProbeNull: probeNull,
            IsolationSessionAvailable: isolationSessionAvailable,
            SessionContainmentType: sessionContainmentType?.FullName,
            ProbeSessionRequest: probeSessionResult,
            ProbeSessionTier: probeSessionTier,
            ProbeSessionWarnings: probeSessionWarnings,
            ProbeSessionError: probeSessionError,
            ReflectedTypes: reflected);
    }

    internal static Containment? CreateContainmentInstance(Type containmentType)
    {
        var defaultCtor = containmentType.GetConstructor(Type.EmptyTypes);
        if (defaultCtor is not null)
        {
            return (Containment)defaultCtor.Invoke(null);
        }

        // 若仅有带可选参数的构造函数，则按默认值构造
        var optionalCtor = containmentType
            .GetConstructors(BindingFlags.Public | BindingFlags.Instance)
            .FirstOrDefault(c => c.GetParameters().All(p => p.HasDefaultValue || !p.ParameterType.IsValueType));
        if (optionalCtor is not null)
        {
            var args = optionalCtor.GetParameters()
                .Select(p => p.HasDefaultValue ? p.DefaultValue : null)
                .ToArray();
            return (Containment)optionalCtor.Invoke(args);
        }

        return null;
    }

    internal static ContainerRequest BuildMinimalSessionRequest(Containment containment, string command, uint timeoutMs)
    {
        // 按 MXC containment-policy/1.0.0/policy.md：IsolationSession 不限制网络、且不带 Filesystem/Ui 策略
        return new ContainerRequest(command)
        {
            Containment = containment,
            Network = new NetworkPolicy
            {
                Egress = new NetworkEgressPolicy { Default = NetworkAction.Allow },
                Ingress = new NetworkIngressPolicy
                {
                    Default = NetworkAction.Allow,
                    HostLoopback = NetworkAction.Allow,
                },
            },
            TimeoutMs = timeoutMs,
        };
    }
}
