namespace Xiansi.Guard.Sandbox;

/// <summary>
/// MXC 自由区沙箱环境变量白名单构造器（InheritDefaultEnvironment = false）。
/// 严禁透传任何含 KEY / TOKEN / SECRET / PASSWORD / COOKIE / CREDENTIAL 或无关 PROXY（如 7897）的宿主变量。
/// </summary>
public static class SandboxEnvironmentBuilder
{
    public const string DefaultDotnetDir = @"D:\Xiansi\_toolchain\dotnet";

    private static readonly string[] ForbiddenNameFragments =
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "COOKIE",
        "CREDENTIAL",
        "AUTH",
    ];

    public static string ResolveDotnetDir()
    {
        if (Directory.Exists(DefaultDotnetDir))
        {
            return DefaultDotnetDir;
        }

        var envRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        if (!string.IsNullOrWhiteSpace(envRoot) && Directory.Exists(envRoot))
        {
            return envRoot;
        }

        return Path.GetDirectoryName(typeof(object).Assembly.Location) ?? DefaultDotnetDir;
    }

    public static Dictionary<string, string> Build(
        string runTempDir,
        SandboxNetworkMode networkMode,
        int? guardProxyPort,
        string? proxyUrlWithAuth)
    {
        var tempSub = Path.Combine(runTempDir, "Temp");
        var localAppData = Path.Combine(runTempDir, "LocalAppData");
        var appData = Path.Combine(runTempDir, "AppData");
        var dotnetDir = ResolveDotnetDir();

        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SYSTEMROOT"] = @"C:\Windows",
            ["WINDIR"] = @"C:\Windows",
            ["LOCALAPPDATA"] = localAppData,
            ["APPDATA"] = appData,
            ["TEMP"] = tempSub,
            ["TMP"] = tempSub,
            ["USERPROFILE"] = runTempDir,
            ["DOTNET_ROOT"] = dotnetDir,
            ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1",
            ["DOTNET_gcServer"] = "0",
            ["PATH"] = @"C:\Windows\System32;C:\Windows",
        };

        if (networkMode == SandboxNetworkMode.Proxy && guardProxyPort.HasValue)
        {
            var url = string.IsNullOrWhiteSpace(proxyUrlWithAuth)
                ? $"http://127.0.0.1:{guardProxyPort.Value}"
                : proxyUrlWithAuth;
            env["HTTP_PROXY"] = url;
            env["HTTPS_PROXY"] = url;
            env["NO_PROXY"] = string.Empty;
        }

        return env;
    }

    /// <summary>发射前二次自检：确保环境变量中绝不出现敏感密钥或非本轮 Guard 代理端口。</summary>
    public static bool ValidateSanitized(
        IReadOnlyDictionary<string, string> env,
        SandboxNetworkMode networkMode,
        int? expectedProxyPort,
        out string? violation)
    {
        violation = null;
        foreach (var (k, v) in env)
        {
            var upper = k.ToUpperInvariant();
            foreach (var frag in ForbiddenNameFragments)
            {
                if (upper.Contains(frag, StringComparison.Ordinal))
                {
                    violation = $"forbidden_env_key:{k}";
                    return false;
                }
            }

            if (upper.Contains("PROXY", StringComparison.Ordinal))
            {
                if (upper is not ("HTTP_PROXY" or "HTTPS_PROXY" or "NO_PROXY"))
                {
                    violation = $"unexpected_proxy_env:{k}";
                    return false;
                }

                if (networkMode == SandboxNetworkMode.None)
                {
                    violation = $"proxy_env_in_offline_mode:{k}";
                    return false;
                }

                if (upper != "NO_PROXY")
                {
                    var expectedSuffix = expectedProxyPort.HasValue ? $"@127.0.0.1:{expectedProxyPort.Value}" : null;
                    var expectedPlain = expectedProxyPort.HasValue ? $"http://127.0.0.1:{expectedProxyPort.Value}" : null;
                    var matchesPort = expectedSuffix != null &&
                        (v.EndsWith(expectedSuffix, StringComparison.Ordinal) ||
                         string.Equals(v, expectedPlain, StringComparison.Ordinal));
                    if (!matchesPort)
                    {
                        violation = $"proxy_env_port_mismatch:{k}";
                        return false;
                    }
                }
            }
        }

        return true;
    }
}
