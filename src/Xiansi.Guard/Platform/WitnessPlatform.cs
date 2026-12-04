using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Security.Cryptography;
using Windows.Win32.System.EventLog;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Platform;

/// <summary>高敏操作提权确认请求（ADR-036 第 5 节预留，M7-3 接入真实 Xiansi.Confirm High IL 校验）。</summary>
public sealed record ElevatedConfirmationRequest(string Action, string Summary, string? ConfigHash = null, string? ActionId = null, string? ParamsHash = null);

/// <summary>高敏操作提权确认结果。</summary>
public sealed record ElevatedConfirmationResult(bool Allowed, string? Reason = null, string? ActionId = null, DateTimeOffset? ExpiresAt = null);

/// <summary>高敏操作提权确认验证接口（测试与开发期使用免 UAC 替身）。</summary>
public interface IElevatedConfirmationVerifier
{
    ElevatedConfirmationResult Verify(ElevatedConfirmationRequest request);
}

/// <summary>开发/测试期默认替身：普通权限 console 模式下直接放行，绝不触发 UAC。</summary>
public sealed class AllowInConsoleTestElevatedVerifier : IElevatedConfirmationVerifier
{
    public ElevatedConfirmationResult Verify(ElevatedConfirmationRequest request) => new(true);
}

/// <summary>DPAPI 保护器抽象（生产实现严禁传 CRYPTPROTECT_LOCAL_MACHINE，仅用 CurrentUser）。</summary>
public interface IDpapiProtector
{
    byte[] Protect(byte[] plaintext, byte[] entropy);

    byte[] Unprotect(byte[] ciphertext, byte[] entropy);
}

/// <summary>Windows CurrentUser DPAPI 保护器（经 CsWin32 生成，跨服务/整机重启可解、同机其他账户不可解）。</summary>
public sealed unsafe class WindowsDpapiProtector : IDpapiProtector
{
    public byte[] Protect(byte[] plaintext, byte[] entropy)
    {
        fixed (byte* pPlain = plaintext)
        fixed (byte* pEnt = entropy)
        fixed (char* pDesc = "XiansiGuard")
        {
            var dataIn = new CRYPT_INTEGER_BLOB { cbData = (uint)plaintext.Length, pbData = pPlain };
            var entBlob = new CRYPT_INTEGER_BLOB { cbData = (uint)entropy.Length, pbData = pEnt };
            CRYPT_INTEGER_BLOB dataOut = default;

            if (!PInvoke.CryptProtectData(&dataIn, new PCWSTR(pDesc), &entBlob, null, null, PInvoke.CRYPTPROTECT_UI_FORBIDDEN, &dataOut))
            {
                throw new CryptographicException($"CryptProtectData failed (win32={Marshal.GetLastPInvokeError()})");
            }

            try
            {
                var result = new byte[dataOut.cbData];
                if (dataOut.cbData > 0 && dataOut.pbData != null)
                {
                    new ReadOnlySpan<byte>(dataOut.pbData, (int)dataOut.cbData).CopyTo(result);
                }

                return result;
            }
            finally
            {
                if (dataOut.pbData != null)
                {
                    PInvoke.LocalFree(new HLOCAL(dataOut.pbData));
                }
            }
        }
    }

    public byte[] Unprotect(byte[] ciphertext, byte[] entropy)
    {
        fixed (byte* pCipher = ciphertext)
        fixed (byte* pEnt = entropy)
        {
            var dataIn = new CRYPT_INTEGER_BLOB { cbData = (uint)ciphertext.Length, pbData = pCipher };
            var entBlob = new CRYPT_INTEGER_BLOB { cbData = (uint)entropy.Length, pbData = pEnt };
            CRYPT_INTEGER_BLOB dataOut = default;

            if (!PInvoke.CryptUnprotectData(&dataIn, null, &entBlob, null, null, PInvoke.CRYPTPROTECT_UI_FORBIDDEN, &dataOut))
            {
                throw new CryptographicException($"CryptUnprotectData failed (win32={Marshal.GetLastPInvokeError()})");
            }

            try
            {
                var result = new byte[dataOut.cbData];
                if (dataOut.cbData > 0 && dataOut.pbData != null)
                {
                    new ReadOnlySpan<byte>(dataOut.pbData, (int)dataOut.cbData).CopyTo(result);
                }

                return result;
            }
            finally
            {
                if (dataOut.pbData != null)
                {
                    PInvoke.LocalFree(new HLOCAL(dataOut.pbData));
                }
            }
        }
    }
}

/// <summary>本机事件日志见证接口（单元测试注入内存替身；生产写入 Windows「应用程序」日志）。</summary>
public interface IEventLogWitness
{
    string SourceName { get; }

    bool TryWrite(string message, out string? error);

    IReadOnlyList<string> ReadRecent(int maxCount, out string? error);
}

/// <summary>禁用事件日志写入时的空实现（供非事件日志测试进程使用，避免污染真实 Windows 事件日志）。</summary>
public sealed class NoOpEventLogWitness(string sourceName = "Xiansi.Guard.NoOp") : IEventLogWitness
{
    public string SourceName => sourceName;

    public bool TryWrite(string message, out string? error)
    {
        error = null;
        return true;
    }

    public IReadOnlyList<string> ReadRecent(int maxCount, out string? error)
    {
        error = null;
        return [];
    }
}

/// <summary>
/// 真实 Windows「应用程序」事件日志见证：
/// 写入经 CsWin32 <c>RegisterEventSourceW</c> / <c>ReportEventW</c> / <c>DeregisterEventSource</c>；
/// 读取经只读 <c>wevtutil.exe qe Application /f:xml</c>；严禁清空或缩小任何事件日志。
/// </summary>
public sealed unsafe class WindowsEventLogWitness(string sourceName = WindowsEventLogWitness.ProductionSourceName) : IEventLogWitness
{
    public const string ProductionSourceName = "Xiansi.Guard";
    public const string TestSourceName = "Xiansi.Guard.Test";
    private const uint EventIdCheckpoint = 7001;

    public string SourceName => sourceName;

    public bool TryWrite(string message, out string? error)
    {
        error = null;
        fixed (char* pSrc = sourceName)
        {
            var hLog = PInvoke.RegisterEventSource(new PCWSTR(null), new PCWSTR(pSrc));
            if (hLog.IsNull)
            {
                error = $"RegisterEventSource failed (win32={Marshal.GetLastPInvokeError()})";
                return false;
            }

            try
            {
                fixed (char* pMsg = message)
                {
                    var strPtr = new PCWSTR(pMsg);
                    if (!PInvoke.ReportEvent(
                        hLog,
                        REPORT_EVENT_TYPE.EVENTLOG_INFORMATION_TYPE,
                        0,
                        EventIdCheckpoint,
                        PSID.Null,
                        1,
                        0,
                        &strPtr,
                        null))
                    {
                        error = $"ReportEvent failed (win32={Marshal.GetLastPInvokeError()})";
                        return false;
                    }
                }

                return true;
            }
            finally
            {
                PInvoke.DeregisterEventSource(hLog);
            }
        }
    }

    public IReadOnlyList<string> ReadRecent(int maxCount, out string? error)
    {
        error = null;
        var count = Math.Clamp(maxCount, 1, 4000);
        var escapedSource = sourceName.Replace("'", "&apos;", StringComparison.Ordinal);
        var psi = new ProcessStartInfo("wevtutil.exe")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("qe");
        psi.ArgumentList.Add("Application");
        psi.ArgumentList.Add($"/q:*[System[Provider[@Name='{escapedSource}']]]");
        psi.ArgumentList.Add("/f:xml");
        psi.ArgumentList.Add("/rd:true");
        psi.ArgumentList.Add($"/c:{count}");

        try
        {
            using var p = Process.Start(psi);
            if (p == null)
            {
                error = "wevtutil_start_failed";
                return [];
            }

            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            if (!p.WaitForExit(15000))
            {
                try
                {
                    p.Kill(true);
                }
                catch
                {
                }

                error = "wevtutil_timeout";
                return [];
            }

            if (p.ExitCode != 0)
            {
                error = $"wevtutil_exit_{p.ExitCode}";
                _ = stderr;
                return [];
            }

            if (string.IsNullOrWhiteSpace(stdout))
            {
                return [];
            }

            var results = new List<string>();
            var wrapped = "<Events>" + stdout + "</Events>";
            var doc = new XmlDocument { XmlResolver = null };
            doc.LoadXml(wrapped);
            var events = doc.SelectNodes("//*[local-name()='Event']");
            if (events != null)
            {
                foreach (XmlNode ev in events)
                {
                    var dataNode = ev.SelectSingleNode(".//*[local-name()='EventData']/*[local-name()='Data']");
                    results.Add(dataNode?.InnerText ?? string.Empty);
                }
            }

            return results;
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name;
            return [];
        }
    }
}

/// <summary>机外见证单次推送结果（错误信息绝不包含完整 URL、路径或查询串）。</summary>
public sealed record RemoteWitnessSendResult(bool Ok, int? StatusCode, string? Error);

/// <summary>机外见证 HTTP 传输抽象。</summary>
public interface IRemoteWitnessTransport
{
    RemoteWitnessSendResult Send(
        string url,
        string method,
        string bodyKind,
        string payloadText,
        string payloadJson,
        string? proxyUrl,
        TimeSpan timeout);
}

/// <summary>真实 HTTP/HTTPS 机外见证发送器（支持显式代理，禁用自动重定向，异常信息绝不外泄 URL）。</summary>
public sealed class HttpRemoteWitnessTransport(Func<string?, HttpMessageHandler>? handlerFactory = null) : IRemoteWitnessTransport
{
    public RemoteWitnessSendResult Send(
        string url,
        string method,
        string bodyKind,
        string payloadText,
        string payloadJson,
        string? proxyUrl,
        TimeSpan timeout)
    {
        try
        {
            using var handler = handlerFactory != null
                ? handlerFactory(proxyUrl)
                : new HttpClientHandler
                {
                    AllowAutoRedirect = false,
                    UseProxy = !string.IsNullOrEmpty(proxyUrl),
                    Proxy = !string.IsNullOrEmpty(proxyUrl) ? new WebProxy(proxyUrl) : null,
                };
            using var client = new HttpClient(handler, disposeHandler: false) { Timeout = timeout };
            using var req = method == "GET"
                ? new HttpRequestMessage(HttpMethod.Get, WitnessPolicy.BuildGetUrl(url, payloadText))
                : new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(
                        bodyKind == "json" ? payloadJson : payloadText,
                        Encoding.UTF8,
                        bodyKind == "json" ? "application/json" : "text/plain"),
                };
            using var resp = client.SendAsync(req).GetAwaiter().GetResult();
            var code = (int)resp.StatusCode;
            return resp.IsSuccessStatusCode
                ? new RemoteWitnessSendResult(true, code, null)
                : new RemoteWitnessSendResult(false, code, $"http_{code}");
        }
        catch (Exception ex)
        {
            // 严禁把 ex.Message 落盘或返回，防止 HttpRequestException 回显推送 URL 与路径密钥
            return new RemoteWitnessSendResult(false, null, ex.GetType().Name);
        }
    }
}

/// <summary>Guard 独占 HMAC-SHA256 密钥存储（32 字节随机密钥，CurrentUser DPAPI 封装落盘于 DataDir\state\）。</summary>
public sealed class WitnessKeyStore
{
    private static readonly byte[] KeyEntropy = Encoding.UTF8.GetBytes("Xiansi.Guard.WitnessHmacKey.v1");
    private readonly string _keyPath;
    private readonly IDpapiProtector _protector;

    public WitnessKeyStore(string dataDir, IDpapiProtector protector)
    {
        _keyPath = Path.Combine(dataDir, "state", "witness.key.dpapi");
        _protector = protector;
    }

    public string KeyPath => _keyPath;

    public byte[] LoadOrCreate()
    {
        if (File.Exists(_keyPath))
        {
            var cipher = File.ReadAllBytes(_keyPath);
            var plain = _protector.Unprotect(cipher, KeyEntropy);
            if (plain.Length != 32)
            {
                throw new InvalidDataException("witness hmac key length invalid");
            }

            return plain;
        }

        var key = RandomNumberGenerator.GetBytes(32);
        var protectedBytes = _protector.Protect(key, KeyEntropy);
        Directory.CreateDirectory(Path.GetDirectoryName(_keyPath)!);
        var tmp = _keyPath + ".tmp";
        File.WriteAllBytes(tmp, protectedBytes);
        File.Move(tmp, _keyPath, overwrite: true);
        return key;
    }
}

/// <summary>机外见证配置脱敏只读视图（绝不包含完整 URL、路径、查询串或代理凭据）。</summary>
public sealed record RemoteWitnessConfigView(
    bool Configured,
    string? Method,
    string? Body,
    string? Host,
    bool UseProxy,
    string? ProxyDisplay)
{
    public static RemoteWitnessConfigView Unconfigured { get; } = new(false, null, null, null, false, null);
}

/// <summary>解密后的机外见证运行时配置（仅驻留内存，绝不序列化明文）。</summary>
public sealed record ResolvedRemoteWitnessConfig(
    string Url,
    string Method,
    string Body,
    string Host,
    string? ProxyUrl,
    string? ProxyDisplay);

/// <summary>
/// 机外见证配置文件存储（<c>witness.json</c>，与 <c>guard.json</c> 同目录并纳入 SelfPaths 与综合配置哈希）。
/// 推送 URL 与代理 URL 均经 DPAPI 加密落盘，磁盘文件零明文路径/查询串。
/// </summary>
public sealed class WitnessConfigStore
{
    public const string DefaultFileName = "witness.json";
    private static readonly byte[] UrlEntropy = Encoding.UTF8.GetBytes("Xiansi.Guard.WitnessUrl.v1");
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private sealed record WitnessConfigFileDto
    {
        public int Version { get; init; } = 1;
        public required string Method { get; init; }
        public required string Body { get; init; }
        public required string Host { get; init; }
        public required string EncryptedUrl { get; init; }
        public bool UseProxy { get; init; }
        public string? ProxyDisplay { get; init; }
        public string? EncryptedProxyUrl { get; init; }
    }

    private readonly string _configPath;
    private readonly IDpapiProtector _protector;

    public WitnessConfigStore(string configPath, IDpapiProtector protector)
    {
        _configPath = configPath;
        _protector = protector;
    }

    public string ConfigPath => _configPath;

    public string? ComputeFileHash()
    {
        if (!File.Exists(_configPath))
        {
            return null;
        }

        return Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(_configPath)));
    }

    public RemoteWitnessConfigView GetView()
    {
        var dto = TryReadDto();
        if (dto == null)
        {
            return RemoteWitnessConfigView.Unconfigured;
        }

        return new RemoteWitnessConfigView(true, dto.Method, dto.Body, dto.Host, dto.UseProxy, dto.ProxyDisplay);
    }

    public ResolvedRemoteWitnessConfig? TryResolve()
    {
        var dto = TryReadDto();
        if (dto == null)
        {
            return null;
        }

        try
        {
            var url = Encoding.UTF8.GetString(_protector.Unprotect(Convert.FromBase64String(dto.EncryptedUrl), UrlEntropy));
            string? proxyUrl = null;
            if (!string.IsNullOrEmpty(dto.EncryptedProxyUrl))
            {
                proxyUrl = Encoding.UTF8.GetString(_protector.Unprotect(Convert.FromBase64String(dto.EncryptedProxyUrl), UrlEntropy));
            }

            var check = WitnessPolicy.ValidateRemoteConfig(url, dto.Method, dto.Body, proxyUrl);
            if (!check.Ok)
            {
                return null;
            }

            return new ResolvedRemoteWitnessConfig(check.NormalizedUrl!, check.Method!, check.Body!, check.Host!, check.NormalizedProxyUrl, check.ProxyDisplay);
        }
        catch
        {
            return null;
        }
    }

    public RemoteWitnessConfigView Save(WitnessConfigValidation validated)
    {
        var encUrl = Convert.ToBase64String(_protector.Protect(Encoding.UTF8.GetBytes(validated.NormalizedUrl!), UrlEntropy));
        string? encProxy = null;
        if (!string.IsNullOrEmpty(validated.NormalizedProxyUrl))
        {
            encProxy = Convert.ToBase64String(_protector.Protect(Encoding.UTF8.GetBytes(validated.NormalizedProxyUrl), UrlEntropy));
        }

        var dto = new WitnessConfigFileDto
        {
            Version = 1,
            Method = validated.Method!,
            Body = validated.Body!,
            Host = validated.Host!,
            EncryptedUrl = encUrl,
            UseProxy = encProxy != null,
            ProxyDisplay = validated.ProxyDisplay,
            EncryptedProxyUrl = encProxy,
        };

        Directory.CreateDirectory(Path.GetDirectoryName(_configPath)!);
        var tmp = _configPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(dto, JsonOptions), new UTF8Encoding(false));
        File.Move(tmp, _configPath, overwrite: true);
        return new RemoteWitnessConfigView(true, dto.Method, dto.Body, dto.Host, dto.UseProxy, dto.ProxyDisplay);
    }

    public void Clear()
    {
        if (File.Exists(_configPath))
        {
            File.Delete(_configPath);
        }
    }

    private WitnessConfigFileDto? TryReadDto()
    {
        if (!File.Exists(_configPath))
        {
            return null;
        }

        try
        {
            var dto = JsonSerializer.Deserialize<WitnessConfigFileDto>(File.ReadAllText(_configPath), JsonOptions);
            return dto is { Version: 1 } && !string.IsNullOrEmpty(dto.EncryptedUrl) ? dto : null;
        }
        catch
        {
            return null;
        }
    }
}
