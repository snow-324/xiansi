using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Xiansi.Guard.Policy.Proxy;

/// <summary>
/// 出站代理纯策略层（位于 Xiansi.Guard.Policy 命名空间，保持 100% 行与分支覆盖）：
/// 1. 主机名归一化（大小写、末尾点、非法字符/非 ASCII IDN 拒收）；
/// 2. 端口白名单（默认仅 80 / 443）；
/// 3. 禁止所有 IP 字面量（标准 IPv4/IPv6、十进制整数、八进制、十六进制、缩写、[...]) 与本地保留后缀；
/// 4. 完整 IPv4 / IPv6 SSRF 保留段与 198.18.0.0/15（Mihomo fake-IP）拦截；
/// 5. 按客户端身份（PlatformBrowser / Sandbox / ExploreBrowser）分流白/黑名单。
/// </summary>
public static class ProxyPolicy
{
    public const int MaxDomainRulesPerList = 512;
    public const int MaxAllowedPorts = 16;

    private static readonly string[] ReservedLocalSuffixes =
    [
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home.arpa",
    ];

    public static ProxyPolicyMode ResolveMode(ProxyClientProfile profile) =>
        profile == ProxyClientProfile.PlatformBrowser
            ? ProxyPolicyMode.Allowlist
            : ProxyPolicyMode.Blocklist;

    /// <summary>
    /// 归一化主机名并严格校验端口、禁止所有 IP 字面量与本地保留后缀。
    /// </summary>
    public static bool TryValidateHostAndPort(
        string? rawHost,
        int port,
        IReadOnlySet<int> allowedPorts,
        out string normalizedHost,
        out string denyReason)
    {
        normalizedHost = string.Empty;
        if (port <= 0 || port > 65535 || !allowedPorts.Contains(port))
        {
            denyReason = $"port_not_allowed:{port}";
            return false;
        }

        return TryNormalizeDomain(rawHost, out normalizedHost, out denyReason);
    }

    /// <summary>
    /// 归一化并校验单个公网域名（拒绝空值、非 ASCII/IDN、控制字符、IPv4/IPv6/变形 IP 字面量、单标签主机名与本地保留后缀）。
    /// </summary>
    public static bool TryNormalizeDomain(
        string? rawHost,
        out string normalizedHost,
        out string denyReason)
    {
        normalizedHost = string.Empty;
        denyReason = string.Empty;

        if (string.IsNullOrWhiteSpace(rawHost))
        {
            denyReason = "empty_host";
            return false;
        }

        foreach (var ch in rawHost)
        {
            if (ch <= 0x20 || ch >= 0x7F || ch is '@' or '/' or '\\' or '?' or '#')
            {
                denyReason = "invalid_host_chars";
                return false;
            }
        }

        if (rawHost.Contains('[') || rawHost.Contains(']') || rawHost.Contains(':'))
        {
            denyReason = "ip_literal_forbidden:ipv6";
            return false;
        }

        var host = rawHost.TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0 || host.Length > 253)
        {
            denyReason = "invalid_host_length";
            return false;
        }

        if (IPAddress.TryParse(host, out _))
        {
            denyReason = "ip_literal_forbidden:standard";
            return false;
        }

        if (IsDeformedIpv4Literal(host))
        {
            denyReason = "ip_literal_forbidden:deformed";
            return false;
        }

        if (!host.Contains('.'))
        {
            denyReason = "single_label_or_localhost_forbidden";
            return false;
        }

        foreach (var suffix in ReservedLocalSuffixes)
        {
            if (host.EndsWith(suffix, StringComparison.Ordinal))
            {
                denyReason = $"reserved_local_suffix_forbidden:{suffix}";
                return false;
            }
        }

        var labels = host.Split('.');
        foreach (var label in labels)
        {
            if (label.Length == 0 || label.Length > 63 || label[0] == '-' || label[^1] == '-')
            {
                denyReason = "invalid_dns_label";
                return false;
            }

            foreach (var c in label)
            {
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                {
                    denyReason = "invalid_dns_label_chars";
                    return false;
                }
            }
        }

        if (TryParseCStyleUint(labels[^1]))
        {
            denyReason = "ip_literal_forbidden:numeric_tld";
            return false;
        }

        normalizedHost = host;
        return true;
    }

    public static bool DomainMatches(string normalizedHost, IReadOnlySet<string> domainSet)
    {
        if (domainSet.Contains(normalizedHost))
        {
            return true;
        }

        foreach (var rule in domainSet)
        {
            if (normalizedHost.EndsWith("." + rule, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>按客户端档案与规则集判定出站目标是否允许进入 DNS 解析阶段。</summary>
    public static ProxyTargetDecision EvaluateTarget(
        ProxyClientProfile profile,
        string? rawHost,
        int port,
        ProxyRulesConfig rules)
    {
        var portSet = new HashSet<int>(rules.AllowedPorts);
        if (!TryValidateHostAndPort(rawHost, port, portSet, out var normalizedHost, out var denyReason))
        {
            return new ProxyTargetDecision(false, denyReason, string.Empty, port);
        }

        var mode = ResolveMode(profile);
        if (mode == ProxyPolicyMode.Allowlist)
        {
            var allow = new HashSet<string>(rules.PlatformAllowlist, StringComparer.Ordinal);
            return DomainMatches(normalizedHost, allow)
                ? new ProxyTargetDecision(true, "allowed", normalizedHost, port)
                : new ProxyTargetDecision(false, "domain_not_in_allowlist", normalizedHost, port);
        }

        var block = new HashSet<string>(rules.SandboxBlocklist, StringComparer.Ordinal);
        return DomainMatches(normalizedHost, block)
            ? new ProxyTargetDecision(false, "domain_in_blocklist", normalizedHost, port)
            : new ProxyTargetDecision(true, "allowed", normalizedHost, port);
    }

    /// <summary>
    /// 校验解析出的 IP 地址是否落入任何私网、回环、链路本地、CGNAT、文档段、组播、保留段或 198.18.0.0/15（Mihomo fake-IP）。
    /// </summary>
    public static bool IsForbiddenIp(IPAddress address, out string reason)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                if (IsForbiddenIpv4(address.MapToIPv4(), out var inner))
                {
                    reason = $"ipv4_mapped:{inner}";
                    return true;
                }

                reason = string.Empty;
                return false;
            }

            var b = address.GetAddressBytes();
            if (IsNat64Prefix(b))
            {
                var embedded = new IPAddress(b.AsSpan(12, 4));
                if (IsForbiddenIpv4(embedded, out var inner))
                {
                    reason = $"nat64:{inner}";
                    return true;
                }

                reason = string.Empty;
                return false;
            }

            if (address.Equals(IPAddress.IPv6Any))
            {
                reason = "ipv6_unspecified";
                return true;
            }

            if (IPAddress.IsLoopback(address))
            {
                reason = "ipv6_loopback";
                return true;
            }

            if ((b[0] & 0xFE) == 0xFC)
            {
                reason = "ipv6_ula_fc00_7";
                return true;
            }

            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
            {
                reason = "ipv6_link_local_fe80_10";
                return true;
            }

            if (b[0] == 0xFF)
            {
                reason = "ipv6_multicast_ff00_8";
                return true;
            }

            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
            {
                reason = "ipv6_documentation_2001_db8_32";
                return true;
            }

            if (IsIpv6DiscardPrefix(b))
            {
                reason = "ipv6_discard_100_64";
                return true;
            }

            if (IsIpv6TransitionOrDeprecatedReserved(b, out var extraReason))
            {
                reason = extraReason;
                return true;
            }

            reason = string.Empty;
            return false;
        }

        return IsForbiddenIpv4(address, out reason);
    }

    public static bool IsFakeIpRange(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var b = address.GetAddressBytes();
        return b[0] == 198 && (b[1] == 18 || b[1] == 19);
    }

    /// <summary>校验并归一化代理白/黑名单及端口白名单配置（供 net_proxy.rules.set 与磁盘加载使用）。</summary>
    public static ProxyRulesValidationResult ValidateRulesConfig(
        IReadOnlyList<string>? platformAllowlist,
        IReadOnlyList<string>? sandboxBlocklist,
        IReadOnlyList<int>? allowedPorts)
    {
        if (!TryNormalizeDomainList(platformAllowlist ?? [], "platform_allowlist", out var normAllow, out var err))
        {
            return new ProxyRulesValidationResult(false, err, null);
        }

        if (!TryNormalizeDomainList(sandboxBlocklist ?? [], "sandbox_blocklist", out var normBlock, out err))
        {
            return new ProxyRulesValidationResult(false, err, null);
        }

        var portsInput = allowedPorts ?? [80, 443];
        if (portsInput.Count == 0 || portsInput.Count > MaxAllowedPorts)
        {
            return new ProxyRulesValidationResult(false, "invalid_allowed_ports_count", null);
        }

        var portSet = new SortedSet<int>();
        foreach (var p in portsInput)
        {
            if (p <= 0 || p > 65535)
            {
                return new ProxyRulesValidationResult(false, $"invalid_port:{p}", null);
            }

            portSet.Add(p);
        }

        return new ProxyRulesValidationResult(
            true,
            null,
            new ProxyRulesConfig
            {
                Version = 1,
                PlatformAllowlist = [.. normAllow],
                SandboxBlocklist = [.. normBlock],
                AllowedPorts = [.. portSet],
            });
    }

    private static bool TryNormalizeDomainList(
        IReadOnlyList<string> rawList,
        string fieldName,
        out List<string> normalized,
        out string error)
    {
        normalized = [];
        error = string.Empty;

        if (rawList.Count > MaxDomainRulesPerList)
        {
            error = $"{fieldName}_too_many_items";
            return false;
        }

        var set = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var item in rawList)
        {
            if (!TryNormalizeDomain(item, out var norm, out var reason))
            {
                error = $"{fieldName}:{reason}";
                return false;
            }

            set.Add(norm);
        }

        normalized.AddRange(set);
        return true;
    }

    private static bool IsNat64Prefix(byte[] b) =>
        b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
        b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
        b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0;

    private static bool IsIpv6DiscardPrefix(byte[] b) =>
        b[0] == 0x01 && b[1] == 0x00 && b[2] == 0 && b[3] == 0 &&
        b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0;

    private static bool IsIpv6TransitionOrDeprecatedReserved(byte[] b, out string reason)
    {
        ReadOnlySpan<byte> s = b;
        if (s[..12].SequenceEqual((ReadOnlySpan<byte>)[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        {
            reason = "ipv6_ipv4_compatible_deprecated";
            return true;
        }

        if (s[..2].SequenceEqual((ReadOnlySpan<byte>)[0x20, 0x02]))
        {
            reason = "ipv6_6to4_2002_16";
            return true;
        }

        if (s[..6].SequenceEqual((ReadOnlySpan<byte>)[0x00, 0x64, 0xFF, 0x9B, 0x00, 0x01]))
        {
            reason = "ipv6_nat64_local_64_ff9b_1_48";
            return true;
        }

        if (s[..12].SequenceEqual((ReadOnlySpan<byte>)[0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0]))
        {
            reason = "ipv6_ipv4_translated_rfc2765";
            return true;
        }

        if (s[..4].SequenceEqual((ReadOnlySpan<byte>)[0x20, 0x01, 0x00, 0x00]))
        {
            reason = "ipv6_teredo_2001_0_32";
            return true;
        }

        if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0)
        {
            reason = "ipv6_site_local_fec0_10";
            return true;
        }

        reason = string.Empty;
        return false;
    }

    private static bool IsForbiddenIpv4(IPAddress ipv4, out string reason)
    {
        var b = ipv4.GetAddressBytes();
        if (b[0] == 0) { reason = "0.0.0.0/8"; return true; }
        if (b[0] == 10) { reason = "10.0.0.0/8"; return true; }
        if (b[0] == 100 && (b[1] & 0xC0) == 64) { reason = "100.64.0.0/10_cgnat"; return true; }
        if (b[0] == 127) { reason = "127.0.0.0/8_loopback"; return true; }
        if (b[0] == 169 && b[1] == 254) { reason = "169.254.0.0/16_link_local"; return true; }
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) { reason = "172.16.0.0/12"; return true; }
        if (b[0] == 192 && b[1] == 0 && b[2] == 0) { reason = "192.0.0.0/24"; return true; }
        if (b[0] == 192 && b[1] == 0 && b[2] == 2) { reason = "192.0.2.0/24"; return true; }
        if (b[0] == 192 && b[1] == 168) { reason = "192.168.0.0/16"; return true; }
        if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) { reason = "198.18.0.0/15_benchmark_or_fakeip"; return true; }
        if (b[0] == 198 && b[1] == 51 && b[2] == 100) { reason = "198.51.100.0/24"; return true; }
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) { reason = "203.0.113.0/24"; return true; }
        if (b[0] >= 224 && b[0] <= 239) { reason = "224.0.0.0/4_multicast"; return true; }
        if (b[0] >= 240) { reason = "240.0.0.0/4_reserved"; return true; }

        reason = string.Empty;
        return false;
    }

    private static bool IsDeformedIpv4Literal(string host)
    {
        var parts = host.Split('.');
        if (parts.Length > 4)
        {
            return false;
        }

        foreach (var part in parts)
        {
            if (!TryParseCStyleUint(part))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryParseCStyleUint(string s)
    {
        if (s.Length == 0)
        {
            return false;
        }

        if (s.StartsWith("0x", StringComparison.Ordinal))
        {
            return s.Length > 2 && ulong.TryParse(s.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out _);
        }

        if (s.Length > 1 && s[0] == '0')
        {
            foreach (var c in s)
            {
                if (c < '0' || c > '7')
                {
                    return false;
                }
            }

            return true;
        }

        return ulong.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out _);
    }
}
