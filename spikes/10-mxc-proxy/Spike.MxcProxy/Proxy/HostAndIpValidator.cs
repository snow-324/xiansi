using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Spike.MxcProxy.Proxy;

public static class HostAndIpValidator
{
    private static readonly string[] ReservedLocalSuffixes =
    [
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home.arpa",
    ];

    /// <summary>
    /// 归一化主机名并严格校验端口、禁止所有 IP 字面量（含十进制/八进制/十六进制/缩写/IPv6）与本地保留后缀。
    /// </summary>
    public static bool TryValidateHostAndPort(
        string rawHost,
        int port,
        IReadOnlySet<int> allowedPorts,
        out string normalizedHost,
        out string denyReason)
    {
        normalizedHost = "";
        denyReason = "";

        if (port <= 0 || port > 65535 || !allowedPorts.Contains(port))
        {
            denyReason = $"port_not_allowed:{port}";
            return false;
        }

        if (string.IsNullOrWhiteSpace(rawHost))
        {
            denyReason = "empty_host";
            return false;
        }

        foreach (var ch in rawHost)
        {
            if (char.IsWhiteSpace(ch) || ch < 0x20 || ch == 0x7F || ch == '@' || ch == '/' || ch == '\\' || ch == '?' || ch == '#')
            {
                denyReason = "invalid_host_chars";
                return false;
            }
        }

        // 任何带方括号或冒号的都视为 IPv6 字面量或非法 authority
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

        // 禁止标准 IP 字面量
        if (IPAddress.TryParse(host, out _))
        {
            denyReason = "ip_literal_forbidden:standard";
            return false;
        }

        // 禁止变形 IPv4 字面量（十进制整数 2130706433、十六进制 0x7f000001、八进制 0177.0.0.1、缩写 127.1 等）
        if (IsDeformedIpv4Literal(host))
        {
            denyReason = "ip_literal_forbidden:deformed";
            return false;
        }

        // 禁止单标签主机名（含 localhost）
        if (!host.Contains('.'))
        {
            denyReason = "single_label_or_localhost_forbidden";
            return false;
        }

        // 禁止本地保留后缀
        foreach (var suffix in ReservedLocalSuffixes)
        {
            if (host.EndsWith(suffix, StringComparison.Ordinal))
            {
                denyReason = $"reserved_local_suffix_forbidden:{suffix}";
                return false;
            }
        }

        // 校验 DNS 标签合法性（RFC 1035 / 1123）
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

        // 顶层标签不能为纯数字或 0x 十六进制（二次防御变形 IP）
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
        if (domainSet.Contains(normalizedHost)) return true;
        foreach (var rule in domainSet)
        {
            if (rule.Length == 0) continue;
            if (normalizedHost.EndsWith("." + rule, StringComparison.Ordinal))
                return true;
        }
        return false;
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
                var mapped = address.MapToIPv4();
                if (IsForbiddenIpv4(mapped, out var inner))
                {
                    reason = $"ipv4_mapped:{inner}";
                    return true;
                }
                reason = "";
                return false;
            }

            var b = address.GetAddressBytes();
            // NAT64 64:ff9b::/96 -> 解出嵌入 IPv4 复检
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
                b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
            {
                var embedded = new IPAddress(b.AsSpan(12, 4));
                if (IsForbiddenIpv4(embedded, out var inner))
                {
                    reason = $"nat64:{inner}";
                    return true;
                }
                reason = "";
                return false;
            }

            if (address.Equals(IPAddress.IPv6None) || address.Equals(IPAddress.IPv6Any))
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
            if (b[0] == 0x01 && b[1] == 0x00 && b[2] == 0 && b[3] == 0 &&
                b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0)
            {
                reason = "ipv6_discard_100_64";
                return true;
            }

            reason = "";
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return IsForbiddenIpv4(address, out reason);
        }

        reason = $"unsupported_address_family:{address.AddressFamily}";
        return true;
    }

    public static bool IsFakeIpRange(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = address.GetAddressBytes();
        return b[0] == 198 && (b[1] == 18 || b[1] == 19);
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

        reason = "";
        return false;
    }

    private static bool IsDeformedIpv4Literal(string host)
    {
        var parts = host.Split('.');
        if (parts.Length is < 1 or > 4) return false;
        foreach (var part in parts)
        {
            if (!TryParseCStyleUint(part)) return false;
        }
        return true;
    }

    private static bool TryParseCStyleUint(string s)
    {
        if (string.IsNullOrEmpty(s)) return false;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return s.Length > 2 && ulong.TryParse(s.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out _);
        }
        if (s.Length > 1 && s[0] == '0')
        {
            foreach (var c in s)
            {
                if (c < '0' || c > '7') return false;
            }
            return true;
        }
        return ulong.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out _);
    }
}
