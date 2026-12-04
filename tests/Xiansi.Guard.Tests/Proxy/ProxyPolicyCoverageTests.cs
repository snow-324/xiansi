using System.Net;
using Xiansi.Guard.Policy.Proxy;
using Xunit;

namespace Xiansi.Guard.Tests.Proxy;

/// <summary>
/// 出站代理纯策略层（Xiansi.Guard.Policy.Proxy）100% 行与分支覆盖测试。
/// </summary>
public sealed class ProxyPolicyCoverageTests
{
    private static readonly HashSet<int> DefaultPorts = [80, 443];

    [Theory]
    [InlineData(ProxyClientProfile.PlatformBrowser, ProxyPolicyMode.Allowlist)]
    [InlineData(ProxyClientProfile.Sandbox, ProxyPolicyMode.Blocklist)]
    [InlineData(ProxyClientProfile.ExploreBrowser, ProxyPolicyMode.Blocklist)]
    public void ResolveMode_maps_client_profiles(ProxyClientProfile profile, ProxyPolicyMode expected)
    {
        Assert.Equal(expected, ProxyPolicy.ResolveMode(profile));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    [InlineData(8080)]
    [InlineData(7897)]
    public void TryValidateHostAndPort_rejects_disallowed_ports(int port)
    {
        Assert.False(ProxyPolicy.TryValidateHostAndPort("example.com", port, DefaultPorts, out var host, out var reason));
        Assert.Equal(string.Empty, host);
        Assert.StartsWith("port_not_allowed:", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void TryValidateHostAndPort_accepts_valid_host_and_port()
    {
        Assert.True(ProxyPolicy.TryValidateHostAndPort("EXAMPLE.COM.", 443, DefaultPorts, out var host, out var reason));
        Assert.Equal("example.com", host);
        Assert.Equal(string.Empty, reason);
    }

    [Theory]
    [InlineData(null, "empty_host")]
    [InlineData("", "empty_host")]
    [InlineData("   ", "empty_host")]
    [InlineData("a b.com", "invalid_host_chars")]
    [InlineData("a\tb.com", "invalid_host_chars")]
    [InlineData("a\x7fb.com", "invalid_host_chars")]
    [InlineData("中文.example.com", "invalid_host_chars")]
    [InlineData("user@example.com", "invalid_host_chars")]
    [InlineData("example.com/path", "invalid_host_chars")]
    [InlineData("example.com\\path", "invalid_host_chars")]
    [InlineData("example.com?q=1", "invalid_host_chars")]
    [InlineData("example.com#frag", "invalid_host_chars")]
    [InlineData("[::1]", "ip_literal_forbidden:ipv6")]
    [InlineData("foo]bar.com", "ip_literal_forbidden:ipv6")]
    [InlineData("example.com:443", "ip_literal_forbidden:ipv6")]
    [InlineData("...", "invalid_host_length")]
    [InlineData("127.0.0.1", "ip_literal_forbidden:standard")]
    [InlineData("169.254.169.254", "ip_literal_forbidden:standard")]
    [InlineData("192.168.1.1", "ip_literal_forbidden:standard")]
    [InlineData("10.0.0.1", "ip_literal_forbidden:standard")]
    [InlineData("198.18.0.1", "ip_literal_forbidden:standard")]
    [InlineData("2130706433", "ip_literal_forbidden:standard")]
    [InlineData("0x7f000001", "ip_literal_forbidden:standard")]
    [InlineData("0177.0.0.1", "ip_literal_forbidden:standard")]
    [InlineData("127.1", "ip_literal_forbidden:standard")]
    [InlineData("999.999.999.999", "ip_literal_forbidden:deformed")]
    [InlineData("0x100000000", "ip_literal_forbidden:deformed")]
    [InlineData("localhost", "single_label_or_localhost_forbidden")]
    [InlineData("intranet", "single_label_or_localhost_forbidden")]
    [InlineData("a.localhost", "reserved_local_suffix_forbidden:.localhost")]
    [InlineData("foo.local", "reserved_local_suffix_forbidden:.local")]
    [InlineData("svc.internal", "reserved_local_suffix_forbidden:.internal")]
    [InlineData("nas.lan", "reserved_local_suffix_forbidden:.lan")]
    [InlineData("router.home.arpa", "reserved_local_suffix_forbidden:.home.arpa")]
    [InlineData("a..b.com", "invalid_dns_label")]
    [InlineData("-bad.example.com", "invalid_dns_label")]
    [InlineData("bad-.example.com", "invalid_dns_label")]
    [InlineData("bad_name.example.com", "invalid_dns_label_chars")]
    [InlineData("bad{name.example.com", "invalid_dns_label_chars")]
    [InlineData("bad!name.example.com", "invalid_dns_label_chars")]
    [InlineData("foo.123", "ip_literal_forbidden:numeric_tld")]
    [InlineData("foo.0x10", "ip_literal_forbidden:numeric_tld")]
    [InlineData("foo.0177", "ip_literal_forbidden:numeric_tld")]
    [InlineData("foo.0", "ip_literal_forbidden:numeric_tld")]
    public void TryNormalizeDomain_rejects_invalid_and_ssrf_hosts(string? raw, string expectedReason)
    {
        Assert.False(ProxyPolicy.TryNormalizeDomain(raw, out var host, out var reason));
        Assert.Equal(string.Empty, host);
        Assert.Equal(expectedReason, reason);
    }

    [Fact]
    public void TryNormalizeDomain_rejects_overlong_host_and_label_and_accepts_edge_non_ip_labels()
    {
        var tooLongHost = string.Join('.', Enumerable.Repeat(new string('a', 50), 6));
        Assert.False(ProxyPolicy.TryNormalizeDomain(tooLongHost, out _, out var r1));
        Assert.Equal("invalid_host_length", r1);

        var tooLongLabel = new string('a', 64) + ".com";
        Assert.False(ProxyPolicy.TryNormalizeDomain(tooLongLabel, out _, out var r2));
        Assert.Equal("invalid_dns_label", r2);

        Assert.True(ProxyPolicy.TryNormalizeDomain("0.0-1.0189.0x.0xzz.a-1.example.com.", out var norm, out _));
        Assert.Equal("0.0-1.0189.0x.0xzz.a-1.example.com", norm);

        // 4 段内测试 0-1（八进制里命中 c < '0'）、0189（八进制里命中 c > '7'）、0x（长度=2）与 0xzz（非法十六进制）
        Assert.True(ProxyPolicy.TryNormalizeDomain("0-1.0189.example.com", out _, out _));
        Assert.True(ProxyPolicy.TryNormalizeDomain("0x.example.com", out _, out _));
        Assert.True(ProxyPolicy.TryNormalizeDomain("0xzz.example.com", out _, out _));

        Assert.False(ProxyPolicy.TryNormalizeDomain(".example.com", out _, out var r3));
        Assert.Equal("invalid_dns_label", r3);
    }

    [Fact]
    public void DomainMatches_and_EvaluateTarget_enforce_allowlist_and_blocklist()
    {
        var rules = new ProxyRulesConfig
        {
            PlatformAllowlist = ["github.com"],
            SandboxBlocklist = ["blocked.example.com"],
            AllowedPorts = [80, 443],
        };

        var pAllowExact = ProxyPolicy.EvaluateTarget(ProxyClientProfile.PlatformBrowser, "GITHUB.COM.", 443, rules);
        Assert.True(pAllowExact.Allowed);
        Assert.Equal("github.com", pAllowExact.NormalizedHost);

        var pAllowSub = ProxyPolicy.EvaluateTarget(ProxyClientProfile.PlatformBrowser, "api.github.com", 443, rules);
        Assert.True(pAllowSub.Allowed);

        var pDenySuffixTrick = ProxyPolicy.EvaluateTarget(ProxyClientProfile.PlatformBrowser, "evilgithub.com", 443, rules);
        Assert.False(pDenySuffixTrick.Allowed);
        Assert.Equal("domain_not_in_allowlist", pDenySuffixTrick.Code);

        var sDeny = ProxyPolicy.EvaluateTarget(ProxyClientProfile.Sandbox, "sub.blocked.example.com", 80, rules);
        Assert.False(sDeny.Allowed);
        Assert.Equal("domain_in_blocklist", sDeny.Code);

        var sAllow = ProxyPolicy.EvaluateTarget(ProxyClientProfile.ExploreBrowser, "pypi.org", 443, rules);
        Assert.True(sAllow.Allowed);
        Assert.Equal("allowed", sAllow.Code);

        var badPort = ProxyPolicy.EvaluateTarget(ProxyClientProfile.Sandbox, "pypi.org", 22, rules);
        Assert.False(badPort.Allowed);
        Assert.Equal("port_not_allowed:22", badPort.Code);
    }

    [Theory]
    [InlineData("0.0.0.1", true, "0.0.0.0/8")]
    [InlineData("10.0.0.1", true, "10.0.0.0/8")]
    [InlineData("100.64.0.1", true, "100.64.0.0/10_cgnat")]
    [InlineData("100.63.0.1", false, "")]
    [InlineData("127.0.0.1", true, "127.0.0.0/8_loopback")]
    [InlineData("169.254.169.254", true, "169.254.0.0/16_link_local")]
    [InlineData("169.253.0.1", false, "")]
    [InlineData("172.16.0.1", true, "172.16.0.0/12")]
    [InlineData("172.15.0.1", false, "")]
    [InlineData("172.32.0.1", false, "")]
    [InlineData("192.0.0.1", true, "192.0.0.0/24")]
    [InlineData("192.0.2.1", true, "192.0.2.0/24")]
    [InlineData("192.0.1.1", false, "")]
    [InlineData("192.1.0.1", false, "")]
    [InlineData("192.168.1.1", true, "192.168.0.0/16")]
    [InlineData("198.18.0.1", true, "198.18.0.0/15_benchmark_or_fakeip")]
    [InlineData("198.19.255.254", true, "198.18.0.0/15_benchmark_or_fakeip")]
    [InlineData("198.20.0.1", false, "")]
    [InlineData("198.51.100.1", true, "198.51.100.0/24")]
    [InlineData("198.51.99.1", false, "")]
    [InlineData("203.0.113.1", true, "203.0.113.0/24")]
    [InlineData("203.0.112.1", false, "")]
    [InlineData("203.1.113.1", false, "")]
    [InlineData("224.0.0.1", true, "224.0.0.0/4_multicast")]
    [InlineData("240.0.0.1", true, "240.0.0.0/4_reserved")]
    [InlineData("93.184.216.34", false, "")]
    [InlineData("::ffff:127.0.0.1", true, "ipv4_mapped:127.0.0.0/8_loopback")]
    [InlineData("::ffff:93.184.216.34", false, "")]
    [InlineData("64:ff9b::127.0.0.1", true, "nat64:127.0.0.0/8_loopback")]
    [InlineData("64:ff9b::93.184.216.34", false, "")]
    [InlineData("::", true, "ipv6_unspecified")]
    [InlineData("::1", true, "ipv6_loopback")]
    [InlineData("fc00::1", true, "ipv6_ula_fc00_7")]
    [InlineData("fd12::1", true, "ipv6_ula_fc00_7")]
    [InlineData("fe80::1", true, "ipv6_link_local_fe80_10")]
    [InlineData("fe00::1", false, "")]
    [InlineData("ff02::1", true, "ipv6_multicast_ff00_8")]
    [InlineData("2001:db8::1", true, "ipv6_documentation_2001_db8_32")]
    [InlineData("2001:db9::1", false, "")]
    [InlineData("2001:cb8::1", false, "")]
    [InlineData("2002:db8::1", true, "ipv6_6to4_2002_16")]
    [InlineData("2003:db8::1", false, "")]
    [InlineData("100::1", true, "ipv6_discard_100_64")]
    [InlineData("2606:2800:220:1:248:1893:25c8:1946", false, "")]
    public void IsForbiddenIp_covers_all_ipv4_and_ipv6_ssrf_ranges(string ipText, bool expectedForbidden, string expectedReason)
    {
        var ip = IPAddress.Parse(ipText);
        var forbidden = ProxyPolicy.IsForbiddenIp(ip, out var reason);
        Assert.Equal(expectedForbidden, forbidden);
        Assert.Equal(expectedReason, reason);
    }

    [Fact]
    public void IsForbiddenIp_covers_all_nat64_and_discard_prefix_byte_branches()
    {
        byte[] nat64Base = [0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 93, 184, 216, 34];
        for (int i = 0; i < 12; i++)
        {
            var mutated = (byte[])nat64Base.Clone();
            mutated[i] = (byte)(mutated[i] ^ 0x02);
            Assert.False(ProxyPolicy.IsForbiddenIp(new IPAddress(mutated), out _));
        }

        byte[] discardBase = [0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        for (int i = 0; i < 8; i++)
        {
            var mutated = (byte[])discardBase.Clone();
            mutated[i] = (byte)(mutated[i] ^ 0x02);
            Assert.False(ProxyPolicy.IsForbiddenIp(new IPAddress(mutated), out _));
        }
    }

    [Theory]
    [InlineData("198.18.0.1", true)]
    [InlineData("198.19.12.34", true)]
    [InlineData("198.20.0.1", false)]
    [InlineData("93.184.216.34", false)]
    [InlineData("::ffff:198.18.0.5", true)]
    [InlineData("::ffff:93.184.216.34", false)]
    [InlineData("2606:2800:220:1::1", false)]
    public void IsFakeIpRange_detects_mihomo_fake_ip(string ipText, bool expected)
    {
        Assert.Equal(expected, ProxyPolicy.IsFakeIpRange(IPAddress.Parse(ipText)));
    }

    [Fact]
    public void ValidateRulesConfig_covers_defaults_normalization_and_errors()
    {
        var def = ProxyPolicy.ValidateRulesConfig(null, null, null);
        Assert.True(def.Ok);
        Assert.Equal([80, 443], def.Normalized!.AllowedPorts);

        var ok = ProxyPolicy.ValidateRulesConfig(
            ["GITHUB.COM.", "github.com", "pypi.org"],
            ["EVIL.EXAMPLE.COM."],
            [443, 80, 443]);
        Assert.True(ok.Ok);
        Assert.Equal(["github.com", "pypi.org"], ok.Normalized!.PlatformAllowlist);
        Assert.Equal(["evil.example.com"], ok.Normalized.SandboxBlocklist);
        Assert.Equal([80, 443], ok.Normalized.AllowedPorts);

        var tooManyAllow = Enumerable.Range(0, ProxyPolicy.MaxDomainRulesPerList + 1).Select(i => $"a{i}.example.com").ToList();
        Assert.False(ProxyPolicy.ValidateRulesConfig(tooManyAllow, [], [443]).Ok);
        Assert.False(ProxyPolicy.ValidateRulesConfig(["127.0.0.1"], [], [443]).Ok);
        Assert.False(ProxyPolicy.ValidateRulesConfig([], ["localhost"], [443]).Ok);
        Assert.False(ProxyPolicy.ValidateRulesConfig([], [], []).Ok);
        Assert.False(ProxyPolicy.ValidateRulesConfig([], [], Enumerable.Range(1, ProxyPolicy.MaxAllowedPorts + 1).ToList()).Ok);
        Assert.False(ProxyPolicy.ValidateRulesConfig([], [], [0]).Ok);
        Assert.False(ProxyPolicy.ValidateRulesConfig([], [], [70000]).Ok);
    }
}
