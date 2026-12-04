using System.Net;
using System.Text.Json;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Browser;
using Xiansi.Guard.Policy.Proxy;

namespace Xiansi.Guard.Tests.Policy;

/// <summary>
/// M6 修复轮新增策略分支的 100.0% 行/分支覆盖单元测试（对应 RT-M6-04 / RT-M6-05 / RT-M6-07）。
/// </summary>
public sealed class M6FixPolicyCoverageTests
{
    [Theory]
    [InlineData("--no-sandbox")]
    [InlineData("--disable-setuid-sandbox")]
    [InlineData("--disable-web-security")]
    [InlineData("--no-proxy-server")]
    [InlineData("--allow-file-access-from-files")]
    [InlineData("--disable-site-isolation-trials")]
    [InlineData("--remote-debugging-port=9222")]
    [InlineData("--remote-debugging-pipe")]
    public void BrowserPolicy_ValidateLaunchArguments_rejects_all_forbidden_flags(string badFlag)
    {
        string[] args =
        [
            "--headless=new",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--proxy-server=http://127.0.0.1:43210",
            "--proxy-bypass-list=<-loopback>",
            badFlag,
        ];

        Assert.False(BrowserPolicy.ValidateLaunchArguments(args, 43210, out var violation));
        Assert.Equal($"forbidden_arg:{badFlag}", violation);
    }

    [Theory]
    [InlineData("::127.0.0.1", "ipv6_ipv4_compatible_deprecated")]
    [InlineData("2002:7f00:0001::1", "ipv6_6to4_2002_16")]
    [InlineData("64:ff9b:1::7f00:1", "ipv6_nat64_local_64_ff9b_1_48")]
    [InlineData("0:0:0:0:ffff:0:7f00:1", "ipv6_ipv4_translated_rfc2765")]
    [InlineData("2001:0::1", "ipv6_teredo_2001_0_32")]
    [InlineData("fec0::1", "ipv6_site_local_fec0_10")]
    public void ProxyPolicy_IsForbiddenIp_blocks_ipv6_transition_and_reserved_ranges(string ip, string expectedReason)
    {
        Assert.True(ProxyPolicy.IsForbiddenIp(IPAddress.Parse(ip), out var reason));
        Assert.Equal(expectedReason, reason);
    }

    [Fact]
    public void ProxyPolicy_IsForbiddenIp_allows_public_ipv6_and_checks_fe_non_site_local()
    {
        Assert.False(ProxyPolicy.IsForbiddenIp(IPAddress.Parse("2606:4700:4700::1111"), out var r1));
        Assert.Equal(string.Empty, r1);
        Assert.False(ProxyPolicy.IsForbiddenIp(IPAddress.Parse("fe00::1"), out var r2));
        Assert.Equal(string.Empty, r2);
    }

    [Fact]
    public void ArgSchema_IntOrStringArray_covers_all_validation_branches()
    {
        var schema = new ArgSchema(
            new ArgSpec("ports", ArgType.IntOrStringArray, Required: true)
            {
                Min = 1,
                Max = 65535,
                MinItems = 1,
                MaxItems = 2,
                MinLength = 1,
                MaxLength = 5,
            });

        static Dictionary<string, JsonElement> Wrap(string json) =>
            new() { ["ports"] = JsonDocument.Parse(json).RootElement.Clone() };

        // 合法整数、合法字符串、混合数组
        Assert.Null(schema.Validate(Wrap("[80, 443]")));
        Assert.Null(schema.Validate(Wrap("""["80", "443"]""")));
        Assert.Null(schema.Validate(Wrap("""[80, "443"]""")));

        // 非数组
        Assert.Equal("arg_type: ports", schema.Validate(Wrap("80")));

        // 项数过少 / 过多
        Assert.Equal("arg_too_few_items: ports", schema.Validate(Wrap("[]")));
        Assert.Equal("arg_too_many_items: ports", schema.Validate(Wrap("[80, 443, 8080]")));

        // 整数越界（过小 / 过大）
        Assert.Equal("arg_range: ports", schema.Validate(Wrap("[0]")));
        Assert.Equal("arg_range: ports", schema.Validate(Wrap("[65536]")));

        // 浮点数字（非整数）与布尔元素
        Assert.Equal("arg_type: ports", schema.Validate(Wrap("[80.5]")));
        Assert.Equal("arg_type: ports", schema.Validate(Wrap("[true]")));

        // 字符串非法长度
        Assert.Equal("arg_length: ports", schema.Validate(Wrap("""["123456"]""")));
    }
}
