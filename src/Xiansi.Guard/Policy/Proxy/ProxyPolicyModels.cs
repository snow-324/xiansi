namespace Xiansi.Guard.Policy.Proxy;

/// <summary>出站代理客户端身份档案（按身份分策略，总方案第 12.7 节 / 第 58 条）。</summary>
public enum ProxyClientProfile
{
    /// <summary>MXC 自由区代码沙箱：走黑名单 + SSRF/内网全拦截。</summary>
    Sandbox = 0,

    /// <summary>探索浏览器（零登录态）：走黑名单 + SSRF/内网全拦截。</summary>
    ExploreBrowser = 1,

    /// <summary>平台浏览器（可靠平台）：严格域名白名单 + SSRF/内网全拦截。</summary>
    PlatformBrowser = 2,
}

/// <summary>代理域名过滤模式。</summary>
public enum ProxyPolicyMode
{
    /// <summary>严格白名单模式（仅放行命中规则的域名及其子域名）。</summary>
    Allowlist = 0,

    /// <summary>黑名单模式（拦截命中规则的域名及其子域名，其余合法公网域名放行）。</summary>
    Blocklist = 1,
}

/// <summary>出站代理策略规则配置（持久化于 net_proxy_rules.json，纳入综合配置哈希）。</summary>
public sealed record ProxyRulesConfig
{
    public int Version { get; init; } = 1;

    /// <summary>平台浏览器允许访问的可靠平台域名白名单（已归一化小写、去末尾点）。</summary>
    public IReadOnlyList<string> PlatformAllowlist { get; init; } = [];

    /// <summary>自由区沙箱与探索浏览器禁止访问的域名黑名单（已归一化小写、去末尾点）。</summary>
    public IReadOnlyList<string> SandboxBlocklist { get; init; } = [];

    /// <summary>允许的出站端口白名单（默认仅 80 / 443）。</summary>
    public IReadOnlyList<int> AllowedPorts { get; init; } = [80, 443];

    public static ProxyRulesConfig Default { get; } = new();
}

/// <summary>出站目标判定结果。</summary>
public sealed record ProxyTargetDecision(
    bool Allowed,
    string Code,
    string NormalizedHost,
    int Port);

/// <summary>代理规则配置校验结果。</summary>
public sealed record ProxyRulesValidationResult(
    bool Ok,
    string? Error,
    ProxyRulesConfig? Normalized);
