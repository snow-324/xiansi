namespace Xiansi.Guard.Policy.VirtualDesktop;

/// <summary>
/// 虚拟桌面纯策略层（位于 Xiansi.Guard.Policy 命名空间，保持 100.0% 行与分支覆盖）：
/// 1. 启动目标与窗口安全门禁（严禁闲思自身、系统安全/提权/注册表/配置/命令行程序）；
/// 2. 快照–动作绑定核对（过期、失配、重放或窗口指纹变更一律返回 stale_snapshot）；
/// 3. 纯 UIA 动作白名单与文本值安全校验（禁止控制字符与超长值）；
/// 4. 自绘/无模式表面统一拒绝 uia_unsupported_surface（绝不降级坐标点击）；
/// 5. 画面流限帧、环形留存清理与 UIA 控件树硬截断。
/// </summary>
public static class VirtualDesktopPolicy
{
    public const string ProvenanceSource = "virtual_desktop";
    public const string CodeAllowed = "allowed";
    public const string CodeStaleSnapshot = "stale_snapshot";
    public const string CodePaused = "vd_paused";
    public const string CodeUiaUnsupported = "uia_unsupported_surface";
    public const string CodeTargetForbidden = "vd_target_forbidden";
    public const string CodeActionNotAllowed = "vd_action_not_allowed";
    public const string CodeInvalidValue = "vd_invalid_value";
    public const string CodeElementNotFound = "vd_element_not_found";
    public const string CodeFrameRateLimited = "vd_frame_rate_limited";
    public const int MaxArgumentsLength = 2048;

    private static readonly HashSet<string> ForbiddenProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "xiansi",
        "regedit",
        "regedt32",
        "reg",
        "mmc",
        "taskmgr",
        "control",
        "ms-settings",
        "systemsettings",
        "cmd",
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "msiexec",
        "runas",
        "consent",
        "secpol",
        "gpedit",
        "lusrmgr",
        "services",
        "compmgmt",
        "diskmgmt",
        "devmgmt",
        "eventvwr",
        "netsh",
        "sc",
        "bcdedit",
        "takeown",
        "icacls",
        "schtasks",
        "certmgr",
        "certlm",
        "explorer",
        "sethc",
        "utilman",
    };

    private static readonly string[] ForbiddenTitleFragments =
    [
        "闲思",
        "xiansi",
        "用户帐户控制",
        "user account control",
        "注册表编辑器",
        "registry editor",
        "任务管理器",
        "task manager",
        "windows 安全中心",
        "windows security",
    ];

    /// <summary>校验要启动的 GUI 程序路径与参数是否允许在隐藏桌面运行。</summary>
    public static VirtualDesktopPolicyDecision EvaluateLaunchTarget(string? rawAppPath, string? arguments)
    {
        if (string.IsNullOrWhiteSpace(rawAppPath))
        {
            return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
        }

        var trimmedPath = rawAppPath.Trim();
        if (ContainsControlChars(trimmedPath))
        {
            return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
        }

        if (arguments != null)
        {
            if (arguments.Length > MaxArgumentsLength || ContainsControlChars(arguments))
            {
                return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
            }
        }

        if (PathSyntax.TryParse(trimmedPath, out var parsed) != null)
        {
            return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
        }

        var normalized = parsed!.ToString();
        if (!normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
        }

        var exeStem = Path.GetFileNameWithoutExtension(normalized);
        if (IsForbiddenProcessName(exeStem))
        {
            return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
        }

        return new VirtualDesktopPolicyDecision(true, CodeAllowed, normalized);
    }

    /// <summary>校验当前目标窗口所属进程与标题是否属于闲思自身或系统安全/提权敏感窗口。</summary>
    public static VirtualDesktopPolicyDecision EvaluateWindowTarget(string? processName, string? windowTitle)
    {
        if (!string.IsNullOrWhiteSpace(processName))
        {
            var stem = Path.GetFileNameWithoutExtension(processName.Trim());
            if (IsForbiddenProcessName(stem))
            {
                return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
            }
        }

        if (!string.IsNullOrWhiteSpace(windowTitle))
        {
            foreach (var fragment in ForbiddenTitleFragments)
            {
                if (windowTitle.Contains(fragment, StringComparison.OrdinalIgnoreCase))
                {
                    return new VirtualDesktopPolicyDecision(false, CodeTargetForbidden);
                }
            }
        }

        return new VirtualDesktopPolicyDecision(true, CodeAllowed);
    }

    /// <summary>校验 UIA 动作白名单与输入值合法性（禁止控制字符注入与超长文本）。</summary>
    public static VirtualDesktopPolicyDecision EvaluateAction(
        string? rawAction,
        string? value,
        VirtualDesktopLimits limits,
        out VirtualDesktopActionKind actionKind)
    {
        actionKind = default;
        if (!TryParseActionKind(rawAction, out actionKind))
        {
            return new VirtualDesktopPolicyDecision(false, CodeActionNotAllowed);
        }

        if (actionKind == VirtualDesktopActionKind.SetValue)
        {
            if (value == null || value.Length > limits.MaxActionValueLength || ContainsControlChars(value))
            {
                return new VirtualDesktopPolicyDecision(false, CodeInvalidValue);
            }

            return new VirtualDesktopPolicyDecision(true, CodeAllowed, value);
        }

        if (!string.IsNullOrEmpty(value))
        {
            return new VirtualDesktopPolicyDecision(false, CodeInvalidValue);
        }

        return new VirtualDesktopPolicyDecision(true, CodeAllowed);
    }

    /// <summary>核对快照–动作绑定：超时、已被新快照取代、窗口指纹变动一律返回 stale_snapshot。</summary>
    public static VirtualDesktopPolicyDecision EvaluateSnapshotBinding(
        VirtualDesktopSnapshotState? latest,
        string? requestedSnapshotId,
        string? currentWindowFingerprint,
        string? elementId,
        DateTimeOffset now,
        VirtualDesktopLimits limits)
    {
        if (latest == null || string.IsNullOrWhiteSpace(requestedSnapshotId))
        {
            return new VirtualDesktopPolicyDecision(false, CodeStaleSnapshot);
        }

        if (!string.Equals(latest.SnapshotId, requestedSnapshotId.Trim(), StringComparison.Ordinal))
        {
            return new VirtualDesktopPolicyDecision(false, CodeStaleSnapshot);
        }

        var age = now - latest.IssuedAt;
        if (age < TimeSpan.Zero || age > limits.SnapshotTtl)
        {
            return new VirtualDesktopPolicyDecision(false, CodeStaleSnapshot);
        }

        if (string.IsNullOrWhiteSpace(currentWindowFingerprint)
            || !string.Equals(latest.WindowFingerprint, currentWindowFingerprint, StringComparison.Ordinal))
        {
            return new VirtualDesktopPolicyDecision(false, CodeStaleSnapshot);
        }

        if (string.IsNullOrWhiteSpace(elementId) || !latest.ElementIds.Contains(elementId.Trim()))
        {
            return new VirtualDesktopPolicyDecision(false, CodeElementNotFound);
        }

        return new VirtualDesktopPolicyDecision(true, CodeAllowed, elementId.Trim());
    }

    /// <summary>判定 UIA 控件树是否属于自绘/无控件表面（为空即拒绝 uia_unsupported_surface）。</summary>
    public static VirtualDesktopPolicyDecision EvaluateUiaSurface(int discoveredNodeCount) =>
        discoveredNodeCount > 0
            ? new VirtualDesktopPolicyDecision(true, CodeAllowed)
            : new VirtualDesktopPolicyDecision(false, CodeUiaUnsupported);

    /// <summary>判定目标控件是否支持所请求的 UIA Pattern；不支持统一返回 uia_unsupported_surface。</summary>
    public static VirtualDesktopPolicyDecision EvaluatePatternSupport(
        VirtualDesktopActionKind action,
        IReadOnlyList<string>? supportedPatterns)
    {
        var required = RequiredPatternName(action);
        if (supportedPatterns != null)
        {
            foreach (var p in supportedPatterns)
            {
                if (string.Equals(p, required, StringComparison.OrdinalIgnoreCase))
                {
                    return new VirtualDesktopPolicyDecision(true, CodeAllowed, required);
                }
            }
        }

        return new VirtualDesktopPolicyDecision(false, CodeUiaUnsupported);
    }

    /// <summary>抓帧最小间隔限流判定。</summary>
    public static VirtualDesktopFrameRateDecision EvaluateFrameRate(
        DateTimeOffset now,
        DateTimeOffset? lastFrameAt,
        VirtualDesktopLimits limits)
    {
        if (lastFrameAt.HasValue)
        {
            var elapsed = now - lastFrameAt.Value;
            if (elapsed < limits.MinFrameInterval)
            {
                var retryAfter = elapsed < TimeSpan.Zero ? limits.MinFrameInterval : limits.MinFrameInterval - elapsed;
                return new VirtualDesktopFrameRateDecision(false, CodeFrameRateLimited, retryAfter);
            }
        }

        return new VirtualDesktopFrameRateDecision(true, CodeAllowed, TimeSpan.Zero);
    }

    /// <summary>按环形留存上限选出需要淘汰清理的最旧帧文件路径。</summary>
    public static IReadOnlyList<string> SelectFramesToEvict(
        IReadOnlyList<string> orderedFramePaths,
        VirtualDesktopLimits limits)
    {
        var maxRetained = limits.MaxRetainedFrames < 1 ? 1 : limits.MaxRetainedFrames;
        if (orderedFramePaths.Count <= maxRetained)
        {
            return [];
        }

        var removeCount = orderedFramePaths.Count - maxRetained;
        var result = new string[removeCount];
        for (var i = 0; i < removeCount; i++)
        {
            result[i] = orderedFramePaths[i];
        }

        return result;
    }

    /// <summary>对窗口标题或控件文本执行硬截断。</summary>
    public static VirtualDesktopTextTruncation TruncateText(string? raw, int maxLength)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return new VirtualDesktopTextTruncation(string.Empty, false, 0);
        }

        var effectiveMax = maxLength < 1 ? 1 : maxLength;
        if (raw.Length <= effectiveMax)
        {
            return new VirtualDesktopTextTruncation(raw, false, raw.Length);
        }

        return new VirtualDesktopTextTruncation(raw[..effectiveMax], true, raw.Length);
    }

    /// <summary>对 UIA 控件树执行节点数与单节点文本硬截断，防止超大控件树撑爆上下文。</summary>
    public static VirtualDesktopUiaTreeTruncation TruncateUiaTree(
        IReadOnlyList<VirtualDesktopUiaNode>? nodes,
        VirtualDesktopLimits limits)
    {
        if (nodes == null || nodes.Count == 0)
        {
            return new VirtualDesktopUiaTreeTruncation([], false, 0);
        }

        var maxNodes = limits.MaxUiaNodes < 1 ? 1 : limits.MaxUiaNodes;
        var truncated = nodes.Count > maxNodes;
        var take = truncated ? maxNodes : nodes.Count;
        var output = new VirtualDesktopUiaNode[take];
        for (var i = 0; i < take; i++)
        {
            var n = nodes[i];
            output[i] = n with
            {
                AutomationId = TruncateText(n.AutomationId, limits.MaxNodeTextLength).Text,
                Name = TruncateText(n.Name, limits.MaxNodeTextLength).Text,
            };
        }

        return new VirtualDesktopUiaTreeTruncation(output, truncated, nodes.Count);
    }

    public static string RequiredPatternName(VirtualDesktopActionKind action) => action switch
    {
        VirtualDesktopActionKind.Invoke => "invoke",
        VirtualDesktopActionKind.SetValue => "value",
        VirtualDesktopActionKind.Toggle => "toggle",
        _ => "selection_item",
    };

    private static bool TryParseActionKind(string? raw, out VirtualDesktopActionKind kind)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            kind = default;
            return false;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "invoke":
                kind = VirtualDesktopActionKind.Invoke;
                return true;
            case "set_value":
                kind = VirtualDesktopActionKind.SetValue;
                return true;
            case "toggle":
                kind = VirtualDesktopActionKind.Toggle;
                return true;
            case "select":
                kind = VirtualDesktopActionKind.Select;
                return true;
            default:
                kind = default;
                return false;
        }
    }

    private static bool IsForbiddenProcessName(string stem) =>
        stem.StartsWith("xiansi.", StringComparison.OrdinalIgnoreCase)
        || ForbiddenProcessNames.Contains(stem);

    private static bool ContainsControlChars(string text)
    {
        foreach (var ch in text)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }

        return false;
    }
}
