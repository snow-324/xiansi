using Xiansi.Guard.Policy.VirtualDesktop;
using Xunit;

namespace Xiansi.Guard.Tests.VirtualDesktop;

/// <summary>
/// 虚拟桌面纯策略层（Xiansi.Guard.Policy.VirtualDesktop）100.0% 行与分支覆盖测试。
/// </summary>
public sealed class VirtualDesktopPolicyCoverageTests
{
    [Fact]
    public void EvaluateLaunchTarget_covers_all_allow_and_deny_branches()
    {
        // 空或空白
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget(null, null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("   ", null).Allowed);

        // 路径含控制字符（< 0x20 与 0x7F）
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\a\nb.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\a\u007Fb.exe", null).Allowed);

        // 参数超长或含控制字符
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\demo.exe", new string('a', VirtualDesktopPolicy.MaxArgumentsLength + 1)).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\demo.exe", "--arg\0x").Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\demo.exe", "--arg\u007F").Allowed);

        // 非法路径语法（相对路径、UNC）
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("relative\\demo.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("\\\\server\\share\\demo.exe", null).Allowed);

        // 非 .exe 扩展名
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\script.ps1", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Apps\\script.bat", null).Allowed);

        // 禁用进程名：闲思自身前缀、系统提权/配置/命令行工具
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("D:\\Xiansi\\Xiansi.Guard.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("D:\\Xiansi\\xiansi.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Windows\\regedit.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Windows\\System32\\taskmgr.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Windows\\System32\\cmd.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", null).Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Windows\\System32\\mmc.exe", null).Allowed);

        // 合法无害 GUI 程序（含合法参数）
        var ok = VirtualDesktopPolicy.EvaluateLaunchTarget("C:\\Windows\\System32\\notepad.exe", "--safe");
        Assert.True(ok.Allowed);
        Assert.Equal(VirtualDesktopPolicy.CodeAllowed, ok.Code);
        Assert.Equal("C:\\Windows\\System32\\notepad.exe", ok.NormalizedValue);
    }

    [Fact]
    public void EvaluateWindowTarget_covers_process_and_title_guards()
    {
        // 空值与正常窗口放行
        Assert.True(VirtualDesktopPolicy.EvaluateWindowTarget(null, null).Allowed);
        Assert.True(VirtualDesktopPolicy.EvaluateWindowTarget("notepad", "无标题 - 记事本").Allowed);

        // 禁用进程名（含 .exe 后缀与无后缀）
        Assert.False(VirtualDesktopPolicy.EvaluateWindowTarget("Xiansi.Shell.exe", "任意标题").Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateWindowTarget("regedit", "任意标题").Allowed);

        // 禁用敏感标题关键词
        Assert.False(VirtualDesktopPolicy.EvaluateWindowTarget("app", "闲思控制台").Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateWindowTarget("app", "User Account Control").Allowed);
        Assert.False(VirtualDesktopPolicy.EvaluateWindowTarget("app", "注册表编辑器").Allowed);
    }

    [Fact]
    public void EvaluateAction_covers_whitelist_and_value_constraints()
    {
        var limits = VirtualDesktopLimits.Default with { MaxActionValueLength = 10 };

        // 空或非白名单动作
        Assert.Equal(VirtualDesktopPolicy.CodeActionNotAllowed, VirtualDesktopPolicy.EvaluateAction(null, null, limits, out _).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeActionNotAllowed, VirtualDesktopPolicy.EvaluateAction("  ", null, limits, out _).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeActionNotAllowed, VirtualDesktopPolicy.EvaluateAction("click_xy", null, limits, out _).Code);

        // invoke / toggle / select 正常放行与多余 value 拒绝
        Assert.True(VirtualDesktopPolicy.EvaluateAction("INVOKE", null, limits, out var k1).Allowed);
        Assert.Equal(VirtualDesktopActionKind.Invoke, k1);
        Assert.Equal(VirtualDesktopPolicy.CodeInvalidValue, VirtualDesktopPolicy.EvaluateAction("invoke", "extra", limits, out _).Code);

        Assert.True(VirtualDesktopPolicy.EvaluateAction("toggle", "", limits, out var k2).Allowed);
        Assert.Equal(VirtualDesktopActionKind.Toggle, k2);

        Assert.True(VirtualDesktopPolicy.EvaluateAction("select", null, limits, out var k3).Allowed);
        Assert.Equal(VirtualDesktopActionKind.Select, k3);

        // set_value：null / 超长 / 控制字符拒绝，合法字符串放行
        Assert.Equal(VirtualDesktopPolicy.CodeInvalidValue, VirtualDesktopPolicy.EvaluateAction("set_value", null, limits, out _).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeInvalidValue, VirtualDesktopPolicy.EvaluateAction("set_value", new string('x', 11), limits, out _).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeInvalidValue, VirtualDesktopPolicy.EvaluateAction("set_value", "ab\ncd", limits, out _).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeInvalidValue, VirtualDesktopPolicy.EvaluateAction("set_value", "ab\u007Fcd", limits, out _).Code);

        var ok = VirtualDesktopPolicy.EvaluateAction("set_value", "hello", limits, out var k4);
        Assert.True(ok.Allowed);
        Assert.Equal(VirtualDesktopActionKind.SetValue, k4);
        Assert.Equal("hello", ok.NormalizedValue);
    }

    [Fact]
    public void EvaluateSnapshotBinding_covers_missing_mismatch_expired_fingerprint_and_element()
    {
        var limits = VirtualDesktopLimits.Default;
        var t0 = new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero);
        var snap = new VirtualDesktopSnapshotState("snap_000001", "HWND:123:800x600", t0, new HashSet<string>(StringComparer.Ordinal) { "el_0", "el_1" });

        // 无最新快照或请求 ID 为空
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(null, "snap_000001", "HWND:123:800x600", "el_0", t0, limits).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "", "HWND:123:800x600", "el_0", t0, limits).Code);

        // 快照 ID 失配（旧快照或重放）
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000000", "HWND:123:800x600", "el_0", t0, limits).Code);

        // 时钟倒拨或超时
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000001", "HWND:123:800x600", "el_0", t0.AddSeconds(-1), limits).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000001", "HWND:123:800x600", "el_0", t0.AddSeconds(31), limits).Code);

        // 窗口指纹缺失或变更
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000001", "", "el_0", t0.AddSeconds(5), limits).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000001", "HWND:999:800x600", "el_0", t0.AddSeconds(5), limits).Code);

        // 元素 ID 为空或不在快照元素集中
        Assert.Equal(VirtualDesktopPolicy.CodeElementNotFound, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000001", "HWND:123:800x600", "", t0.AddSeconds(5), limits).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeElementNotFound, VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, "snap_000001", "HWND:123:800x600", "el_99", t0.AddSeconds(5), limits).Code);

        // 合法命中
        var ok = VirtualDesktopPolicy.EvaluateSnapshotBinding(snap, " snap_000001 ", "HWND:123:800x600", " el_1 ", t0.AddSeconds(5), limits);
        Assert.True(ok.Allowed);
        Assert.Equal("el_1", ok.NormalizedValue);
    }

    [Fact]
    public void EvaluateUiaSurface_and_PatternSupport_cover_all_branches()
    {
        Assert.Equal(VirtualDesktopPolicy.CodeUiaUnsupported, VirtualDesktopPolicy.EvaluateUiaSurface(0).Code);
        Assert.True(VirtualDesktopPolicy.EvaluateUiaSurface(3).Allowed);

        Assert.Equal("invoke", VirtualDesktopPolicy.RequiredPatternName(VirtualDesktopActionKind.Invoke));
        Assert.Equal("value", VirtualDesktopPolicy.RequiredPatternName(VirtualDesktopActionKind.SetValue));
        Assert.Equal("toggle", VirtualDesktopPolicy.RequiredPatternName(VirtualDesktopActionKind.Toggle));
        Assert.Equal("selection_item", VirtualDesktopPolicy.RequiredPatternName(VirtualDesktopActionKind.Select));

        Assert.Equal(VirtualDesktopPolicy.CodeUiaUnsupported, VirtualDesktopPolicy.EvaluatePatternSupport(VirtualDesktopActionKind.Invoke, null).Code);
        Assert.Equal(VirtualDesktopPolicy.CodeUiaUnsupported, VirtualDesktopPolicy.EvaluatePatternSupport(VirtualDesktopActionKind.Invoke, ["value"]).Code);
        Assert.True(VirtualDesktopPolicy.EvaluatePatternSupport(VirtualDesktopActionKind.SetValue, ["invoke", "VALUE"]).Allowed);
    }

    [Fact]
    public void FrameRate_Eviction_and_Truncation_cover_all_branches()
    {
        var limits = VirtualDesktopLimits.Default with { MinFrameInterval = TimeSpan.FromMilliseconds(500), MaxRetainedFrames = 2, MaxUiaNodes = 2, MaxNodeTextLength = 5 };
        var t0 = new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero);

        // 首次抓帧放行
        Assert.True(VirtualDesktopPolicy.EvaluateFrameRate(t0, null, limits).Allowed);
        // 间隔不足拒绝
        var tooFast = VirtualDesktopPolicy.EvaluateFrameRate(t0.AddMilliseconds(200), t0, limits);
        Assert.False(tooFast.Allowed);
        Assert.Equal(VirtualDesktopPolicy.CodeFrameRateLimited, tooFast.Code);
        Assert.Equal(TimeSpan.FromMilliseconds(300), tooFast.RetryAfter);
        // 时钟倒拨拒绝并给满间隔
        var clockBack = VirtualDesktopPolicy.EvaluateFrameRate(t0.AddMilliseconds(-50), t0, limits);
        Assert.False(clockBack.Allowed);
        Assert.Equal(TimeSpan.FromMilliseconds(500), clockBack.RetryAfter);
        // 达到间隔放行
        Assert.True(VirtualDesktopPolicy.EvaluateFrameRate(t0.AddMilliseconds(500), t0, limits).Allowed);

        // 环形帧淘汰
        Assert.Empty(VirtualDesktopPolicy.SelectFramesToEvict(["f1", "f2"], limits));
        var evicted = VirtualDesktopPolicy.SelectFramesToEvict(["f1", "f2", "f3", "f4"], limits);
        Assert.Equal(["f1", "f2"], evicted);
        // MaxRetainedFrames < 1 兜底为 1
        var evictedMin = VirtualDesktopPolicy.SelectFramesToEvict(["f1", "f2"], limits with { MaxRetainedFrames = 0 });
        Assert.Equal(["f1"], evictedMin);

        // 文本截断
        var emptyTrunc = VirtualDesktopPolicy.TruncateText(null, 5);
        Assert.Equal(string.Empty, emptyTrunc.Text);
        Assert.False(emptyTrunc.Truncated);
        Assert.Equal("abc", VirtualDesktopPolicy.TruncateText("abc", 5).Text);
        var clipped = VirtualDesktopPolicy.TruncateText("abcdefgh", 5);
        Assert.Equal("abcde", clipped.Text);
        Assert.True(clipped.Truncated);
        Assert.Equal(8, clipped.OriginalChars);
        Assert.Equal("a", VirtualDesktopPolicy.TruncateText("abc", 0).Text);

        // UIA 树截断
        Assert.Empty(VirtualDesktopPolicy.TruncateUiaTree(null, limits).Nodes);
        Assert.Empty(VirtualDesktopPolicy.TruncateUiaTree([], limits).Nodes);

        var nodes = new[]
        {
            new VirtualDesktopUiaNode("el_0", "Edit", "LongAutoId1", "LongName123", ["value"], true),
            new VirtualDesktopUiaNode("el_1", "Button", "Btn", "Ok", ["invoke"], true),
            new VirtualDesktopUiaNode("el_2", "Text", "Lbl", "Extra", [], true),
        };
        var treeTrunc = VirtualDesktopPolicy.TruncateUiaTree(nodes, limits);
        Assert.True(treeTrunc.Truncated);
        Assert.Equal(3, treeTrunc.OriginalCount);
        Assert.Equal(2, treeTrunc.Nodes.Count);
        Assert.Equal("LongA", treeTrunc.Nodes[0].AutomationId);
        Assert.Equal("LongN", treeTrunc.Nodes[0].Name);

        var noTrunc = VirtualDesktopPolicy.TruncateUiaTree([nodes[1]], limits);
        Assert.False(noTrunc.Truncated);
        Assert.Single(noTrunc.Nodes);

        var minNodeCap = VirtualDesktopPolicy.TruncateUiaTree(nodes, limits with { MaxUiaNodes = 0 });
        Assert.True(minNodeCap.Truncated);
        Assert.Single(minNodeCap.Nodes);
    }
}
