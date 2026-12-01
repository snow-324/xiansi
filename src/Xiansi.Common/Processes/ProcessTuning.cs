using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Threading;

#pragma warning disable CA1416 // 进程电源节流 API 要求 Windows 8+；闲思只支持 Windows 11

namespace Xiansi.Common.Processes;

public sealed record TuningState(bool BelowNormal, bool EcoQos);

/// <summary>进程降频（ADR-007）：BELOW_NORMAL 优先级 + EcoQoS（执行速度节流）。Core 用它，不能让闲思抢游戏的 CPU。</summary>
public static unsafe class ProcessTuning
{
    /// <summary>对给定进程句柄（需要 PROCESS_SET_INFORMATION）设置降频，并读回确认。</summary>
    public static TuningState Apply(SafeProcessHandle process)
    {
        var h = new HANDLE(process.DangerousGetHandle());
        var st = new PROCESS_POWER_THROTTLING_STATE
        {
            Version = PInvoke.PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask = PInvoke.PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask = PInvoke.PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        };
        PInvoke.SetProcessInformation(h, PROCESS_INFORMATION_CLASS.ProcessPowerThrottling, &st, (uint)sizeof(PROCESS_POWER_THROTTLING_STATE));
        PInvoke.SetPriorityClass(h, PROCESS_CREATION_FLAGS.BELOW_NORMAL_PRIORITY_CLASS);
        return ReadBack(process);
    }

    public static TuningState ReadBack(SafeProcessHandle process)
    {
        var h = new HANDLE(process.DangerousGetHandle());
        var back = new PROCESS_POWER_THROTTLING_STATE { Version = PInvoke.PROCESS_POWER_THROTTLING_CURRENT_VERSION };
        var ok = PInvoke.GetProcessInformation(h, PROCESS_INFORMATION_CLASS.ProcessPowerThrottling, &back, (uint)sizeof(PROCESS_POWER_THROTTLING_STATE));
        var pri = PInvoke.GetPriorityClass(h);
        var eco = ok && (back.ControlMask & PInvoke.PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0 && (back.StateMask & PInvoke.PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0;
        return new TuningState(pri == (uint)PROCESS_CREATION_FLAGS.BELOW_NORMAL_PRIORITY_CLASS, eco);
    }

    /// <summary>对当前进程降频。</summary>
    public static TuningState ApplyToSelf()
    {
        using var p = System.Diagnostics.Process.GetCurrentProcess();
        return Apply(p.SafeHandle);
    }
}
