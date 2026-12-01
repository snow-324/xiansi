using System.Runtime.InteropServices;

namespace Xiansi.Common.Power;

/// <summary>
/// 系统从睡眠恢复的通知（唤醒来源之一）。用 <c>PowerRegisterSuspendResumeNotification</c> 的回调方式：
/// 不需要窗口和消息循环，睡着时没有任何轮询。
/// </summary>
public sealed unsafe class SuspendResumeWatcher : IDisposable
{
    private const uint DEVICE_NOTIFY_CALLBACK = 2;
    private const uint PBT_APMRESUMESUSPEND = 0x7;
    private const uint PBT_APMRESUMEAUTOMATIC = 0x12;

    private readonly SubscribeParameters* _params;
    private readonly GCHandle _self;
    private readonly nint _handle;

    public SuspendResumeWatcher()
    {
        _params = (SubscribeParameters*)NativeMemory.AllocZeroed((nuint)sizeof(SubscribeParameters));
        _self = GCHandle.Alloc(this);
        _params->Callback = &OnPower;
        _params->Context = (void*)GCHandle.ToIntPtr(_self);
        var rc = PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, _params, out _handle);
        if (rc != 0)
        {
            _self.Free();
            NativeMemory.Free(_params);
            throw new InvalidOperationException("PowerRegisterSuspendResumeNotification failed: " + rc);
        }
    }

    public event Action? Resumed;

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static uint OnPower(void* context, uint type, void* setting)
    {
        if (type is PBT_APMRESUMEAUTOMATIC or PBT_APMRESUMESUSPEND)
        {
            ((SuspendResumeWatcher?)GCHandle.FromIntPtr((nint)context).Target)?.Resumed?.Invoke();
        }

        return 0;
    }

    public void Dispose()
    {
        PowerUnregisterSuspendResumeNotification(_handle);
        _self.Free();
        NativeMemory.Free(_params);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SubscribeParameters
    {
        public delegate* unmanaged[Stdcall]<void*, uint, void*, uint> Callback;
        public void* Context;
    }

    [DllImport("powrprof.dll")]
    private static extern uint PowerRegisterSuspendResumeNotification(uint flags, void* recipient, out nint handle);

    [DllImport("powrprof.dll")]
    private static extern uint PowerUnregisterSuspendResumeNotification(nint handle);
}
