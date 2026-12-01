using System.Runtime.InteropServices;
using System.Security.Principal;

static unsafe class TokenInfo
{
    [DllImport("advapi32", SetLastError = true)] static extern bool OpenProcessToken(nint p, uint access, out nint tok);
    [DllImport("advapi32", SetLastError = true)] static extern bool GetTokenInformation(nint tok, int cls, void* buf, int len, out int ret);
    [DllImport("kernel32")] static extern nint GetCurrentProcess();

    static byte[]? Get(nint tok, int cls)
    {
        GetTokenInformation(tok, cls, null, 0, out int len);
        if (len == 0) return null;
        var b = new byte[len];
        fixed (byte* p = b) if (!GetTokenInformation(tok, cls, p, len, out _)) return null;
        return b;
    }

    public static string Describe()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008 /*TOKEN_QUERY*/, out var tok)) return "OpenProcessToken failed";
        var isAc = Get(tok, 29 /*TokenIsAppContainer*/);
        string ac = isAc == null ? "?" : BitConverter.ToInt32(isAc) != 0 ? "yes" : "no";
        string acSid = "-";
        var acs = Get(tok, 31 /*TokenAppContainerSid*/);
        if (acs != null) fixed (byte* p = acs) { var sid = *(nint*)p; if (sid != 0) acSid = new SecurityIdentifier(sid).Value; }
        string il = "?";
        var ilb = Get(tok, 25 /*TokenIntegrityLevel*/);
        if (ilb != null) fixed (byte* p = ilb) { il = new SecurityIdentifier(*(nint*)p).Value; }
        var caps = new List<string>();
        var cb = Get(tok, 30 /*TokenCapabilities*/);
        if (cb != null) fixed (byte* p = cb)
        {
            int n = *(int*)p;
            var arr = (nint*)(p + IntPtr.Size);
            for (int i = 0; i < n; i++) caps.Add(new SecurityIdentifier(arr[i * 2]).Value);
        }
        return $"isAppContainer={ac} appContainerSid={acSid} integrity={il} capabilities=[{string.Join(",", caps)}]";
    }
}
