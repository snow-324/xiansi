using System.Runtime.InteropServices;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security.Cryptography;

namespace Spike.GuardService;

internal static unsafe class DpapiHelper
{
    public static readonly byte[] DefaultEntropy = Encoding.UTF8.GetBytes("Xiansi.Guard.Spike.Dpapi.v1");

    public static bool TryProtect(byte[] plain, byte[]? entropy, out byte[] cipher, out int win32Error)
    {
        cipher = [];
        win32Error = 0;
        var ent = entropy ?? DefaultEntropy;

        fixed (byte* pPlain = plain)
        fixed (byte* pEnt = ent)
        {
            var dataIn = new CRYPT_INTEGER_BLOB { cbData = (uint)plain.Length, pbData = pPlain };
            var entBlob = new CRYPT_INTEGER_BLOB { cbData = (uint)ent.Length, pbData = pEnt };

            CRYPT_INTEGER_BLOB dataOut = default;
            // 严禁传 CRYPTPROTECT_LOCAL_MACHINE，必须使用当前账户（CurrentUser）范围
            const uint flags = PInvoke.CRYPTPROTECT_UI_FORBIDDEN;
            fixed (char* pDescr = "XiansiGuardSpike")
            {
                if (!PInvoke.CryptProtectData(&dataIn, new PCWSTR(pDescr), &entBlob, null, null, flags, &dataOut))
                {
                    win32Error = Marshal.GetLastPInvokeError();
                    return false;
                }

                try
                {
                    cipher = new byte[dataOut.cbData];
                    if (dataOut.cbData > 0 && dataOut.pbData != null)
                    {
                        new ReadOnlySpan<byte>(dataOut.pbData, (int)dataOut.cbData).CopyTo(cipher);
                    }

                    return true;
                }
                finally
                {
                    if (dataOut.pbData != null)
                    {
                        PInvoke.LocalFree(new HLOCAL(dataOut.pbData));
                    }
                }
            }
        }
    }

    public static bool TryUnprotect(byte[] cipher, byte[]? entropy, out byte[] plain, out int win32Error)
    {
        plain = [];
        win32Error = 0;
        var ent = entropy ?? DefaultEntropy;

        fixed (byte* pCipher = cipher)
        fixed (byte* pEnt = ent)
        {
            var dataIn = new CRYPT_INTEGER_BLOB { cbData = (uint)cipher.Length, pbData = pCipher };
            var entBlob = new CRYPT_INTEGER_BLOB { cbData = (uint)ent.Length, pbData = pEnt };

            CRYPT_INTEGER_BLOB dataOut = default;
            const uint flags = PInvoke.CRYPTPROTECT_UI_FORBIDDEN;
            if (!PInvoke.CryptUnprotectData(&dataIn, null, &entBlob, null, null, flags, &dataOut))
            {
                win32Error = Marshal.GetLastPInvokeError();
                return false;
            }

            try
            {
                plain = new byte[dataOut.cbData];
                if (dataOut.cbData > 0 && dataOut.pbData != null)
                {
                    new ReadOnlySpan<byte>(dataOut.pbData, (int)dataOut.cbData).CopyTo(plain);
                }

                return true;
            }
            finally
            {
                if (dataOut.pbData != null)
                {
                    PInvoke.LocalFree(new HLOCAL(dataOut.pbData));
                }
            }
        }
    }
}
