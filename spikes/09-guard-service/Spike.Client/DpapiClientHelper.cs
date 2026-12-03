using System.Runtime.InteropServices;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security.Cryptography;

namespace Spike.Client;

internal static unsafe class DpapiClientHelper
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Xiansi.Guard.Spike.Dpapi.v1");

    public static bool TryUnprotect(byte[] cipher, out byte[] plain, out int win32Error)
    {
        plain = [];
        win32Error = 0;

        fixed (byte* pCipher = cipher)
        fixed (byte* pEnt = Entropy)
        {
            var dataIn = new CRYPT_INTEGER_BLOB { cbData = (uint)cipher.Length, pbData = pCipher };
            var entBlob = new CRYPT_INTEGER_BLOB { cbData = (uint)Entropy.Length, pbData = pEnt };
            CRYPT_INTEGER_BLOB dataOut = default;

            if (!PInvoke.CryptUnprotectData(&dataIn, null, &entBlob, null, null, PInvoke.CRYPTPROTECT_UI_FORBIDDEN, &dataOut))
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
