using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace Xiansi.Llm;

/// <summary>
/// Windows DPAPI（CurrentUser）密钥加解密封装：免管理员、无需额外 NuGet 包、禁用交互弹窗。
/// 用于本地加密保存模型 API Key（总方案 13.1）。
/// </summary>
public interface ISecretProtector
{
    string Protect(string plaintext);

    string Unprotect(string ciphertextBase64);
}

public sealed class DpapiSecretProtector : ISecretProtector
{
    private const uint CryptProtectUiForbidden = 0x01;
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Xiansi.Llm.Dpapi.v1");

    public string Protect(string plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        return Convert.ToBase64String(ProtectBytes(plainBytes));
    }

    public string Unprotect(string ciphertextBase64)
    {
        ArgumentNullException.ThrowIfNull(ciphertextBase64);
        var cipherBytes = Convert.FromBase64String(ciphertextBase64);
        return Encoding.UTF8.GetString(UnprotectBytes(cipherBytes));
    }

    private static unsafe byte[] ProtectBytes(byte[] plain)
    {
        fixed (byte* pPlain = plain)
        fixed (byte* pEntropy = Entropy)
        {
            var dataIn = new DataBlob { Size = plain.Length, Data = (nint)pPlain };
            var entropy = new DataBlob { Size = Entropy.Length, Data = (nint)pEntropy };
            if (!CryptProtectData(ref dataIn, "XiansiApiKey", ref entropy, nint.Zero, nint.Zero, CryptProtectUiForbidden, out var dataOut))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptProtectData failed");
            }

            try
            {
                var result = new byte[dataOut.Size];
                if (dataOut.Size > 0)
                {
                    Marshal.Copy(dataOut.Data, result, 0, dataOut.Size);
                }

                return result;
            }
            finally
            {
                if (dataOut.Data != nint.Zero)
                {
                    LocalFree(dataOut.Data);
                }
            }
        }
    }

    private static unsafe byte[] UnprotectBytes(byte[] cipher)
    {
        fixed (byte* pCipher = cipher)
        fixed (byte* pEntropy = Entropy)
        {
            var dataIn = new DataBlob { Size = cipher.Length, Data = (nint)pCipher };
            var entropy = new DataBlob { Size = Entropy.Length, Data = (nint)pEntropy };
            if (!CryptUnprotectData(ref dataIn, nint.Zero, ref entropy, nint.Zero, nint.Zero, CryptProtectUiForbidden, out var dataOut))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI CryptUnprotectData failed");
            }

            try
            {
                var result = new byte[dataOut.Size];
                if (dataOut.Size > 0)
                {
                    Marshal.Copy(dataOut.Data, result, 0, dataOut.Size);
                }

                return result;
            }
            finally
            {
                if (dataOut.Data != nint.Zero)
                {
                    LocalFree(dataOut.Data);
                }
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Size;
        public nint Data;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        nint ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LocalFree(nint hMem);
}
