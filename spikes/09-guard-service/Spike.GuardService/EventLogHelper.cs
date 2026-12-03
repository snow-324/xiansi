using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.EventLog;

namespace Spike.GuardService;

internal sealed record EventVerifyItem(string Message, string Role, int Seq, bool MacValid, string Reason);

internal static unsafe class EventLogHelper
{
    public const string SourceName = "Xiansi.Guard.Spike";
    private const uint EventIdInfo = 7001;

    public static string BuildSignedMessage(byte[] hmacKey, string runId, int seq, string role, string body)
    {
        var payload = $"XIANSISPIKE|run={runId}|seq={seq}|role={role}|msg={body}";
        var mac = ComputeMacHex(hmacKey, payload);
        return $"{payload}|mac={mac}";
    }

    public static EventVerifyItem VerifyMessage(byte[] hmacKey, string fullMessage)
    {
        var idx = fullMessage.LastIndexOf("|mac=", StringComparison.Ordinal);
        if (idx <= 0)
        {
            return new EventVerifyItem(fullMessage, "unknown", -1, false, "missing_mac_field");
        }

        var payload = fullMessage[..idx];
        var macHex = fullMessage[(idx + 5)..].Trim();

        var role = ExtractField(payload, "role") ?? "unknown";
        var seqStr = ExtractField(payload, "seq");
        _ = int.TryParse(seqStr, out var seq);

        var expectedHex = ComputeMacHex(hmacKey, payload);
        byte[] expectedBytes;
        byte[] actualBytes;
        try
        {
            expectedBytes = Convert.FromHexString(expectedHex);
            actualBytes = Convert.FromHexString(macHex);
        }
        catch (FormatException)
        {
            return new EventVerifyItem(fullMessage, role, seq, false, "invalid_mac_hex");
        }

        var valid = expectedBytes.Length == actualBytes.Length
            && CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
        return new EventVerifyItem(fullMessage, role, seq, valid, valid ? "mac_ok" : "mac_mismatch");
    }

    public static bool TryWriteEvent(string sourceName, string message, out int win32Error)
    {
        win32Error = 0;
        fixed (char* pSrc = sourceName)
        {
            var hLog = PInvoke.RegisterEventSource(new PCWSTR(null), new PCWSTR(pSrc));
            if (hLog.IsNull)
            {
                win32Error = Marshal.GetLastPInvokeError();
                return false;
            }

            try
            {
                fixed (char* pMsg = message)
                {
                    var strPtr = new PCWSTR(pMsg);
                    if (!PInvoke.ReportEvent(
                        hLog,
                        REPORT_EVENT_TYPE.EVENTLOG_INFORMATION_TYPE,
                        0,
                        EventIdInfo,
                        PSID.Null,
                        1,
                        0,
                        &strPtr,
                        null))
                    {
                        win32Error = Marshal.GetLastPInvokeError();
                        return false;
                    }
                }

                return true;
            }
            finally
            {
                PInvoke.DeregisterEventSource(hLog);
            }
        }
    }

    private static string ComputeMacHex(byte[] key, string payload)
    {
        var bytes = Encoding.UTF8.GetBytes(payload);
        var hash = HMACSHA256.HashData(key, bytes);
        return Convert.ToHexStringLower(hash);
    }

    private static string? ExtractField(string payload, string fieldName)
    {
        var token = $"|{fieldName}=";
        var start = payload.IndexOf(token, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        start += token.Length;
        var end = payload.IndexOf('|', start);
        return end < 0 ? payload[start..] : payload[start..end];
    }
}
