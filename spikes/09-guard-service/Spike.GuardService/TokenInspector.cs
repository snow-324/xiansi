using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace Spike.GuardService;

internal sealed record TokenGroupEntry(
    [property: JsonPropertyName("sid")] string Sid,
    [property: JsonPropertyName("name")] string? Name,
    [property: JsonPropertyName("attributes")] uint Attributes,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("denyOnly")] bool DenyOnly);

internal sealed record TokenPrivilegeEntry(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("attributes")] uint Attributes,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("enabledByDefault")] bool EnabledByDefault);

internal sealed record IntegrityLevelInfo(
    [property: JsonPropertyName("rid")] uint Rid,
    [property: JsonPropertyName("hex")] string Hex,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("sid")] string Sid);

internal sealed record ServiceIdentityReport(
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("startedAtUtc")] string StartedAtUtc,
    [property: JsonPropertyName("processId")] uint ProcessId,
    [property: JsonPropertyName("sessionId")] uint SessionId,
    [property: JsonPropertyName("imagePath")] string ImagePath,
    [property: JsonPropertyName("userSid")] string UserSid,
    [property: JsonPropertyName("userName")] string? UserName,
    [property: JsonPropertyName("integrityLevel")] IntegrityLevelInfo IntegrityLevel,
    [property: JsonPropertyName("groups")] List<TokenGroupEntry> Groups,
    [property: JsonPropertyName("privileges")] List<TokenPrivilegeEntry> Privileges,
    [property: JsonPropertyName("profileDir")] string ProfileDir,
    [property: JsonPropertyName("userProfileEnv")] string? UserProfileEnv,
    [property: JsonPropertyName("tempEnv")] string? TempEnv,
    [property: JsonPropertyName("tempPath")] string TempPath,
    [property: JsonPropertyName("isElevated")] bool IsElevated);

internal sealed record CallerTokenFacts(
    string UserSid,
    string? UserName,
    bool IsElevated,
    uint IntegrityRid,
    string IntegrityHex,
    string IntegrityName);

internal static unsafe class TokenInspector
{
    public static ServiceIdentityReport InspectCurrentProcess(string mode)
    {
        var pid = PInvoke.GetCurrentProcessId();
        PInvoke.ProcessIdToSessionId(pid, out var sessionId);
        var imagePath = GetCurrentImagePath();

        HANDLE hToken = HANDLE.Null;
        if (!PInvoke.OpenProcessToken(PInvoke.GetCurrentProcess(), TOKEN_ACCESS_MASK.TOKEN_QUERY, &hToken))
        {
            throw new InvalidOperationException($"OpenProcessToken failed: {Marshal.GetLastPInvokeError()}");
        }

        try
        {
            var userSid = GetUserSid(hToken);
            var userName = TryResolveSidName(userSid);
            var il = GetIntegrityLevel(hToken);
            var groups = GetGroups(hToken);
            var privs = GetPrivileges(hToken);
            var isElevated = GetIsElevated(hToken);

            return new ServiceIdentityReport(
                Mode: mode,
                StartedAtUtc: DateTimeOffset.UtcNow.ToString("O"),
                ProcessId: pid,
                SessionId: sessionId,
                ImagePath: imagePath,
                UserSid: userSid,
                UserName: userName,
                IntegrityLevel: il,
                Groups: groups,
                Privileges: privs,
                ProfileDir: Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                UserProfileEnv: Environment.GetEnvironmentVariable("USERPROFILE"),
                TempEnv: Environment.GetEnvironmentVariable("TEMP"),
                TempPath: Path.GetTempPath(),
                IsElevated: isElevated);
        }
        finally
        {
            PInvoke.CloseHandle(hToken);
        }
    }

    public static bool TryInspectCurrentThreadToken(out CallerTokenFacts? facts, out int win32Error)
    {
        facts = null;
        win32Error = 0;

        HANDLE hToken = HANDLE.Null;
        // openAsSelf = true：按服务进程自身安全上下文检查 TOKEN_QUERY，避免客户令牌 DACL 阻碍读取
        if (!PInvoke.OpenThreadToken(PInvoke.GetCurrentThread(), TOKEN_ACCESS_MASK.TOKEN_QUERY, true, &hToken))
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }

        try
        {
            var userSid = GetUserSid(hToken);
            var userName = TryResolveSidName(userSid);
            var il = GetIntegrityLevel(hToken);
            var isElevated = GetIsElevated(hToken);
            facts = new CallerTokenFacts(userSid, userName, isElevated, il.Rid, il.Hex, il.Name);
            return true;
        }
        catch (Exception)
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }
        finally
        {
            PInvoke.CloseHandle(hToken);
        }
    }

    private static byte[] QueryTokenInfo(HANDLE hToken, TOKEN_INFORMATION_CLASS infoClass)
    {
        uint needed = 0;
        PInvoke.GetTokenInformation(hToken, infoClass, null, 0, &needed);
        if (needed == 0)
        {
            throw new InvalidOperationException($"GetTokenInformation({infoClass}) returned length 0, err={Marshal.GetLastPInvokeError()}");
        }

        var buf = new byte[needed];
        fixed (byte* p = buf)
        {
            if (!PInvoke.GetTokenInformation(hToken, infoClass, p, needed, &needed))
            {
                throw new InvalidOperationException($"GetTokenInformation({infoClass}) failed, err={Marshal.GetLastPInvokeError()}");
            }
        }

        return buf;
    }

    private static string GetUserSid(HANDLE hToken)
    {
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenUser);
        fixed (byte* p = buf)
        {
            var tu = (TOKEN_USER*)p;
            return SidToString(tu->User.Sid);
        }
    }

    private static bool GetIsElevated(HANDLE hToken)
    {
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenElevation);
        fixed (byte* p = buf)
        {
            var te = (TOKEN_ELEVATION*)p;
            return te->TokenIsElevated != 0;
        }
    }

    private static IntegrityLevelInfo GetIntegrityLevel(HANDLE hToken)
    {
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenIntegrityLevel);
        fixed (byte* p = buf)
        {
            var tml = (TOKEN_MANDATORY_LABEL*)p;
            var sidPtr = tml->Label.Sid;
            var sidStr = SidToString(sidPtr);
            var countPtr = PInvoke.GetSidSubAuthorityCount(sidPtr);
            uint rid = 0;
            if (countPtr != null && *countPtr > 0)
            {
                var subPtr = PInvoke.GetSidSubAuthority(sidPtr, (uint)(*countPtr - 1));
                if (subPtr != null)
                {
                    rid = *subPtr;
                }
            }

            return new IntegrityLevelInfo(rid, $"0x{rid:X4}", DescribeIntegrityRid(rid), sidStr);
        }
    }

    private static List<TokenGroupEntry> GetGroups(HANDLE hToken)
    {
        var result = new List<TokenGroupEntry>();
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenGroups);
        fixed (byte* p = buf)
        {
            var tg = (TOKEN_GROUPS*)p;
            var count = tg->GroupCount;
            var first = &tg->Groups.e0;
            for (uint i = 0; i < count; i++)
            {
                var entry = first[i];
                var sidStr = SidToString(entry.Sid);
                var attrs = entry.Attributes;
                result.Add(new TokenGroupEntry(
                    Sid: sidStr,
                    Name: TryResolveSidName(entry.Sid),
                    Attributes: attrs,
                    Enabled: (attrs & PInvoke.SE_GROUP_ENABLED) != 0,
                    DenyOnly: (attrs & PInvoke.SE_GROUP_USE_FOR_DENY_ONLY) != 0));
            }
        }

        return result;
    }

    private static List<TokenPrivilegeEntry> GetPrivileges(HANDLE hToken)
    {
        var result = new List<TokenPrivilegeEntry>();
        var buf = QueryTokenInfo(hToken, TOKEN_INFORMATION_CLASS.TokenPrivileges);
        fixed (byte* p = buf)
        {
            var tp = (TOKEN_PRIVILEGES*)p;
            var count = tp->PrivilegeCount;
            var first = &tp->Privileges.e0;
            Span<char> nameBuf = stackalloc char[256];
            for (uint i = 0; i < count; i++)
            {
                var entry = first[i];
                var luid = entry.Luid;
                uint cch = (uint)nameBuf.Length;
                string name;
                fixed (char* pName = nameBuf)
                {
                    if (PInvoke.LookupPrivilegeName(new PCWSTR(null), &luid, new PWSTR(pName), &cch))
                    {
                        name = new string(pName, 0, (int)cch);
                    }
                    else
                    {
                        name = $"LUID({luid.HighPart}:{luid.LowPart})";
                    }
                }

                var attrs = entry.Attributes;
                result.Add(new TokenPrivilegeEntry(
                    Name: name,
                    Attributes: (uint)attrs,
                    Enabled: (attrs & TOKEN_PRIVILEGES_ATTRIBUTES.SE_PRIVILEGE_ENABLED) != 0,
                    EnabledByDefault: (attrs & TOKEN_PRIVILEGES_ATTRIBUTES.SE_PRIVILEGE_ENABLED_BY_DEFAULT) != 0));
            }
        }

        return result;
    }

    private static string SidToString(PSID sid)
    {
        PWSTR strSid = default;
        if (!PInvoke.ConvertSidToStringSid(sid, &strSid) || strSid.Value == null)
        {
            return "<unknown-sid>";
        }

        try
        {
            return strSid.ToString();
        }
        finally
        {
            PInvoke.LocalFree(new HLOCAL(strSid.Value));
        }
    }

    private static string? TryResolveSidName(string sidStr)
    {
        try
        {
            var sid = new System.Security.Principal.SecurityIdentifier(sidStr);
            return sid.Translate(typeof(System.Security.Principal.NTAccount)).Value;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryResolveSidName(PSID sid)
    {
        uint nameLen = 256;
        uint domLen = 256;
        Span<char> nameBuf = stackalloc char[(int)nameLen];
        Span<char> domBuf = stackalloc char[(int)domLen];
        SID_NAME_USE use = default;
        fixed (char* pName = nameBuf)
        fixed (char* pDom = domBuf)
        {
            if (PInvoke.LookupAccountSid(new PCWSTR(null), sid, new PWSTR(pName), &nameLen, new PWSTR(pDom), &domLen, &use))
            {
                var dom = new string(pDom, 0, (int)domLen);
                var name = new string(pName, 0, (int)nameLen);
                return string.IsNullOrEmpty(dom) ? name : $"{dom}\\{name}";
            }
        }

        return null;
    }

    private static string GetCurrentImagePath()
    {
        Span<char> buf = stackalloc char[1024];
        uint len = (uint)buf.Length;
        fixed (char* p = buf)
        {
            if (PInvoke.QueryFullProcessImageName(PInvoke.GetCurrentProcess(), PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, new PWSTR(p), &len))
            {
                return new string(p, 0, (int)len);
            }
        }

        return Environment.ProcessPath ?? string.Empty;
    }

    public static string DescribeIntegrityRid(uint rid) => rid switch
    {
        < 0x1000 => "Untrusted",
        < 0x2000 => "Low",
        < 0x2100 => "Medium",
        < 0x3000 => "MediumPlus",
        < 0x4000 => "High",
        < 0x5000 => "System",
        _ => "ProtectedProcess",
    };
}
