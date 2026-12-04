using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Interop;

namespace PacketHound.UI;

/// <summary>
/// Asks the user PacketHound runs as to sign in again (password, PIN or whatever they use to sign in to
/// Windows) in the Windows Security dialog, before something that takes PacketHound's protection away.
/// The answer is checked by Windows itself (LsaLogonUser), so a wrong one counts towards the lockout policy.
/// </summary>
public static class ConfirmIdentity
{
    const int ErrorSuccess = 0;
    const int ErrorCancelled = 1223;
    const int ErrorLogonFailure = 1326;
    // The password was right, but Windows won't start a session with it: a blank password (only allowed at the
    // console, by default), an expired one, or one that must be changed at the next sign-in.
    const int ErrorAccountRestriction = 1327;
    const int ErrorPasswordExpired = 1330;
    const int ErrorPasswordMustChange = 1907;
    const uint EnumerateCurrentUser = 0x200; // CREDUIWIN_ENUMERATE_CURRENT_USER
    const int InteractiveLogon = 2;

    /// <summary>True once the user has signed in; false if they cancel. Wrong answers ask again.</summary>
    public static bool Ask(Window owner, string message)
    {
        var info = new CREDUI_INFO
        {
            cbSize = Marshal.SizeOf<CREDUI_INFO>(),
            hwndParent = new WindowInteropHelper(owner).Handle,
            pszCaptionText = "PacketHound",
            pszMessageText = message,
        };
        var error = ErrorSuccess; // shown in the dialog when asking again
        while (true)
        {
            uint package = 0;
            var result = CredUIPromptForWindowsCredentials(ref info, error, ref package, IntPtr.Zero, 0,
                out var buffer, out var size, IntPtr.Zero, EnumerateCurrentUser);
            if (result == ErrorCancelled) return false;
            if (result != ErrorSuccess) throw new Win32Exception(result);
            try
            {
                error = Verify(package, buffer, size);
                if (error == ErrorSuccess) return true;
            }
            finally
            {
                Marshal.Copy(new byte[size], 0, buffer, (int)size); // don't leave the password in memory
                Marshal.FreeCoTaskMem(buffer);
            }
        }
    }

    /// <summary>Signs in with what the dialog returned. 0 if it's this process's user, otherwise a Win32 error for the dialog.</summary>
    static int Verify(uint package, IntPtr credentials, uint size)
    {
        var status = LsaConnectUntrusted(out var lsa);
        if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
        var originName = Marshal.StringToHGlobalAnsi("PacketHound");
        try
        {
            var origin = new LSA_STRING { Length = 11, MaximumLength = 12, Buffer = originName };
            var source = new TOKEN_SOURCE { SourceName = "PcktHnd\0"u8.ToArray() };
            if (!AllocateLocallyUniqueId(out source.SourceIdentifier)) throw new Win32Exception();

            status = LsaLogonUser(lsa, ref origin, InteractiveLogon, package, credentials, size, IntPtr.Zero, ref source,
                out var profile, out _, out _, out var token, out _, out _);
            if (status != 0)
            {
                var error = LsaNtStatusToWinError(status);
                // No session, so no token to check whose it is: go by the account name that was entered instead.
                if (error is ErrorAccountRestriction or ErrorPasswordExpired or ErrorPasswordMustChange)
                    return IsCurrentUser(credentials, size) ? ErrorSuccess : ErrorLogonFailure;
                return error;
            }
            try
            {
                // The dialog only offers the current user, but the check doesn't rely on that.
                using var signedIn = new WindowsIdentity(token);
                using var current = WindowsIdentity.GetCurrent();
                return signedIn.User == current.User ? ErrorSuccess : ErrorLogonFailure;
            }
            finally
            {
                CloseHandle(token);
                if (profile != IntPtr.Zero) LsaFreeReturnBuffer(profile);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(originName);
            LsaDeregisterLogonProcess(lsa);
        }
    }

    /// <summary>Whether the account in the dialog's answer is the one PacketHound runs as.</summary>
    static bool IsCurrentUser(IntPtr credentials, uint size)
    {
        const int MaxChars = 514;
        var user = Marshal.AllocHGlobal(MaxChars * 2);
        var domain = Marshal.AllocHGlobal(MaxChars * 2);
        var password = Marshal.AllocHGlobal(MaxChars * 2);
        try
        {
            uint userChars = MaxChars, domainChars = MaxChars, passwordChars = MaxChars;
            if (!CredUnPackAuthenticationBuffer(0, credentials, size, user, ref userChars, domain, ref domainChars, password, ref passwordChars))
                return false;
            var name = Marshal.PtrToStringUni(user) ?? "";
            if (name.Length == 0) return false;
            using var current = WindowsIdentity.GetCurrent();
            return new NTAccount(name).Translate(typeof(SecurityIdentifier)) is SecurityIdentifier sid && sid == current.User;
        }
        catch (SystemException) // a name Windows can't look up (IdentityNotMappedException), say
        {
            return false;
        }
        finally
        {
            foreach (var buffer in new[] { user, domain, password })
            {
                Marshal.Copy(new byte[MaxChars * 2], 0, buffer, MaxChars * 2); // don't leave the password in memory
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CREDUI_INFO
    {
        public int cbSize;
        public IntPtr hwndParent;
        public string pszMessageText;
        public string pszCaptionText;
        public IntPtr hbmBanner;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LSA_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct TOKEN_SOURCE
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] SourceName;
        public LUID SourceIdentifier;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct QUOTA_LIMITS
    {
        public IntPtr PagedPoolLimit;
        public IntPtr NonPagedPoolLimit;
        public IntPtr MinimumWorkingSetSize;
        public IntPtr MaximumWorkingSetSize;
        public IntPtr PagefileLimit;
        public long TimeLimit;
    }

    [DllImport("credui.dll", CharSet = CharSet.Unicode)]
    static extern int CredUIPromptForWindowsCredentials(ref CREDUI_INFO uiInfo, int authError, ref uint authPackage,
        IntPtr inAuthBuffer, uint inAuthBufferSize, out IntPtr outAuthBuffer, out uint outAuthBufferSize, IntPtr save, uint flags);

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CredUnPackAuthenticationBuffer(uint flags, IntPtr authBuffer, uint authBufferSize, IntPtr userName,
        ref uint maxUserName, IntPtr domainName, ref uint maxDomainName, IntPtr password, ref uint maxPassword);

    [DllImport("secur32.dll")]
    static extern int LsaConnectUntrusted(out IntPtr lsaHandle);

    [DllImport("secur32.dll")]
    static extern int LsaLogonUser(IntPtr lsaHandle, ref LSA_STRING originName, int logonType, uint authenticationPackage,
        IntPtr authenticationInformation, uint authenticationInformationLength, IntPtr localGroups, ref TOKEN_SOURCE sourceContext,
        out IntPtr profileBuffer, out uint profileBufferLength, out LUID logonId, out IntPtr token, out QUOTA_LIMITS quotas,
        out int subStatus);

    [DllImport("secur32.dll")]
    static extern int LsaFreeReturnBuffer(IntPtr buffer);

    [DllImport("secur32.dll")]
    static extern int LsaDeregisterLogonProcess(IntPtr lsaHandle);

    [DllImport("advapi32.dll")]
    static extern int LsaNtStatusToWinError(int status);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AllocateLocallyUniqueId(out LUID luid);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
}
