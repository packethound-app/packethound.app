using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace PacketHound.Core;

/// <summary>
/// Facts about a program that are worth a closer look before allowing it, shown in the prompt: a signature that
/// doesn't check out, a Windows program's name outside the Windows folder, an unusual place to run from, or a file
/// that has only just appeared. None of them means the program is harmful; they're what malware often looks like.
/// </summary>
public static class ProgramWarnings
{
    // Windows programs whose names malware often borrows. All of them live in the Windows folder itself, so a copy
    // anywhere else is never the real one. (Defender's programs live under ProgramData, so they aren't listed.)
    static readonly HashSet<string> WindowsNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "wininit.exe", "services.exe", "smss.exe",
        "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "regsvr32.exe",
        "RuntimeBroker.exe", "sihost.exe", "ctfmon.exe", "SearchIndexer.exe", "SearchProtocolHost.exe", "taskmgr.exe",
        "wuauclt.exe", "userinit.exe", "dwm.exe", "fontdrvhost.exe", "audiodg.exe", "WerFault.exe", "wermgr.exe",
    };

    // Downloads and Desktop folders in any user's profile, OneDrive's copy of the Desktop included.
    static readonly Regex ProfileFolder = new(@"^[a-z]:\\users\\[^\\]+\\(?:onedrive[^\\]*\\)?(downloads|desktop)\\",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    static readonly Regex PublicFolder = new(@"^[a-z]:\\users\\public\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    static readonly TimeSpan Recent = TimeSpan.FromHours(1);

    /// <summary>
    /// The warnings for the program at <paramref name="path"/>, worst first. Reads the file system, so call it off
    /// the UI thread. <paramref name="expectNew"/>: a new file is expected (an installer in a temp folder, or an
    /// update in a new folder, which the prompt already explains), so its age isn't mentioned.
    /// </summary>
    public static List<string> For(string path, SignatureResult signature, bool expectNew)
    {
        var warnings = new List<string>();
        if (path.Equals("System", StringComparison.OrdinalIgnoreCase)) return warnings;

        if (signature.Status == SignatureStatus.Invalid)
            warnings.Add(signature.Problem is { } problem ? $"Its signature isn't valid: {problem}." : "Its signature isn't valid.");

        var fileName = Path.GetFileName(path);
        if (WindowsNames.Contains(fileName) && !IsInWindowsFolder(path))
            warnings.Add($"It's named like the Windows program {fileName}, but it isn't in the Windows folder. "
                         + "Malware often uses the names of Windows programs.");

        if (UnusualLocation(path) is { } location) warnings.Add(location);

        if (!expectNew && Age(path) is { } age) warnings.Add(age);
        return warnings;
    }

    static bool IsInWindowsFolder(string path)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        return path.StartsWith(windows, StringComparison.OrdinalIgnoreCase);
    }

    static string? UnusualLocation(string path)
    {
        const string NotInstalled = ", not from a folder where programs are installed.";
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) return "It runs from a network location" + NotInstalled;
        try
        {
            if (Path.GetPathRoot(path) is { Length: > 0 } root)
            {
                var type = new DriveInfo(root).DriveType;
                if (type == DriveType.Removable) return "It runs from a removable drive" + NotInstalled;
                if (type == DriveType.Network) return "It runs from a network location" + NotInstalled;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or IOException)
        {
            // Not a drive letter; the checks below still apply.
        }

        var profile = ProfileFolder.Match(path);
        var downloads = KnownFolder(DownloadsFolder);
        if (profile.Success && profile.Groups[1].Value.Equals("downloads", StringComparison.OrdinalIgnoreCase) || IsUnder(path, downloads))
            return "It runs from a Downloads folder, so it was probably downloaded and run without being installed.";
        if (profile.Success || IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)))
            return "It runs from a Desktop" + NotInstalled;
        if (PublicFolder.IsMatch(path)) return "It runs from the Public folder, which every user of this PC can change.";
        if (path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)) return "It runs from the Recycle Bin.";
        return null;
    }

    static bool IsUnder(string path, string? folder) =>
        !string.IsNullOrEmpty(folder) && path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>"The file was created 4 minutes ago." when it was created (or changed) within the last hour.</summary>
    static string? Age(string path)
    {
        try
        {
            var file = new FileInfo(path);
            if (!file.Exists) return null;
            var now = DateTime.UtcNow;
            // Times in the future (a wrong clock, or set on purpose) say nothing.
            static bool IsRecent(TimeSpan age) => age >= TimeSpan.Zero && age < Recent;
            var created = now - file.CreationTimeUtc;
            if (IsRecent(created)) return $"The file was created {Ago(created)}.";
            var written = now - file.LastWriteTimeUtc;
            if (IsRecent(written)) return $"The file was changed {Ago(written)}.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // Can't tell.
        }
        return null;
    }

    static string Ago(TimeSpan t) =>
        t < TimeSpan.FromMinutes(1) ? "less than a minute ago"
        : t < TimeSpan.FromMinutes(2) ? "1 minute ago"
        : $"{(int)t.TotalMinutes} minutes ago";

    static readonly Guid DownloadsFolder = new("374DE290-123F-4565-9164-39C4925E467B");

    static string? KnownFolder(Guid id)
    {
        var pointer = IntPtr.Zero;
        try
        {
            return SHGetKnownFolderPath(id, 0, IntPtr.Zero, out pointer) == 0 ? Marshal.PtrToStringUni(pointer) : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            Marshal.FreeCoTaskMem(pointer); // also after a failure, as the documentation asks; nothing to do for zero
        }
    }

    [DllImport("shell32.dll")]
    static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr ppszPath);
}
