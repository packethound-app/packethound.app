using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace PacketHound.Core;

/// <summary>
/// One entry of the hosts file: an address and the names that resolve to it. A disabled entry is one that's
/// commented out ("# 0.0.0.0 ads.example.com"), so it can be turned back on.
/// </summary>
public sealed class HostsEntry
{
    /// <summary>Where it is in the file (0-based), as last read.</summary>
    public int Line { get; init; }
    public int LineNumber => Line + 1;
    public string Address { get; init; } = "";
    public IReadOnlyList<string> Names { get; init; } = Array.Empty<string>();
    public string Comment { get; init; } = "";
    public bool Enabled { get; init; }

    public string NamesText => string.Join(" ", Names);

    /// <summary>Sends its names nowhere (0.0.0.0, or this PC), which blocks them, rather than to another server.</summary>
    public bool IsBlock => HostsFile.IsBlockAddress(Address) && !Names.All(HostsFile.IsLocalName);

    public string Effect =>
        IsBlock ? "Blocked"
        : HostsFile.IsBlockAddress(Address) ? "This PC"
        : $"Sent to {Address}";

    /// <summary>Why the entry doesn't (fully) take effect: an earlier entry has the same name. Null when it does.</summary>
    public string? Status { get; internal set; }
}

/// <summary>Changes to make to the hosts file: what the Add or Edit dialog returns.</summary>
public sealed record HostsEdit(string Address, IReadOnlyList<string> Names, string Comment, bool Enabled);

/// <summary>The hosts file changed (another program, or an editor) since PacketHound read it.</summary>
public sealed class HostsChangedException : IOException
{
    public HostsChangedException() : base("The hosts file was changed by another program since PacketHound read it. "
                                          + "It has been read again; please make your change once more.") { }
}

/// <summary>
/// Reads and changes the Windows hosts file. Lines PacketHound doesn't change (comments, blank lines, other
/// entries) are written back exactly as they were, in the file's own encoding and line endings. Every change is
/// written straight away, after checking nobody else changed the file meanwhile; the version before it is kept
/// in PacketHound's data folder, so the last change can be undone.
/// </summary>
public sealed class HostsFile
{
    /// <summary>Windows reads at most this many names from one line, so longer lists are split over several lines.</summary>
    const int MaxNamesPerLine = 9;

    /// <summary>The largest file accepted as a backup (big blocklists are a few MB).</summary>
    const long MaxBackupSize = 64L * 1024 * 1024;

    public const string BlockAddress = "0.0.0.0";

    // The examples in Windows' own hosts file: comments, not entries someone turned off.
    static readonly HashSet<string> SampleLines = new(StringComparer.OrdinalIgnoreCase)
    {
        "102.54.94.97 rhino.acme.com", "38.25.63.10 x.acme.com", "127.0.0.1 localhost", "::1 localhost",
    };

    readonly List<string> _lines;
    readonly Encoding _encoding;
    readonly bool _bom;
    readonly string _newLine;
    readonly byte[] _bytes; // the file as read
    readonly byte[] _hash; // of the file as read, to notice changes made by others

    HostsFile(string path, string backupPath, byte[] bytes)
    {
        Path = path;
        BackupPath = backupPath;
        _bytes = bytes;
        _hash = SHA256.HashData(bytes);
        _bom = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF;
        var body = _bom ? bytes.AsSpan(3) : bytes.AsSpan();
        string text;
        try
        {
            text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(body);
            _encoding = new UTF8Encoding(false);
        }
        catch (DecoderFallbackException)
        {
            // Not UTF-8: Latin-1 maps every byte to one character and back, so lines kept as they are stay byte for byte.
            text = Encoding.Latin1.GetString(body);
            _encoding = Encoding.Latin1;
        }
        _newLine = text.Contains("\r\n", StringComparison.Ordinal) || !text.Contains('\n') ? "\r\n" : "\n";
        _lines = text.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        if (_lines.Count > 0 && _lines[^1].Length == 0) _lines.RemoveAt(_lines.Count - 1); // the final line break
        Entries = Parse(_lines);
    }

    public string Path { get; }

    public IReadOnlyList<HostsEntry> Entries { get; }

    /// <summary>Where Windows reads the hosts file from (normally C:\Windows\System32\drivers\etc\hosts).</summary>
    public static string DefaultPath
    {
        get
        {
            try
            {
                if (Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "DataBasePath", null) is string folder
                    && folder.Trim().Length > 0)
                    return System.IO.Path.Combine(Environment.ExpandEnvironmentVariables(folder.Trim()), "hosts");
            }
            catch (Exception ex)
            {
                Log.Error("Could not read where the hosts file is", ex);
            }
            return System.IO.Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
        }
    }

    /// <summary>Where the version before PacketHound's last change is kept.</summary>
    public string BackupPath { get; }

    public bool HasBackup => File.Exists(BackupPath);

    /// <param name="path">The hosts file; normally <see cref="DefaultPath"/>.</param>
    /// <param name="backupPath">Where to keep the version before each change; normally in PacketHound's data folder.</param>
    public static HostsFile Load(string? path = null, string? backupPath = null)
    {
        path ??= DefaultPath;
        backupPath ??= System.IO.Path.Combine(Settings.DataDirectory, "hosts.backup");
        // A missing hosts file is the same as an empty one; saving creates it.
        return new HostsFile(path, backupPath, File.Exists(path) ? File.ReadAllBytes(path) : Array.Empty<byte>());
    }

    // ---------------------------------------------------------------- reading

    static List<HostsEntry> Parse(List<string> lines)
    {
        var entries = new List<HostsEntry>();
        for (var i = 0; i < lines.Count; i++)
            if (ParseLine(lines[i], i) is { } entry) entries.Add(entry);

        // Windows uses the first entry for a name; later ones for the same name don't count.
        var first = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries.Where(e => e.Enabled))
        {
            var shadowed = entry.Names.Where(n => first.ContainsKey(n)).ToList();
            if (shadowed.Count > 0)
            {
                var line = first[shadowed[0]] + 1;
                entry.Status = shadowed.Count == entry.Names.Count
                    ? $"Line {line} comes first"
                    : $"Line {line} comes first for {shadowed[0]}" + (shadowed.Count > 1 ? $" and {shadowed.Count - 1} more" : "");
            }
            foreach (var name in entry.Names) first.TryAdd(name, entry.Line);
        }
        return entries;
    }

    static HostsEntry? ParseLine(string line, int index)
    {
        var text = line.Trim();
        var enabled = true;
        if (text.StartsWith('#'))
        {
            enabled = false;
            text = text.TrimStart('#').Trim();
        }
        var comment = "";
        var hash = text.IndexOf('#');
        if (hash >= 0)
        {
            comment = text[(hash + 1)..].Trim();
            text = text[..hash];
        }
        var tokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 2 || !IsAddress(tokens[0])) return null;
        var names = tokens[1..];
        if (!enabled)
        {
            // A comment that just mentions an address isn't an entry that was turned off.
            if (!names.All(IsHostName)) return null;
            if (SampleLines.Contains($"{tokens[0]} {string.Join(' ', names)}")) return null;
        }
        return new HostsEntry { Line = index, Address = tokens[0], Names = names, Comment = comment, Enabled = enabled };
    }

    /// <summary>An IPv6 address, or an IPv4 one written in full (not shorthand such as "10.1", which .NET would accept).</summary>
    public static bool IsAddress(string text) =>
        text.Contains(':')
            ? IPAddress.TryParse(text, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            : text.Split('.') is { Length: 4 } parts && parts.All(p => p.Length is > 0 and <= 3 && p.All(char.IsAsciiDigit))
              && IPAddress.TryParse(text, out _);

    static bool IsHostName(string text) => RuleDestination.Parse(RuleScope.Host, text, out _) != null;

    public static bool IsBlockAddress(string address) =>
        IPAddress.TryParse(address, out var ip) && (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(ip));

    public static bool IsLocalName(string name) =>
        name.Equals("localhost", StringComparison.OrdinalIgnoreCase) || name.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)
        || name.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

    /// <summary>The enabled entries that already have one of these names, other than <paramref name="except"/>.</summary>
    public List<(string Name, HostsEntry Entry)> FindNames(IEnumerable<string> names, HostsEntry? except = null)
    {
        var wanted = names.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return Entries.Where(e => e.Enabled && e != except)
            .SelectMany(e => e.Names.Where(wanted.Contains).Select(n => (n, e)))
            .ToList();
    }

    // ---------------------------------------------------------------- backups

    /// <summary>Saves an exact copy of the file as read: a hosts file itself, so it can also be put back by hand.</summary>
    public void SaveCopy(string path)
    {
        // Written next to it and moved into place, so an existing backup isn't left half-overwritten.
        var temp = path + ".packethound-new";
        try
        {
            File.WriteAllBytes(temp, _bytes);
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    /// <summary>Reads a backup (or any file in the hosts file's format) to look at, without changing anything.</summary>
    public static HostsFile ReadBackup(string path)
    {
        if (new FileInfo(path).Length > MaxBackupSize)
            throw new InvalidDataException($"This file is too big to be a hosts file (over {MaxBackupSize / (1024 * 1024)} MB).");
        var bytes = File.ReadAllBytes(path);
        // UTF-16 and binary files have zero bytes; Windows reads the hosts file as plain (ANSI or UTF-8) text.
        if (Array.IndexOf(bytes, (byte)0) >= 0)
            throw new InvalidDataException("This isn't a hosts file: it isn't plain text (or it's saved as UTF-16, which Windows doesn't read).");
        return new HostsFile(path, "", bytes);
    }

    /// <summary>Has exactly the same contents as <paramref name="other"/>.</summary>
    public bool SameAs(HostsFile other) => _hash.AsSpan().SequenceEqual(other._hash);

    /// <summary>Replaces the hosts file with <paramref name="backup"/> (from <see cref="ReadBackup"/>), exactly as it is.</summary>
    public HostsFile Restore(HostsFile backup) => Write(backup._bytes);

    // ---------------------------------------------------------------- changing

    /// <summary>The lines for an entry: more than one when it has more names than Windows reads from a line.</summary>
    static IEnumerable<string> Format(HostsEdit edit) =>
        edit.Names.Chunk(MaxNamesPerLine).Select(names =>
            (edit.Enabled ? "" : "# ") + $"{edit.Address}\t{string.Join(' ', names)}"
            + (edit.Comment.Length > 0 ? $"\t# {edit.Comment}" : ""));

    /// <summary>Adds an entry at the end of the file and saves it. Returns the file as it is now.</summary>
    public HostsFile Add(HostsEdit edit) => Save(lines => lines.AddRange(Format(edit)));

    /// <summary>Replaces an entry (in its place in the file) and saves it.</summary>
    public HostsFile Replace(HostsEntry entry, HostsEdit edit) => Save(lines =>
    {
        lines.RemoveAt(entry.Line);
        lines.InsertRange(entry.Line, Format(edit));
    });

    /// <summary>Turns entries on or off (by commenting them out) and saves the file.</summary>
    public HostsFile SetEnabled(IEnumerable<HostsEntry> entries, bool enabled) => Save(lines =>
    {
        foreach (var entry in entries.Where(e => e.Enabled != enabled))
        {
            var line = lines[entry.Line];
            if (enabled)
            {
                // "#   0.0.0.0 x" → "0.0.0.0 x", keeping the spacing between address and names.
                lines[entry.Line] = line.TrimStart().TrimStart('#').TrimStart();
            }
            else
            {
                lines[entry.Line] = "# " + line;
            }
        }
    });

    /// <summary>Deletes entries and saves the file.</summary>
    public HostsFile Remove(IEnumerable<HostsEntry> entries) => Save(lines =>
    {
        foreach (var index in entries.Select(e => e.Line).Distinct().OrderByDescending(i => i)) lines.RemoveAt(index);
    });

    /// <summary>Puts back the version kept before PacketHound's last change (and keeps the current one in its place).</summary>
    public HostsFile RestoreBackup()
    {
        if (!File.Exists(BackupPath)) throw new FileNotFoundException("There's no earlier version of the hosts file to go back to.", BackupPath);
        return Write(File.ReadAllBytes(BackupPath));
    }

    HostsFile Save(Action<List<string>> change)
    {
        // Changed on a copy, so a failure leaves this one as it was.
        var lines = new List<string>(_lines);
        change(lines);
        var text = string.Join(_newLine, lines) + (lines.Count > 0 ? _newLine : "");
        var body = _encoding.GetBytes(text);
        var bytes = _bom ? new byte[] { 0xEF, 0xBB, 0xBF }.Concat(body).ToArray() : body;
        return Write(bytes);
    }

    /// <summary>
    /// Replaces the file with <paramref name="bytes"/>, unless someone else changed it since it was read. The current
    /// version becomes the backup (for Undo) once the new one is written; if writing fails and the file is unchanged,
    /// the backup stays as it was. The file keeps its permissions and attributes (read-only included).
    /// </summary>
    HostsFile Write(byte[] bytes)
    {
        var current = File.Exists(Path) ? File.ReadAllBytes(Path) : Array.Empty<byte>();
        if (!SHA256.HashData(current).AsSpan().SequenceEqual(_hash)) throw new HostsChangedException();

        // Kept aside first, and only put in the backup's place once the hosts file has changed.
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(BackupPath)!);
        var pendingBackup = BackupPath + ".new";
        File.WriteAllBytes(pendingBackup, current);
        try
        {
            WriteFile(bytes);
        }
        catch
        {
            bool unchanged;
            try { unchanged = File.Exists(Path) ? File.ReadAllBytes(Path).AsSpan().SequenceEqual(current) : current.Length == 0; }
            catch { unchanged = false; }
            // Changed after all (written in place part-way, say): Undo should still put back the version before.
            if (unchanged) File.Delete(pendingBackup);
            else File.Move(pendingBackup, BackupPath, overwrite: true);
            throw;
        }
        File.Move(pendingBackup, BackupPath, overwrite: true);
        Log.Info($"Hosts file saved ({bytes.Length:N0} bytes); the previous version is in {BackupPath}");

        // Names looked up before the change can be cached for a while; start afresh.
        try
        {
            if (!DnsFlushResolverCache()) Log.Error("Could not clear the DNS cache after changing the hosts file");
        }
        catch (Exception ex)
        {
            Log.Error("Could not clear the DNS cache after changing the hosts file", ex);
        }
        return new HostsFile(Path, BackupPath, bytes);
    }

    void WriteFile(byte[] bytes)
    {
        if (!File.Exists(Path))
        {
            File.WriteAllBytes(Path, bytes);
        }
        else
        {
            var attributes = File.GetAttributes(Path);
            // Written next to it and swapped in, so the hosts file is never half-written; ReplaceFile keeps its permissions.
            var temp = Path + ".packethound-new";
            try
            {
                File.WriteAllBytes(temp, bytes);
                if (attributes.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(Path, attributes & ~FileAttributes.ReadOnly);
                try
                {
                    File.Replace(temp, Path, destinationBackupFileName: null);
                }
                catch (IOException ex)
                {
                    // Held open by something that doesn't allow it to be swapped (some security software does): write it in place.
                    Log.Error("Could not swap in the new hosts file; writing it in place", ex);
                    File.WriteAllBytes(Path, bytes);
                }
            }
            finally
            {
                if (File.Exists(temp)) File.Delete(temp);
                if (attributes.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(Path, attributes);
            }
        }
    }

    [DllImport("dnsapi.dll")]
    static extern bool DnsFlushResolverCache();
}
