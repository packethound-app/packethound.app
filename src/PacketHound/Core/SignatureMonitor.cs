using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PacketHound.Core;

/// <summary>
/// A program you allowed that's no longer signed by whoever signed it when you made its rule. Recorded: that signer
/// (or the signers, if its rules were made at different times). Now: what its signature is now.
/// </summary>
public sealed record SignatureChange(string Path, IReadOnlyList<string> Recorded, SignatureResult Now)
{
    /// <summary>For the Rules list's Status column.</summary>
    public string StateText => Now.Status switch
    {
        SignatureStatus.Valid => "Signature changed",
        SignatureStatus.Invalid => "Signature not valid",
        _ => "No longer signed",
    };

    /// <summary>"signed by “Example Ltd”" (or "“A” or “B”" when rules recorded different signers).</summary>
    public string RecordedText => "signed by " + string.Join(" or ", Recorded.Select(s => $"“{s}”"));

    /// <summary>"is signed by “Other Ltd”", "isn't signed" or "has a signature that isn't valid (…)".</summary>
    public string NowText => Now.Status switch
    {
        SignatureStatus.Valid => $"is signed by “{Now.Signer}”",
        SignatureStatus.Invalid => Now.Problem is { } problem ? $"has a signature that isn't valid: {problem}" : "has a signature that isn't valid",
        _ => "isn't signed",
    };

    public string Explanation => $"When you made this rule, the program was {RecordedText}. Now it {NowText}.";

    // Records compare lists by reference; two checks finding the same change are equal.
    public bool Equals(SignatureChange? other) =>
        other != null && string.Equals(Path, other.Path, StringComparison.OrdinalIgnoreCase)
        && Recorded.SequenceEqual(other.Recorded) && Now == other.Now;

    public override int GetHashCode() => HashCode.Combine(Path.ToLowerInvariant(), Now);
}

/// <summary>
/// Checks that programs you allowed are still signed by whoever signed them when you made their rules. Windows
/// Firewall matches rules by path alone, so a different program put at an allowed program's path is allowed too,
/// and since its connections are never blocked, PacketHound would otherwise never hear of it.
///
/// A file is checked again only when its size or times change, and at every start. Software that can rewrite a file
/// can also set its times back, so this catches programs that were updated or replaced, not every possible trick.
/// </summary>
public sealed class SignatureMonitor
{
    readonly record struct FileStamp(long Length, DateTime Written, DateTime Created);

    /// <summary>How long a mismatch must last, with the file unchanged, before it's reported.</summary>
    public TimeSpan ConfirmAfter { get; init; } = TimeSpan.FromMinutes(1);

    // Only used by Check, which the controller never runs twice at once.
    readonly Dictionary<string, (FileStamp Stamp, SignatureResult Result)> _cache = new(StringComparer.OrdinalIgnoreCase);
    // Mismatches seen once, not yet reported: a check can fail for a moment (the catalog service busy during
    // Windows Update, a file read while it's written), so one is reported only if a later check finds it again.
    readonly Dictionary<string, (FileStamp Stamp, SignatureStatus Status, DateTime FirstSeen)> _unconfirmed = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Mismatches were found that a later check should confirm (in a minute or two, not the usual 10).</summary>
    public bool HasUnconfirmed => _unconfirmed.Count > 0;

    /// <summary>Signed by one of the recorded signers; also when that signer's certificate has merely expired since.</summary>
    static bool Matches(SignatureResult result, IReadOnlyList<string> signers) =>
        (result.Signer ?? result.ExpiredSigner) is { } name && signers.Contains(name, StringComparer.Ordinal);

    /// <summary>
    /// Checks each program against the signers recorded for it (path → signers), and returns those whose signature
    /// no longer matches. Programs that are missing, on a network drive or can't be read are skipped. Slow: run it off
    /// the UI thread.
    /// </summary>
    public Dictionary<string, SignatureChange> Check(IReadOnlyDictionary<string, IReadOnlyList<string>> expected)
    {
        var changes = new Dictionary<string, SignatureChange>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in _cache.Keys.Where(p => !expected.ContainsKey(p)).ToList()) _cache.Remove(path);
        foreach (var path in _unconfirmed.Keys.Where(p => !expected.ContainsKey(p)).ToList()) _unconfirmed.Remove(path);

        foreach (var (path, signers) in expected)
        {
            try
            {
                if (ProgramPresence.Check(path) != ProgramState.Present || !File.Exists(path)) continue; // also skips network paths
                var info = new FileInfo(path);
                var stamp = new FileStamp(info.Length, info.LastWriteTimeUtc, info.CreationTimeUtc);
                SignatureResult result;
                if (_cache.TryGetValue(path, out var cached) && cached.Stamp == stamp)
                {
                    result = cached.Result;
                }
                else
                {
                    result = Signature.Check(path);
                    // Couldn't be read (being updated, say): no verdict, and checked again next time.
                    if (result.Status == SignatureStatus.Unknown)
                    {
                        _cache.Remove(path);
                        continue;
                    }
                    if (!Matches(result, signers))
                    {
                        // A new mismatch counts once a later check of the unchanged file agrees.
                        var now = DateTime.UtcNow;
                        if (!_unconfirmed.TryGetValue(path, out var seen) || seen.Stamp != stamp || seen.Status != result.Status)
                        {
                            _unconfirmed[path] = (stamp, result.Status, now);
                            continue;
                        }
                        if (now - seen.FirstSeen < ConfirmAfter) continue;
                    }
                    _unconfirmed.Remove(path);
                    _cache[path] = (stamp, result);
                }
                if (Matches(result, signers)) continue;
                changes[path] = new SignatureChange(path, signers, result);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                Log.Error($"Could not check the signature of {path}", ex);
            }
        }
        return changes;
    }
}
