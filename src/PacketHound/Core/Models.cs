using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Windows.Media;

namespace PacketHound.Core;

/// <summary>SameAsBefore: copy the rules of the app's earlier version (see <see cref="PendingRequest.PreviousVersion"/>).</summary>
public enum PromptDecision { Later, Allow, Block, Dismiss, SameAsBefore }

/// <summary>
/// A rule as changed in the Edit dialog. Destination is null for any address, Port null for any port (both null:
/// "Any connection"). Temporary: until the app quits; Expires: a timed rule's end. KeepForUpdates applies to all of
/// the app's rules (null: it wasn't offered for this rule).
/// </summary>
public sealed record RuleEdit(bool Allow, RuleDestination? Destination, RulePort? Port, bool Temporary, DateTime? Expires,
    bool? KeepForUpdates = null);

public static class TimeText
{
    /// <summary>"18:30" today, "midnight" for the end of today, "tomorrow 09:00", or the date and time.</summary>
    public static string When(DateTime t) =>
        t.Date == DateTime.Today ? t.ToString("t")
        : t == DateTime.Today.AddDays(1) ? "midnight"
        : t.Date == DateTime.Today.AddDays(1) ? "tomorrow " + t.ToString("t")
        : t.ToString("g");
}

/// <summary>
/// One entry in the prompt's "Applies to" list. Destination is null for "Any connection". Address and
/// HostName are the connection the entry was built from, used to seed a host or domain rule.
/// </summary>
public sealed record ScopeOption(string Label, RuleDestination? Destination, string Address, string? HostName)
{
    public override string ToString() => Label;
}

/// <summary>One entry in the prompt's "Port" list. Port is null for "Any port".</summary>
public sealed record PortOption(string Label, RulePort? Port)
{
    public override string ToString() => Label;
}

/// <summary>An app waiting for the user's Allow/Block decision. Updated as more attempts arrive.</summary>
public sealed class PendingRequest : INotifyPropertyChanged
{
    public PendingRequest(AppDetails app, BlockedConnection first)
    {
        App = app;
        FirstSeen = first.Time;
        ProcessName = TryGetProcessName(first.ProcessId);
        InTempFolder = TempFolders.Contains(app.Path);
        Update(first);
    }

    /// <summary>Runs from a temporary folder: probably an installer or updater that unpacks to a new folder each time.</summary>
    public bool InTempFolder { get; }

    public string FileName => System.IO.Path.GetFileName(AppPath);

    /// <summary>Verified Authenticode signer, filled in shortly after the request is created (null: unsigned or not checked yet).</summary>
    public string? Signer => Signature?.Signer;

    /// <summary>The signature has been checked (so a null <see cref="Signer"/> means it has no valid signature).</summary>
    public bool SignerChecked => Signature != null;

    /// <summary>The result of the signature check; null until it's done.</summary>
    public SignatureResult? Signature { get; private set; }

    /// <summary>Things about the program worth a closer look before allowing it (see <see cref="ProgramWarnings"/>), worst first.</summary>
    public IReadOnlyList<string> Warnings { get; private set; } = Array.Empty<string>();

    public void SetSignature(SignatureResult signature, IReadOnlyList<string> warnings)
    {
        Signature = signature;
        Warnings = warnings;
        Changed();
    }

    /// <summary>An earlier version of this program (in another versioned folder) that has rules; found when the request is made.</summary>
    public PreviousVersion? PreviousVersion { get; init; }

    /// <summary>
    /// "Same as before" is safe to offer: there's an earlier version, and if its signer was recorded, this
    /// program's signature has been checked and is the same signer's.
    /// </summary>
    public bool CanKeepPreviousRules =>
        PreviousVersion is { } previous && (previous.Signer == null || SignerChecked && Signer == previous.Signer);

    /// <summary>For script hosts and interpreters: the prompt shows the command line of the process that connected.</summary>
    public bool ShowsCommandLine => WindowsAppClassifier.ShowsCommandLine(AppPath);

    public string? CommandLine { get; private set; }
    bool _commandLineChecked;

    public string CommandLineText => CommandLine ?? (_commandLineChecked ? "Unknown: the process has already exited" : "Looking it up…");

    /// <summary>The command line of process <paramref name="pid"/>; ignored if a newer attempt came from another process meanwhile.</summary>
    public void SetCommandLine(int pid, string? commandLine)
    {
        if (pid != ProcessId) return;
        // A newer process that has already exited keeps the last command line seen.
        if (commandLine != null || CommandLine == null) CommandLine = commandLine;
        _commandLineChecked = true;
        Changed();
    }

    /// <summary>Waiting because of quiet mode (rather than the user's "Decide later"); asked about when it ends.</summary>
    public bool QuietDeferred { get; set; }

    public AppDetails App { get; }
    public string AppPath => App.Path;
    public string DisplayName => App.DisplayName;
    public ImageSource? Icon => App.Icon;
    public string Publisher => string.IsNullOrEmpty(App.Publisher) ? "Unknown publisher" : App.Publisher;

    /// <summary>
    /// For the prompt: the verified signer when there is one. <see cref="Publisher"/> alone is only what the
    /// file says about itself, which any program can set to "Microsoft Corporation".
    /// </summary>
    public string PublisherText =>
        !SignerChecked ? $"{Publisher} · checking signature…"
        : Signer != null ? $"{Signer} · verified signature"
        : Signature?.Status == SignatureStatus.Invalid ? $"{Publisher} · signature not valid"
        : Signature?.Status == SignatureStatus.Unknown ? $"{Publisher} · signature couldn't be checked"
        : $"{Publisher} · not signed";
    public DateTime FirstSeen { get; }

    public int ProcessId { get; private set; }
    public string? ProcessName { get; }
    public string RemoteAddress { get; private set; } = "";
    public int RemotePort { get; private set; }
    public string ProtocolName { get; private set; } = "";
    public string? HostName { get; private set; }
    public int Attempts { get; private set; }

    public string DestinationTitle => HostName ?? RemoteAddress;

    public string DestinationDetail
    {
        get
        {
            var service = RulePort.ServiceName(RemotePort) is { } s ? $" ({s})" : "";
            var port = RemotePort > 0 ? $"{ProtocolName} port {RemotePort}{service}" : ProtocolName;
            return HostName != null ? $"{RemoteAddress}  ·  {port}" : port;
        }
    }

    public string ProcessText => ProcessName != null ? $"{ProcessName}.exe (PID {ProcessId})" : $"PID {ProcessId}";

    public string AttemptsText
    {
        get
        {
            var text = Attempts == 1 ? "1 attempt blocked so far" : $"{Attempts} attempts blocked so far";
            var count = _addressesSeen.Count;
            return count > 1 ? $"{text}, to {count}{(count >= MaxAddressesCounted ? "+" : "")} different addresses" : text;
        }
    }

    // ---------------------------------------------------------------- every destination it tried

    /// <summary>A destination the app tried while waiting, offered under "Applies to".</summary>
    public sealed class SeenDestination
    {
        public SeenDestination(string address) => Address = address;
        public string Address { get; }
        public int Port { get; set; }
        public string? HostName { get; set; }
    }

    // Offered in the prompt, in the order first tried. Later ones are only counted: nobody picks one of 50 addresses.
    const int MaxDestinations = 50;
    const int MaxAddressesCounted = 1000;
    readonly List<SeenDestination> _destinations = new();
    readonly HashSet<string> _addressesSeen = new();

    public IReadOnlyList<SeenDestination> Destinations => _destinations;

    /// <summary>
    /// The addresses a rule for <paramref name="destination"/> starts with: the one chosen, plus, for a host or
    /// domain, every other address the app tried whose name it covers.
    /// </summary>
    public List<string> AddressesFor(RuleDestination destination, string chosen)
    {
        var list = new List<string> { chosen };
        if (destination.Scope != RuleScope.Address)
            list.AddRange(_destinations.Where(d => d.HostName != null && destination.Matches(d.HostName)).Select(d => d.Address));
        return list.Distinct().ToList();
    }

    public int PortFor(string address) => _destinations.FirstOrDefault(d => d.Address == address)?.Port ?? RemotePort;

    // The TCP and UDP ports it tried, offered under "Port" in the order first tried.
    const int MaxPorts = 10;
    readonly List<RulePort> _ports = new();

    public IReadOnlyList<RulePort> Ports => _ports;

    DateTime? _snoozedUntil;

    /// <summary>After "Decide later": when to ask again. Null once that time has passed (or while in the prompt queue).</summary>
    public DateTime? SnoozedUntil
    {
        get => _snoozedUntil;
        set { _snoozedUntil = value; Changed(); }
    }

    public bool IsSnoozed => SnoozedUntil > DateTime.Now;

    public string DeferredText => QuietDeferred ? "Quiet mode · asks when it ends, if it's running"
        : SnoozedUntil is { } until ? $"Asks again at {until:t} if it's running"
        : "Asks again when it next connects";

    public void Update(BlockedConnection c)
    {
        Attempts++;
        ProcessId = c.ProcessId;
        if (_addressesSeen.Count < MaxAddressesCounted) _addressesSeen.Add(c.RemoteAddress);
        var seen = _destinations.FirstOrDefault(d => d.Address == c.RemoteAddress);
        if (seen == null && _destinations.Count < MaxDestinations) _destinations.Add(seen = new SeenDestination(c.RemoteAddress));
        if (seen != null) seen.Port = c.RemotePort;
        if (RulePort.ForConnection(c.Protocol, c.RemotePort) is { } port && !_ports.Contains(port) && _ports.Count < MaxPorts)
            _ports.Add(port);
        if (c.RemoteAddress != RemoteAddress) HostName = seen?.HostName;
        RemoteAddress = c.RemoteAddress;
        RemotePort = c.RemotePort;
        ProtocolName = c.ProtocolName;
        Changed();
    }

    /// <summary>The name found for an address the app tried (looked up in the background).</summary>
    public void SetHostName(string address, string? name)
    {
        if (string.IsNullOrEmpty(name)) return;
        if (_destinations.FirstOrDefault(d => d.Address == address) is { } seen) seen.HostName = name;
        if (address == RemoteAddress) HostName = name;
        Changed();
    }

    static string? TryGetProcessName(int pid)
    {
        try { using var p = Process.GetProcessById(pid); return p.ProcessName; }
        catch { return null; }
    }

    void Changed() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class ActivityEntry : INotifyPropertyChanged
{
    public DateTime Time { get; init; }
    /// <summary>Date and time in the user's regional format, with seconds (Rules shows "g", minutes only).</summary>
    public string TimeText => Time.ToString("G");
    public string AppName { get; init; } = "";
    public string AppPath { get; init; } = "";
    public string RemoteAddress { get; init; } = "";
    public int RemotePort { get; init; }
    public string Protocol { get; init; } = "";
    public string Result { get; init; } = "";

    string? _host;
    public string? HostName
    {
        get => _host;
        set { _host = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Destination))); }
    }

    public string Destination =>
        (HostName != null ? $"{HostName} ({RemoteAddress})" : RemoteAddress) + (RemotePort > 0 ? $" : {RemotePort}" : "");

    public event PropertyChangedEventHandler? PropertyChanged;
}

/// <summary>A row in the Rules list: a Windows Firewall rule, or a signed-copy rule kept in PacketHound's settings.</summary>
public sealed class RuleRow
{
    public FirewallRuleInfo? Rule { get; init; }
    public SignedCopyRule? SignedCopy { get; init; }
    public ProgramState Program { get; init; }
    public bool IsMissing => Program == ProgramState.Missing;

    /// <summary>The program you allowed is no longer signed by whoever signed it when you made its rule (null: no change found).</summary>
    public SignatureChange? SignatureChange { get; init; }

    /// <summary>Tinted in the list: the program is gone, or its signature changed.</summary>
    public bool NeedsAttention => IsMissing || SignatureChange != null;
    public bool IsWindowsAuto => Rule?.IsWindowsAuto == true;
    public string Name => Rule?.Name ?? "signed:" + SignedCopy!.Key;
    public string AppName => Rule?.DisplayName ?? SignedCopy!.DisplayName;
    public string Path => Rule?.ApplicationName ?? $"Any copy of {SignedCopy!.FileName} ({SignedCopy.Signer})";
    public bool IsAllow => Rule?.Allow ?? SignedCopy!.Allow;
    public string Action => IsAllow ? "Allow" : "Block";
    public string Kind => SignedCopy != null ? "Installer / updater" :Rule!.IsWindowsAuto ? "Windows (automatic)" : "Your decision";
    /// <summary>Why the Edit button is off for this row; null when it can be edited.</summary>
    public string? CannotEditReason =>
        SignedCopy != null ? "Installer and updater rules can only be switched between Allow and Block."
        : IsMissing ? "This program is no longer on this PC, so the rule does nothing."
        : Rule!.HasOtherConditions ? "This rule only covers some connections (port ranges, services or addresses set outside PacketHound), which PacketHound can't edit."
        : null;

    public bool CanEdit => CannotEditReason == null;

    public string AppliesTo => Rule == null ? "Any connection"
        : Rule.HasOtherConditions && !Rule.IsLimited ? "Some connections"
        : Rule.ScopeLabel;
    public DateTime? CreatedDate => Rule?.Created ?? SignedCopy!.Created;
    public string Created => CreatedDate?.ToString("g") ?? "";
    public string State =>
        Rule == null ? ""
        : IsMissing ? "Program not found"
        : Program == ProgramState.DriveUnavailable ? "Drive not connected"
        : SignatureChange != null ? SignatureChange.StateText
        : !Rule.Enabled ? "Disabled"
        : Rule.IsTemporary ? "Until app quits"
        : Rule.Expires is { } expires ? $"Until {TimeText.When(expires)}"
        : Rule.KeepForUpdates ? "Kept for updates" : "";

    public string? StateTip => Program switch
    {
        ProgramState.Missing => "This program is no longer on this PC, so the rule does nothing. Use “Remove missing” to delete it.",
        ProgramState.DriveUnavailable => "The drive this program is on isn't connected right now.",
        _ when SignatureChange is { } change => change.Explanation
            + " If you didn't expect this program to change, block it. If it's an update you trust, select the rule and click “Accept new signature”.",
        _ when SignedCopy != null => "This installer or updater runs from a new temporary folder each time. Your answer applies to every copy in a temporary folder with the same file name and a valid signature from the same publisher.",
        _ when State == "Kept for updates" => $"When this app updates into a new version folder, the new version gets the same rules without asking, if it's signed by {Rule!.Signer ?? "the same publisher"}. Click “Edit…” to turn this off.",
        _ => null,
    };
}
