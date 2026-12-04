using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace PacketHound.Core;

/// <summary>
/// A backup of PacketHound's rules, saved as JSON: its Windows Firewall rules (both groups) and its
/// installer/updater rules. "Until the app quits" rules aren't included: they'd be gone by the next start anyway.
/// </summary>
public sealed class RuleBackup
{
    const string FormatName = "PacketHound rules";

    public string Format { get; set; } = FormatName;
    public int Version { get; set; } = 1;
    public string? AppVersion { get; set; }
    public DateTime Created { get; set; }
    public List<SavedRule> Rules { get; set; } = new();
    public List<SignedCopyRule> InstallerRules { get; set; } = new();

    static readonly JsonSerializerOptions Json = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public static RuleBackup FromCurrent(IEnumerable<SignedCopyRule> installerRules) => new()
    {
        AppVersion = UpdateService.CurrentVersion.ToString(),
        Created = DateTime.Now,
        Rules = FirewallManager.GetRulesForBackup(),
        InstallerRules = installerRules.ToList(),
    };

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));

    public static RuleBackup Load(string path)
    {
        RuleBackup? backup;
        try
        {
            backup = JsonSerializer.Deserialize<RuleBackup>(File.ReadAllText(path), Json);
        }
        catch (JsonException)
        {
            backup = null;
        }
        if (backup?.Format != FormatName) throw new InvalidDataException("This file isn't a PacketHound rules backup.");
        if (backup.Version > 1) throw new InvalidDataException("This backup was made by a newer version of PacketHound. Update PacketHound to restore it.");
        // JSON's null gets past the defaults; a backup edited by hand (or cut short) can have one anywhere.
        if (backup.Rules == null || backup.InstallerRules == null
            || backup.Rules.Any(r => r == null || r.Name == null || r.Description == null || r.Application == null || r.Group == null)
            || backup.InstallerRules.Any(r => r == null || r.FileName == null || r.Signer == null || r.DisplayName == null))
            throw new InvalidDataException("This backup is damaged: some of its rules are incomplete.");
        return backup;
    }
}

/// <summary>A PacketHound firewall rule as kept in a backup: what's needed to make it again.</summary>
public sealed class SavedRule
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Application { get; set; } = "";
    public string? Service { get; set; }
    public int Protocol { get; set; } = 256;
    public string? LocalPorts { get; set; }
    public string? RemotePorts { get; set; }
    public string? LocalAddresses { get; set; }
    public string? RemoteAddresses { get; set; }
    public string? IcmpTypesAndCodes { get; set; }
    public bool Allow { get; set; }
    public bool Enabled { get; set; } = true;
    public string Group { get; set; } = "";
    public int Profiles { get; set; } = 0x7FFFFFFF;
    public string? InterfaceTypes { get; set; }

    /// <summary>
    /// Only outbound program rules in PacketHound's groups are restored, whatever the file says: a backup file
    /// can't be used to add other kinds of rule.
    /// </summary>
    public bool IsRestorable =>
        Name.Length > 0 && !string.IsNullOrWhiteSpace(Application)
        && (Group == FirewallManager.UserGroup || Group == FirewallManager.WindowsGroup)
        && !Description.Contains(FirewallManager.TemporaryMarker, StringComparison.Ordinal);
}

public sealed record RestoreResult(int Rules, int InstallerRules, int Expired);
