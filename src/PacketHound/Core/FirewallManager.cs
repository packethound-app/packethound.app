using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace PacketHound.Core;

/// <summary>Windows Firewall can't make a rule for this program's path (too long, or a "~" it can't check).</summary>
public sealed class RulePathException(string message, Exception? inner = null) : Exception(message, inner);

public sealed class FirewallRuleInfo
{
    public string Name { get; init; } = "";
    public string ApplicationName { get; init; } = "";
    public bool Allow { get; init; }
    public bool Enabled { get; init; }
    public string Grouping { get; init; } = "";
    public string Description { get; init; } = "";

    /// <summary>The rule only applies to some protocols/ports/addresses rather than the whole app.</summary>
    public bool IsScoped { get; init; }

    /// <summary>
    /// The rule has conditions PacketHound doesn't make, such as a port range, a service or addresses without a
    /// destination (set in wf.msc, say), so PacketHound can't show or edit exactly what it covers.
    /// </summary>
    public bool HasOtherConditions { get; init; }

    /// <summary>For PacketHound rules limited to an IP, host or domain: what they cover. Null for whole-app rules.</summary>
    public RuleDestination? Destination { get; init; }

    /// <summary>For PacketHound rules limited to one TCP or UDP port: that port. Null for rules that cover every port.</summary>
    public RulePort? Port { get; init; }

    /// <summary>A PacketHound rule that covers only some connections: one destination, one port, or both.</summary>
    public bool IsLimited => Destination != null || Port != null;

    /// <summary>"Any connection", or the destination and/or port the rule is limited to.</summary>
    public string ScopeLabel => RuleScopeText.For(Destination, Port);

    /// <summary>Remote IPs of a destination rule, normalized (see <see cref="FirewallManager.NormalizeAddress"/>).</summary>
    public IReadOnlySet<string> Addresses { get; init; } = new HashSet<string>();

    /// <summary>Removed automatically when the app quits.</summary>
    public bool IsTemporary => IsPacketHound && Description.Contains(FirewallManager.TemporaryMarker, StringComparison.Ordinal);

    /// <summary>A signed update of the app, in another versioned folder, gets this rule without a prompt.</summary>
    public bool KeepForUpdates => IsPacketHound && Description.EndsWith(FirewallManager.KeepForUpdatesMarker, StringComparison.Ordinal);

    /// <summary>When a timed rule ("for 1 hour") is removed; null for rules without an end time.</summary>
    public DateTime? Expires => IsPacketHound ? FirewallManager.ExpiresFrom(Description) : null;

    /// <summary>The program's verified signer when the rule was made (recorded for rules made from the prompt).</summary>
    public string? Signer
    {
        get
        {
            if (!IsPacketHound) return null;
            var m = FirewallManager.SignerPattern.Match(Description);
            return m.Success ? FirewallManager.FromDescriptionText(m.Groups[1].Value) : null;
        }
    }

    public bool IsPacketHound => Grouping == FirewallManager.UserGroup || Grouping == FirewallManager.WindowsGroup;
    public bool IsWindowsAuto => Grouping == FirewallManager.WindowsGroup;

    public DateTime? Created
    {
        get
        {
            var m = Regex.Match(Description, @"on (\d{4}-\d{2}-\d{2} \d{2}:\d{2})");
            return m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
        }
    }

    public string DisplayName
    {
        get
        {
            var n = Name.StartsWith(FirewallManager.RulePrefix, StringComparison.Ordinal)
                ? Name[FirewallManager.RulePrefix.Length..] : Name;
            n = Regex.Replace(n, @"\s*\[[0-9a-f]{6}\]$", "");
            var arrow = n.LastIndexOf(" → ", StringComparison.Ordinal);
            return IsLimited && arrow > 0 ? n[..arrow] : n;
        }
    }
}

/// <summary>
/// Thin wrapper over the Windows Firewall COM API (HNetCfg.FwPolicy2 / INetFwPolicy2).
/// Every rule PacketHound creates is a normal Windows Firewall rule, visible in wf.msc under
/// the "PacketHound" groups, so it keeps working even if PacketHound is uninstalled.
/// </summary>
public static class FirewallManager
{
    public const string UserGroup = "PacketHound";
    public const string WindowsGroup = "PacketHound (Windows components)";
    public const string RulePrefix = "PacketHound: ";
    public const string TemporaryMarker = "Removed when the app quits.";
    /// <summary>Always the end of the description, so a signer's name in the middle of it can't pass for it.</summary>
    public const string KeepForUpdatesMarker = "Kept for signed updates.";
    internal static readonly Regex ExpiresPattern = new(@"\s*Expires (\d{4}-\d{2}-\d{2} \d{2}:\d{2})\.", RegexOptions.CultureInvariant);
    internal static readonly Regex SignerPattern = new(@"signed by “([^”]+)”", RegexOptions.CultureInvariant);

    /// <summary>The note that records who signed the program, read back by <see cref="FirewallRuleInfo.Signer"/>.</summary>
    public static string? SignerNote(string? signer) => signer == null ? null : $" (signed by “{ToDescriptionText(signer)}”)";

    // Windows Firewall refuses a rule whose name or description contains "|" (E_INVALIDARG, "Value does not fall within
    // the expected range"). In a description it's stored as "¦", which turns back into "|" when a signer is read, so the
    // signer still compares equal to the program's.
    const char Pipe = '|', PipeStandIn = '¦';
    internal static string ToDescriptionText(string text) => text.Replace(Pipe, PipeStandIn);
    internal static string FromDescriptionText(string text) => text.Replace(PipeStandIn, Pipe);

    /// <summary>The longest program path Windows Firewall takes in a rule; a longer one is refused (E_INVALIDARG).</summary>
    const int MaxApplicationPath = 259;

    /// <summary>Fails with a clear message, before anything is changed, for a program path the firewall would refuse.</summary>
    static void CheckApplicationPath(string appPath)
    {
        if (appPath.Length > MaxApplicationPath)
            throw new RulePathException(
                $"Windows Firewall can't make rules for programs whose path is longer than {MaxApplicationPath} characters " +
                $"(this one is {appPath.Length}).");
    }

    /// <summary>
    /// Adds a rule. A program path with "~" is only accepted when the firewall service can open it and finds it's
    /// already the full (not 8.3 short) name; it can't look inside a user's own folders, so a program in the Temp
    /// folder such as an uninstaller's copy of itself (…\Temp\~nsuA.tmp\Un_A.exe) is refused with E_INVALIDARG.
    /// </summary>
    static void AddToFirewall(object rule, string appPath)
    {
        dynamic policy = CreatePolicy();
        try
        {
            policy.Rules.Add((dynamic)rule);
        }
        catch (ArgumentException ex) when (appPath.Contains('~'))
        {
            throw new RulePathException(
                "Windows Firewall can't make rules for this program: its path has a \"~\" in it, which Windows only accepts " +
                "in folders it can look inside. Temporary copies that uninstallers and installers run from your Temp " +
                "folder are like this.", ex);
        }
    }
    const int MaxRemoteAddresses = 1000;

    public const int ActionBlock = 0;
    public const int ActionAllow = 1;
    const int DirectionOut = 2;
    const int ProtocolAny = 256;
    const int ProfilesAll = 0x7FFFFFFF;

    /// <summary>Domain, Private, Public.</summary>
    public static readonly int[] Profiles = { 1, 2, 4 };

    public static string ProfileName(int p) => p switch { 1 => "Domain", 2 => "Private", 4 => "Public", _ => p.ToString() };

    static dynamic CreatePolicy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    // INetFwPolicy2 exposes several *indexed* properties (by profile); late-bound IDispatch handles them.
    static object? GetIndexed(object o, string property, int index) =>
        o.GetType().InvokeMember(property, BindingFlags.GetProperty, null, o, new object[] { index });

    static void SetIndexed(object o, string property, int index, object value) =>
        o.GetType().InvokeMember(property, BindingFlags.SetProperty, null, o, new[] { index, value });

    public static int GetDefaultOutboundAction(int profile) =>
        Convert.ToInt32(GetIndexed(CreatePolicy(), "DefaultOutboundAction", profile));

    public static void SetDefaultOutboundAction(int profile, int action) =>
        SetIndexed(CreatePolicy(), "DefaultOutboundAction", profile, action);

    public static bool IsFirewallEnabled(int profile) =>
        Convert.ToBoolean(GetIndexed(CreatePolicy(), "FirewallEnabled", profile));

    public static int CurrentProfileTypes => Convert.ToInt32(CreatePolicy().CurrentProfileTypes);

    /// <summary>All outbound rules that target a specific program.</summary>
    public static List<FirewallRuleInfo> GetOutboundProgramRules()
    {
        var result = new List<FirewallRuleInfo>();
        dynamic policy = CreatePolicy();
        foreach (dynamic r in policy.Rules)
        {
            try
            {
                if ((int)r.Direction != DirectionOut) continue;
                string? app = r.ApplicationName;
                if (string.IsNullOrWhiteSpace(app)) continue;

                int protocol = r.Protocol;
                string remoteAddresses = (string?)r.RemoteAddresses ?? "*";
                string remotePorts = "*";
                if (protocol == 6 || protocol == 17) remotePorts = (string?)r.RemotePorts ?? "*";
                string? service = r.ServiceName;

                string grouping = (string?)r.Grouping ?? "";
                string description = (string?)r.Description ?? "";
                var destination = grouping == UserGroup ? RuleDestination.FromDescription(description) : null;
                string name = (string?)r.Name ?? "";
                // The update-check rule is PacketHound's decision about itself, not a rule for one port that leaves
                // its other connections to be asked about (or copied, or edited, as such).
                var port = grouping == UserGroup && !IsSelfRule(name) ? RulePort.FromRule(protocol, remotePorts) : null;
                var hasService = !string.IsNullOrEmpty(service) && service != "*";
                // Conditions on this PC's side (set in wf.msc, say): the rule then covers only some of the app's connections.
                var hasLocalConditions = HasLocalConditions(r, protocol);

                result.Add(new FirewallRuleInfo
                {
                    Name = name,
                    ApplicationName = NormalizePath(app),
                    Allow = (int)r.Action == ActionAllow,
                    Enabled = (bool)r.Enabled,
                    Grouping = grouping,
                    Description = description,
                    Destination = destination,
                    Port = port,
                    Addresses = destination != null ? ParseAddresses(remoteAddresses) : new HashSet<string>(),
                    IsScoped = protocol != ProtocolAny || remoteAddresses != "*" || remotePorts != "*" || hasService || hasLocalConditions,
                    HasOtherConditions = protocol != ProtocolAny && port == null || remoteAddresses != "*" && destination == null || hasService
                                         || hasLocalConditions,
                });
            }
            catch
            {
                // Skip rules with properties we can't read.
            }
        }
        return result;
    }

    /// <summary>
    /// Whether a rule is limited by local ports, local addresses, network type (wired, wireless…) or network profile
    /// (domain, private, public). Each is read on its own: one that can't be read counts as no limit, rather than
    /// the whole rule being skipped (which would make PacketHound ask about its app again).
    /// </summary>
    static bool HasLocalConditions(dynamic r, int protocol)
    {
        static bool Limited(string? value) => !string.IsNullOrEmpty(value) && value != "*";
        bool Read(Func<bool> limited)
        {
            try { return limited(); }
            catch { return false; }
        }
        return (protocol is 6 or 17 && Read(() => Limited((string?)r.LocalPorts)))
               || Read(() => Limited((string?)r.LocalAddresses))
               || Read(() => (string?)r.InterfaceTypes is { Length: > 0 } types && !types.Equals("All", StringComparison.OrdinalIgnoreCase))
               || Read(() => ((int)r.Profiles & ProfilesAllBits) != ProfilesAllBits);
    }

    // Domain, private and public: a rule with all three applies on every network.
    const int ProfilesAllBits = 0x7;

    public static List<FirewallRuleInfo> GetPacketHoundRules() =>
        GetOutboundProgramRules().Where(r => r.IsPacketHound).ToList();

    /// <summary>PacketHound's outbound program rules with everything needed to make them again ("until it quits" ones left out).</summary>
    public static List<SavedRule> GetRulesForBackup()
    {
        var result = new List<SavedRule>();
        dynamic policy = CreatePolicy();
        foreach (dynamic r in policy.Rules)
        {
            try
            {
                if ((int)r.Direction != DirectionOut) continue;
                var saved = new SavedRule
                {
                    Name = (string?)r.Name ?? "",
                    Description = (string?)r.Description ?? "",
                    Application = (string?)r.ApplicationName ?? "",
                    Service = (string?)r.ServiceName,
                    Protocol = (int)r.Protocol,
                    LocalAddresses = (string?)r.LocalAddresses,
                    RemoteAddresses = (string?)r.RemoteAddresses,
                    Allow = (int)r.Action == ActionAllow,
                    Enabled = (bool)r.Enabled,
                    Group = (string?)r.Grouping ?? "",
                    Profiles = (int)r.Profiles,
                    InterfaceTypes = (string?)r.InterfaceTypes,
                };
                if (!saved.IsRestorable) continue;
                if (saved.Protocol is 6 or 17)
                {
                    saved.LocalPorts = (string?)r.LocalPorts;
                    saved.RemotePorts = (string?)r.RemotePorts;
                }
                else if (saved.Protocol is 1 or 58)
                {
                    saved.IcmpTypesAndCodes = (string?)r.IcmpTypesAndCodes;
                }
                result.Add(saved);
            }
            catch
            {
                // Skip rules with properties we can't read.
            }
        }
        return result;
    }

    /// <summary>Makes a rule from a backup. Always an outbound rule (see <see cref="SavedRule.IsRestorable"/>).</summary>
    /// <summary>
    /// Makes the firewall rule for a backed-up one without adding it: the firewall checks each value as it's set, so
    /// a damaged backup fails here, before anything has changed. Add the result with <see cref="AddPreparedRule"/>.
    /// </summary>
    public static object PrepareSavedRule(SavedRule saved)
    {
        if (!saved.IsRestorable) throw new ArgumentException("Not a PacketHound rule.", nameof(saved));
        static bool Set(string? value) => !string.IsNullOrEmpty(value) && value != "*";

        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
        rule.Name = saved.Name;
        rule.Description = saved.Description;
        rule.ApplicationName = saved.Application;
        if (Set(saved.Service)) rule.ServiceName = saved.Service;
        rule.Protocol = saved.Protocol; // before ports and ICMP types
        if (saved.Protocol is 6 or 17)
        {
            if (Set(saved.LocalPorts)) rule.LocalPorts = saved.LocalPorts;
            if (Set(saved.RemotePorts)) rule.RemotePorts = saved.RemotePorts;
        }
        if (saved.Protocol is 1 or 58 && Set(saved.IcmpTypesAndCodes)) rule.IcmpTypesAndCodes = saved.IcmpTypesAndCodes;
        if (Set(saved.LocalAddresses)) rule.LocalAddresses = saved.LocalAddresses;
        if (Set(saved.RemoteAddresses)) rule.RemoteAddresses = saved.RemoteAddresses;
        rule.Direction = DirectionOut;
        rule.Action = saved.Allow ? ActionAllow : ActionBlock;
        rule.Profiles = saved.Profiles;
        rule.InterfaceTypes = string.IsNullOrEmpty(saved.InterfaceTypes) ? "All" : saved.InterfaceTypes;
        rule.Grouping = saved.Group;
        rule.Enabled = saved.Enabled;
        return rule;
    }

    /// <summary>Adds a rule made by <see cref="PrepareSavedRule"/>.</summary>
    public static void AddPreparedRule(object rule)
    {
        dynamic policy = CreatePolicy();
        policy.Rules.Add((dynamic)rule);
    }

    /// <summary>When a timed rule ends, from its description; null for rules without an end time.</summary>
    public static DateTime? ExpiresFrom(string description)
    {
        var m = ExpiresPattern.Match(description);
        return m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
    }

    /// <summary>
    /// Creates (or replaces) the whole-app PacketHound rule for an application. Any destination rules
    /// the app had are removed too, since this decision covers every connection. Returns the rule's name.
    /// </summary>
    public static string SetAppRule(string appPath, string displayName, bool allow, bool windowsComponent, bool temporary = false,
        string? note = null, DateTime? expires = null)
    {
        CheckApplicationPath(appPath);
        RemovePacketHoundRulesFor(appPath);
        note = windowsComponent ? " (Windows component, allowed automatically)" : note ?? "";
        var name = BuildRuleName(displayName, appPath);
        AddRule(name, appPath, allow, windowsComponent ? WindowsGroup : UserGroup, Describe(note, null, temporary, expires), remoteAddresses: null);
        Log.Info($"{(allow ? "Allow" : "Block")} rule created for {appPath}{(windowsComponent ? " (Windows)" : "")}{Lifetime(temporary, expires)}");
        return name;
    }

    /// <summary>
    /// Creates (or replaces) a rule limited to one destination, one port, or both. <paramref name="addresses"/> are
    /// the destination's IPs (ignored without a destination). Other rules for the app are left alone, except one
    /// for the same destination and port, which this replaces. Returns the rule's name.
    /// </summary>
    public static string SetLimitedRule(string appPath, string displayName, bool allow, RuleDestination? destination, RulePort? port,
        IEnumerable<string>? addresses, bool temporary, DateTime? expires = null, string? note = null)
    {
        if (destination == null && port == null) throw new ArgumentException("A limited rule needs a destination or a port.", nameof(destination));
        CheckApplicationPath(appPath);
        string? remoteAddresses = null;
        if (destination != null)
        {
            var list = (addresses ?? Enumerable.Empty<string>()).Select(NormalizeAddress).OfType<string>().Distinct().Take(MaxRemoteAddresses).ToList();
            if (list.Count == 0) throw new ArgumentException("No valid IP address for the rule.", nameof(addresses));
            remoteAddresses = string.Join(",", list);
        }

        var name = BuildRuleName(displayName, appPath, destination, port);
        if (GetPacketHoundRules().Any(r => r.Name == name)) RemoveRule(name);
        AddRule(name, appPath, allow, UserGroup, Describe(note ?? "", destination, temporary, expires), remoteAddresses, port);
        var count = remoteAddresses == null ? "" : $" ({remoteAddresses.Count(ch => ch == ',') + 1} addresses)";
        Log.Info($"{(allow ? "Allow" : "Block")} rule for {appPath} → {RuleScopeText.For(destination, port)}{count}{Lifetime(temporary, expires)}");
        return name;
    }

    static string Lifetime(bool temporary, DateTime? expires) =>
        temporary ? " until it quits" : expires is { } e ? string.Create(CultureInfo.InvariantCulture, $" until {e:yyyy-MM-dd HH:mm}") : "";

    /// <summary>Adds addresses to a destination rule. Returns true if the rule changed.</summary>
    public static bool AddRemoteAddresses(string ruleName, IEnumerable<string> addresses)
    {
        dynamic policy = CreatePolicy();
        dynamic rule = policy.Rules.Item(ruleName);
        string current = (string?)rule.RemoteAddresses ?? "*";
        if (current == "*") return false; // a whole-app rule; never narrow it

        var existing = ParseAddresses(current);
        var added = addresses.Select(NormalizeAddress).OfType<string>().Where(a => !existing.Contains(a)).Distinct().ToList();
        if (added.Count == 0) return false;

        var all = current.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Concat(added).ToList();
        if (all.Count > MaxRemoteAddresses) all = all.Skip(all.Count - MaxRemoteAddresses).ToList(); // drop the oldest
        rule.RemoteAddresses = string.Join(",", all);
        Log.Info($"Rule '{ruleName}': added {string.Join(", ", added)}");
        return true;
    }

    static string Describe(string note, RuleDestination? destination, bool temporary, DateTime? expires = null)
    {
        var text = string.Create(CultureInfo.InvariantCulture, $"Created by PacketHound on {DateTime.Now:yyyy-MM-dd HH:mm}{note}.");
        if (destination != null) text += " " + destination.DescriptionText;
        if (temporary) text += " " + TemporaryMarker;
        if (expires is { } e) text += string.Create(CultureInfo.InvariantCulture, $" Expires {e:yyyy-MM-dd HH:mm}.");
        return ToDescriptionText(text);
    }

    static void AddRule(string name, string appPath, bool allow, string grouping, string description, string? remoteAddresses,
        RulePort? port = null)
    {
        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
        rule.Name = name;
        rule.Description = description;
        rule.ApplicationName = appPath;
        rule.Protocol = port?.Protocol ?? ProtocolAny; // before ports
        if (port != null) rule.RemotePorts = port.Port.ToString(CultureInfo.InvariantCulture);
        if (remoteAddresses != null) rule.RemoteAddresses = remoteAddresses;
        rule.Direction = DirectionOut;
        rule.Action = allow ? ActionAllow : ActionBlock;
        rule.Profiles = ProfilesAll;
        rule.InterfaceTypes = "All";
        rule.Grouping = grouping;
        rule.Enabled = true;
        AddToFirewall(rule, appPath);
    }

    const string SelfRuleTitle = "PacketHound (update checks, HTTPS only)";

    /// <summary>PacketHound's own update-check rule (from <see cref="EnsureSelfRule"/>).</summary>
    static bool IsSelfRule(string name) => name.StartsWith(RulePrefix + SelfRuleTitle + " [", StringComparison.Ordinal);

    /// <summary>
    /// Lets PacketHound itself make HTTPS connections (TCP port 443 only), for update checks. Without it,
    /// protection would block PacketHound like any other app. Shown in the Rules list, so it can be
    /// switched to Block, which simply stops update checks. Created once; an existing rule is left as is.
    /// </summary>
    public static void EnsureSelfRule(string exePath)
    {
        CheckApplicationPath(exePath);
        var name = BuildRuleName(SelfRuleTitle, exePath);
        if (GetPacketHoundRules().Any(r => r.Name == name)) return;

        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
        rule.Name = name;
        rule.Description = string.Create(CultureInfo.InvariantCulture,
            $"Created by PacketHound on {DateTime.Now:yyyy-MM-dd HH:mm} so it can check for updates.");
        rule.ApplicationName = exePath;
        rule.Protocol = 6; // TCP; must be set before ports
        rule.RemotePorts = "443";
        rule.Direction = DirectionOut;
        rule.Action = ActionAllow;
        rule.Profiles = ProfilesAll;
        rule.InterfaceTypes = "All";
        rule.Grouping = UserGroup;
        rule.Enabled = true;
        AddToFirewall(rule, exePath);
        Log.Info($"Update-check rule created for {exePath}");
    }

    /// <summary>Flips an existing PacketHound rule between Allow and Block. It becomes a user decision.</summary>
    public static void ChangeRuleAction(string ruleName, bool allow)
    {
        dynamic policy = CreatePolicy();
        dynamic rule = policy.Rules.Item(ruleName);
        rule.Action = allow ? ActionAllow : ActionBlock;
        rule.Grouping = UserGroup;
        rule.Enabled = true;
        Log.Info($"Rule '{ruleName}' changed to {(allow ? "Allow" : "Block")}");
    }

    /// <summary>Turns an "until the app quits" or timed rule into one that stays.</summary>
    public static void MakePermanent(string ruleName)
    {
        dynamic policy = CreatePolicy();
        dynamic rule = policy.Rules.Item(ruleName);
        string description = (string?)rule.Description ?? "";
        rule.Description = ExpiresPattern.Replace(description.Replace(TemporaryMarker, ""), "").TrimEnd();
        Log.Info($"Rule '{ruleName}' made permanent");
    }

    /// <summary>Turns <see cref="FirewallRuleInfo.KeepForUpdates"/> on or off for a rule.</summary>
    public static void SetKeepForUpdates(FirewallRuleInfo rule, bool keep)
    {
        if (rule.KeepForUpdates == keep) return;
        dynamic policy = CreatePolicy();
        policy.Rules.Item(rule.Name).Description = keep
            ? $"{rule.Description.TrimEnd()} {KeepForUpdatesMarker}"
            : rule.Description[..^KeepForUpdatesMarker.Length].TrimEnd();
        Log.Info($"Rule '{rule.Name}': {(keep ? "kept" : "no longer kept")} for signed updates");
    }

    static readonly Regex SignerNotePattern = new(@"\s?\(signed by “[^”]+”\)", RegexOptions.CultureInvariant);

    /// <summary>
    /// Replaces the signer recorded in a rule's description (see <see cref="SignerNote"/>), or removes it when
    /// <paramref name="signer"/> is null. Rules without a recorded signer are left as they are.
    /// </summary>
    public static void SetRecordedSigner(string ruleName, string? signer)
    {
        dynamic policy = CreatePolicy();
        dynamic rule = policy.Rules.Item(ruleName);
        string description = (string?)rule.Description ?? "";
        if (!SignerNotePattern.IsMatch(description)) return;
        // A replacement in a lambda, so "$" in a signer's name is taken literally.
        rule.Description = SignerNotePattern.Replace(description, _ => SignerNote(signer) ?? "", 1);
        Log.Info($"Rule '{ruleName}': recorded signer {(signer == null ? "removed" : $"changed to {signer}")}");
    }

    /// <summary>Removes the timed rules whose time is up (or all timed rules, with null). Returns the ones removed.</summary>
    public static List<FirewallRuleInfo> RemoveTimedRules(DateTime? upTo)
    {
        var rules = GetPacketHoundRules().Where(r => r.Expires is { } e && (upTo == null || e <= upTo)).ToList();
        foreach (var r in rules) RemoveRule(r.Name);
        return rules;
    }

    /// <summary>Removes a rule. One that's already gone (deleted in wf.msc, say) counts as removed.</summary>
    public static void RemoveRule(string ruleName)
    {
        dynamic policy = CreatePolicy();
        try
        {
            policy.Rules.Remove(ruleName);
        }
        // .NET turns the firewall's "not found" (0x80070002) into this, not a COMException.
        catch (FileNotFoundException ex)
        {
            // Still listed: most likely its registry entry was deleted directly (by an uninstaller's leftovers
            // clean-up, say) and only the firewall service's copy in memory is left, which goes with a restart.
            if (RuleExists(ruleName))
                throw new InvalidOperationException(
                    "Windows still lists this rule but can't find it to delete it. Restarting the PC usually clears it.", ex);
            Log.Info($"Rule '{ruleName}' was already gone");
            return;
        }
        Log.Info($"Rule '{ruleName}' removed");
    }

    static bool RuleExists(string ruleName)
    {
        dynamic policy = CreatePolicy();
        try
        {
            _ = policy.Rules.Item(ruleName);
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }

    public static void RemovePacketHoundRulesFor(string appPath)
    {
        var key = NormalizePath(appPath);
        foreach (var r in GetPacketHoundRules().Where(r => PathEquals(r.ApplicationName, key)))
            RemoveRule(r.Name);
    }

    /// <summary>Removes "until the app quits" rules, for one app or (with null) all of them. Returns how many.</summary>
    public static int RemoveTemporaryRules(string? appPath = null)
    {
        var key = appPath == null ? null : NormalizePath(appPath);
        var rules = GetPacketHoundRules().Where(r => r.IsTemporary && (key == null || PathEquals(r.ApplicationName, key))).ToList();
        foreach (var r in rules) RemoveRule(r.Name);
        return rules.Count;
    }

    public static int RemoveAllPacketHoundRules()
    {
        var rules = GetPacketHoundRules();
        foreach (var r in rules) RemoveRule(r.Name);
        return rules.Count;
    }

    static string BuildRuleName(string displayName, string appPath, RuleDestination? destination = null, RulePort? port = null)
    {
        var name = displayName.Replace('|', '-').Trim(); // Windows Firewall doesn't take "|" in a rule's name
        if (name.Length > 60) name = name[..60].TrimEnd() + "…";
        var key = NormalizePath(appPath).ToLowerInvariant();
        if (destination != null) key += $"|{destination.Scope}|{destination.Target.ToLowerInvariant()}";
        if (port != null) key += $"|port|{port.Protocol}|{port.Port}";
        if (destination != null || port != null)
            name += " → " + string.Join(", ", new[] { destination?.Label, port?.ShortLabel }.OfType<string>());
        var hash = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(key)))[..6].ToLowerInvariant();
        return $"{RulePrefix}{name} [{hash}]";
    }

    /// <summary>
    /// Canonical text for a single IP ("1.2.3.4", "2001:db8::1"), or null if it isn't one. Accepts the
    /// "1.2.3.4/255.255.255.255" and "/128" forms Windows Firewall returns; other ranges are rejected.
    /// </summary>
    public static string? NormalizeAddress(string text)
    {
        var parts = text.Trim().Split('/');
        if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out var ip)) return null;
        if (parts.Length == 2 && parts[1] is not ("255.255.255.255" or "32" or "128")) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return new IPAddress(ip.GetAddressBytes()).ToString(); // drops any IPv6 scope id
    }

    static HashSet<string> ParseAddresses(string remoteAddresses) =>
        remoteAddresses.Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(NormalizeAddress).OfType<string>().ToHashSet();

    public static string NormalizePath(string path)
    {
        path = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        if (path.Equals("System", StringComparison.OrdinalIgnoreCase)) return "System";
        try { return Path.GetFullPath(path); } catch { return path; }
    }

    public static bool PathEquals(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// A cached view of the firewall's program rules, used to decide quickly whether an app
/// already has a decision. Refreshed every few seconds so edits made in wf.msc are honoured.
/// </summary>
public sealed class RuleSnapshot
{
    readonly Dictionary<string, List<FirewallRuleInfo>> _byApp = new(StringComparer.OrdinalIgnoreCase);
    public DateTime TakenUtc { get; } = DateTime.UtcNow;

    public RuleSnapshot(IEnumerable<FirewallRuleInfo> rules)
    {
        foreach (var r in rules)
        {
            if (!_byApp.TryGetValue(r.ApplicationName, out var list))
                _byApp[r.ApplicationName] = list = new List<FirewallRuleInfo>();
            list.Add(r);
        }
    }

    public static RuleSnapshot Take() => new(FirewallManager.GetOutboundProgramRules());

    /// <summary>Every program with outbound rules, with its rules.</summary>
    public IEnumerable<KeyValuePair<string, List<FirewallRuleInfo>>> Programs => _byApp;

    IEnumerable<FirewallRuleInfo> For(string path) =>
        _byApp.TryGetValue(FirewallManager.NormalizePath(path), out var l) ? l : Enumerable.Empty<FirewallRuleInfo>();

    /// <summary>The app has rules of its own in PacketHound's groups, whatever they cover (disabled ones too).</summary>
    public bool HasPacketHoundRules(string path) => For(path).Any(r => r.IsPacketHound);

    /// <summary>
    /// A rule that decides every connection the app makes: an enabled whole-app PacketHound rule, or a
    /// whole-app Block rule someone else created (we respect that rather than asking).
    /// </summary>
    public FirewallRuleInfo? WholeAppRule(string path) =>
        For(path).FirstOrDefault(r => r.Enabled && (r.IsPacketHound && !r.IsLimited || !r.IsPacketHound && !r.Allow && !r.IsScoped));

    public bool HasDecision(string path) => WholeAppRule(path) != null;

    public bool HasAllowRule(string path) => For(path).Any(r => r.Enabled && r.Allow && !r.IsScoped);

    /// <summary>
    /// The limited rule (destination and/or port) that covers this connection: its address is already in the rule's
    /// list and its port matches (Block wins, as in the firewall).
    /// </summary>
    public FirewallRuleInfo? LimitedRuleFor(string path, string address, int protocol, int port)
    {
        var ip = FirewallManager.NormalizeAddress(address);
        return For(path).Where(r => r.Enabled && r.IsLimited
                                    && (r.Destination == null || ip != null && r.Addresses.Contains(ip))
                                    && (r.Port == null || r.Port.Matches(protocol, port)))
            .OrderBy(r => r.Allow).FirstOrDefault();
    }

    /// <summary>The app's host and domain rules that cover this port (all of them when limited to no port).</summary>
    public List<FirewallRuleInfo> NameRules(string path, int protocol, int port) =>
        For(path).Where(r => r.Enabled && r.Destination?.Scope is RuleScope.Host or RuleScope.Domain
                             && (r.Port == null || r.Port.Matches(protocol, port))).ToList();
}
