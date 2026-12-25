using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using PacketHound.Core;

namespace PacketHound.UI;

/// <summary>
/// Changes a rule from the Rules tab: Allow or Block, what it applies to (any connection, an IP, a host or a domain),
/// whether an "until the app quits" rule should stay, and whether the app's signed updates get its rules. Saving goes through <see cref="Controller.EditRuleAsync"/>.
/// </summary>
public partial class RuleEditWindow : Window
{
    readonly Controller _controller;
    readonly FirewallRuleInfo _rule;
    readonly List<FirewallRuleInfo> _otherRules;
    readonly string _appName;
    // What's typed for each kind of destination, kept while switching between them.
    readonly Dictionary<RuleScope, string> _targets = new();
    RuleScope? _shownScope;
    bool _loading = true;
    bool _saving;

    /// <param name="appRules">All of the app's PacketHound rules, this one included.</param>
    public RuleEditWindow(Controller controller, FirewallRuleInfo rule, IEnumerable<FirewallRuleInfo> appRules)
    {
        InitializeComponent();
        ThemeManager.Attach(this);
        _controller = controller;
        _rule = rule;
        _otherRules = appRules.Where(r => r.Name != rule.Name).ToList();

        var app = AppDetails.For(rule.ApplicationName);
        _appName = app.DisplayName;
        AppIcon.Source = app.Icon;
        AppNameText.Text = app.DisplayName;
        AppPathText.Text = rule.ApplicationName;

        var d = rule.Destination;
        _targets[RuleScope.Address] = d?.Scope == RuleScope.Address ? d.Target : rule.Addresses.Count == 1 ? rule.Addresses.First() : "";
        _targets[RuleScope.Host] = d?.Scope is RuleScope.Host or RuleScope.Domain ? d.Target : "";
        _targets[RuleScope.Domain] = d?.Scope switch
        {
            RuleScope.Domain => d.Target,
            RuleScope.Host => RuleDestination.DomainOf(d.Target) ?? d.Target,
            _ => "",
        };

        ActionBox.SelectedIndex = rule.Allow ? 0 : 1;
        ScopeBox.SelectedIndex = d == null ? 0 : (int)d.Scope + 1;
        ShowTarget();
        PortScopeBox.SelectedIndex = rule.Port?.Protocol switch { RulePort.Tcp => 1, RulePort.Udp => 2, _ => 0 };
        PortNumberBox.Text = rule.Port?.Port.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
        PortNumberBox.Visibility = rule.Port != null ? Visibility.Visible : Visibility.Collapsed;

        // A copy in a temp folder is gone after this run, so its rule can't usefully stay.
        if (rule.IsTemporary && !TempFolders.Contains(rule.ApplicationName))
        {
            KeepBox.Content = $"Keep this rule after {_appName} quits";
            KeepBox.Visibility = Visibility.Visible;
        }
        else if (rule.Expires is { } expires)
        {
            KeepBox.Content = $"Keep this rule after {TimeText.When(expires)}";
            KeepBox.Visibility = Visibility.Visible;
        }

        // Updates are recognised by the versioned folder in the path and by the signer recorded with the rule.
        if (!rule.IsWindowsAuto && !rule.IsTemporary && rule.Expires == null && rule.Signer is { } signer
            && ProgramVersions.Key(rule.ApplicationName) != null)
        {
            UpdatesBox.IsChecked = rule.KeepForUpdates;
            UpdatesBox.ToolTip = $"When this app updates into a new version folder, the new version gets the same rules without asking, if it's signed by {signer}.";
            UpdatesBox.Visibility = Visibility.Visible;
        }

        if (d?.Scope is RuleScope.Host or RuleScope.Domain)
        {
            AddressesTitle.Text = rule.Addresses.Count == 1
                ? "1 IP address collected for this name so far:"
                : $"{rule.Addresses.Count} IP addresses collected for this name so far:";
            AddressesList.ItemsSource = rule.Addresses
                .OrderBy(a => a.Contains(':') ? 1 : 0)
                .ThenBy(a => Convert.ToHexString(IPAddress.Parse(a).GetAddressBytes()))
                .ToList();
            AddressesPanel.Visibility = Visibility.Visible;
        }

        // An IP rule: suggest its name in case the user widens it to the host or domain.
        if (d?.Scope == RuleScope.Address) SuggestName(d.Target);

        Closing += (_, e) => e.Cancel = _saving;
        _loading = false;
        Refresh();
        Loaded += (_, _) => ((Control)(TargetBox.IsVisible ? TargetBox : ActionBox)).Focus();
    }

    /// <summary>The name saved; set when the dialog closes with Save.</summary>
    public string? SavedRuleName { get; private set; }

    RuleScope? SelectedScope => ScopeBox.SelectedIndex <= 0 ? null : (RuleScope)(ScopeBox.SelectedIndex - 1);

    /// <summary>The protocol of "Only this TCP/UDP port"; null for "Any port".</summary>
    int? SelectedPortProtocol => PortScopeBox.SelectedIndex switch { 1 => RulePort.Tcp, 2 => RulePort.Udp, _ => null };

    void PortScope_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        PortNumberBox.Visibility = SelectedPortProtocol != null ? Visibility.Visible : Visibility.Collapsed;
        Refresh();
        if (PortNumberBox.IsVisible && PortNumberBox.Text.Length == 0) PortNumberBox.Focus();
    }

    void Port_TextChanged(object sender, TextChangedEventArgs e) => Refresh();

    async void SuggestName(string ip)
    {
        try
        {
            if (await HostNames.LookupAsync(ip) is not { } found) return;
            var name = found.TrimEnd('.').ToLowerInvariant();
            Suggest(RuleScope.Host, name);
            Suggest(RuleScope.Domain, RuleDestination.DomainOf(name) ?? name);
        }
        catch (Exception ex)
        {
            Log.Error($"Could not look up the name for {ip}", ex);
        }
    }

    /// <summary>Fills in a destination the user hasn't typed anything for yet.</summary>
    void Suggest(RuleScope scope, string text)
    {
        if (_targets[scope].Trim().Length > 0) return;
        _targets[scope] = text;
        if (_shownScope == scope) TargetBox.Text = text;
    }

    void Scope_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        ShowTarget();
        Refresh();
    }

    void ShowTarget()
    {
        _shownScope = SelectedScope;
        var visibility = _shownScope == null ? Visibility.Collapsed : Visibility.Visible;
        TargetLabel.Visibility = TargetBox.Visibility = visibility;
        if (_shownScope is not { } scope) return;
        TargetLabel.Text = scope switch { RuleScope.Address => "IP address", RuleScope.Host => "Host name", _ => "Domain" };
        TargetBox.Text = _targets[scope];
    }

    void Target_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_shownScope is { } scope) _targets[scope] = TargetBox.Text;
        Refresh();
    }

    void Option_Changed(object sender, RoutedEventArgs e) => Refresh();

    /// <summary>
    /// The rule as currently filled in; null while the destination or port isn't valid, with the reasons in
    /// <paramref name="targetError"/> and <paramref name="portError"/> (null too while nothing has been typed).
    /// </summary>
    RuleEdit? CurrentEdit(out string? targetError, out string? portError)
    {
        targetError = portError = null;
        RuleDestination? destination = null;
        RulePort? port = null;
        var valid = true;
        if (SelectedScope is { } scope && (destination = RuleDestination.Parse(scope, TargetBox.Text, out targetError)) == null) valid = false;
        if (SelectedPortProtocol is { } protocol && (port = RulePort.Parse(protocol, PortNumberBox.Text, out portError)) == null)
        {
            valid = false;
            if (PortNumberBox.Text.Trim().Length == 0) portError = null; // nothing typed yet: no complaint
        }
        if (!valid) return null;
        var keep = KeepBox.IsChecked == true;
        return new RuleEdit(ActionBox.SelectedIndex == 0, destination, port, _rule.IsTemporary && !keep, keep ? null : _rule.Expires,
            UpdatesBox.Visibility == Visibility.Visible ? UpdatesBox.IsChecked == true : null);
    }

    bool IsChange(RuleEdit edit) =>
        edit.Allow != _rule.Allow || edit.Temporary != _rule.IsTemporary || edit.Expires != _rule.Expires
        || edit.KeepForUpdates is { } updates && updates != _rule.KeepForUpdates
        || !RuleDestination.Same(edit.Destination, _rule.Destination) || !Equals(edit.Port, _rule.Port);

    void Refresh()
    {
        if (_loading) return;
        var edit = CurrentEdit(out var error, out var portError);
        TargetError.Text = error ?? "";
        TargetError.Visibility = error != null ? Visibility.Visible : Visibility.Collapsed;
        PortError.Text = portError ?? "";
        PortError.Visibility = portError != null ? Visibility.Visible : Visibility.Collapsed;
        SaveError.Visibility = Visibility.Collapsed;
        SaveButton.IsEnabled = edit != null && IsChange(edit);

        NoteText.Text = edit == null ? "" : Describe(edit);
        var warnings = edit == null || !IsChange(edit) ? new List<string>() : Warnings(edit);
        WarningText.Text = string.Join("\n\n", warnings);
        WarningBox.Visibility = warnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    string Describe(RuleEdit edit)
    {
        var port = edit.Port;
        var text = edit.Destination?.Scope switch
        {
            null when port == null => $"Covers every connection {_appName} makes.",
            null => $"Covers only connections to {port!.Label}. Connections to other ports will ask again.",
            RuleScope.Address => "Covers only this IP address" + (port != null ? $", on {port.Label}" : "")
                                 + ". Connections anywhere else will ask again.",
            _ => "Windows Firewall only matches IP addresses, so PacketHound looks up this name's addresses when you save, "
                 + "and adds new ones as the program connects to them." + (port != null ? $" Only {port.Label} is covered." : "")
                 + " Connections anywhere else will ask again.",
        };
        if (edit.Temporary) text += $" The rule is removed when {_appName} quits, or when PacketHound exits.";
        else if (edit.Expires is { } expires) text += $" The rule is removed at {TimeText.When(expires)}.";
        return text;
    }

    List<string> Warnings(RuleEdit edit)
    {
        var warnings = new List<string>();
        if (_rule.IsWindowsAuto)
            warnings.Add("This rule was made automatically for a Windows component. Saving makes it your own decision.");

        var anyConnection = edit.Destination == null && edit.Port == null;
        if (anyConnection && _rule.IsLimited && _otherRules.Count > 0)
            warnings.Add($"“Any connection” replaces this app's other {(_otherRules.Count == 1 ? "rule" : $"{_otherRules.Count} rules")}: "
                         + Describe(_otherRules) + ".");

        if (!anyConnection && !(RuleDestination.Same(edit.Destination, _rule.Destination) && Equals(edit.Port, _rule.Port)))
        {
            var replaced = _otherRules.Where(r => RuleDestination.Same(r.Destination, edit.Destination) && Equals(r.Port, edit.Port)).ToList();
            if (replaced.Count > 0) warnings.Add($"This replaces your existing rule: {Describe(replaced)}.");
        }
        return warnings;
    }

    static string Describe(List<FirewallRuleInfo> rules)
    {
        const int listed = 4;
        var text = string.Join(", ", rules.Take(listed).Select(r =>
            $"{(r.Allow ? "allow" : "block")} {RuleScopeText.For(r.Destination, r.Port, "any connection")}"));
        return rules.Count > listed ? $"{text} and {rules.Count - listed} more" : text;
    }

    async void Save_Click(object sender, RoutedEventArgs e)
    {
        if (CurrentEdit(out _, out _) is not { } edit || !IsChange(edit)) return;
        _saving = true;
        SaveButton.IsEnabled = CancelButton.IsEnabled = false;
        SaveButton.Content = "Saving…";
        try
        {
            SavedRuleName = await _controller.EditRuleAsync(_rule, edit);
            _saving = false;
            DialogResult = true;
        }
        catch (Exception ex)
        {
            Log.Error($"Could not change the rule '{_rule.Name}'", ex);
            _saving = false;
            SaveError.Text = "Could not save the rule. " + ex.Message;
            SaveError.Visibility = Visibility.Visible;
            SaveButton.Content = "Save";
            SaveButton.IsEnabled = CancelButton.IsEnabled = true;
        }
    }
}
