using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using PacketHound.Core;

namespace PacketHound.UI;

/// <summary>Adds or changes a hosts file entry. Returns the change in <see cref="Result"/>; the caller saves it.</summary>
public partial class HostsEntryWindow : Window
{
    // Microsoft Defender reports hosts files that redirect some of Microsoft's own servers (SettingsModifier:Win32/HostsFileHijack).
    static readonly string[] MicrosoftDomains = { "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "msn.com", "bing.com", "office.com", "office.net", "skype.com" };

    readonly HostsFile _file;
    readonly HostsEntry? _entry;
    readonly bool _loading;

    /// <param name="entry">The entry to change; null to add one.</param>
    /// <param name="names">For a new entry: names to start with (from the Activity list, say).</param>
    public HostsEntryWindow(HostsFile file, HostsEntry? entry, IEnumerable<string>? names = null)
    {
        _loading = true;
        InitializeComponent();
        ThemeManager.Attach(this);
        _file = file;
        _entry = entry;

        TitleText.Text = entry == null ? "Add a hosts entry" : $"Change the entry on line {entry.LineNumber}";
        NamesBox.Text = string.Join(Environment.NewLine, entry?.Names ?? names ?? Array.Empty<string>());
        var block = entry == null || entry.Address == HostsFile.BlockAddress;
        ActionBox.SelectedIndex = block ? 0 : 1;
        AddressBox.Text = block ? "" : entry!.Address;
        CommentBox.Text = entry?.Comment ?? "";
        EnabledBox.IsChecked = entry?.Enabled ?? true;
        ShowAddress();
        if (entry == null && names != null)
            NamesHint.Text += " Names from the Activity list are what the app looked up when Windows remembers it; otherwise "
                              + "they come from the server's address, which may not be the name the app uses.";

        _loading = false;
        Refresh();
        Loaded += (_, _) =>
        {
            NamesBox.Focus();
            NamesBox.CaretIndex = NamesBox.Text.Length;
        };
    }

    /// <summary>The entry as filled in; set when the dialog closes with Save.</summary>
    public HostsEdit? Result { get; private set; }

    bool Blocks => ActionBox.SelectedIndex == 0;

    void ShowAddress()
    {
        var visibility = Blocks ? Visibility.Collapsed : Visibility.Visible;
        AddressLabel.Visibility = AddressBox.Visibility = visibility;
    }

    void Action_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        ShowAddress();
        Refresh();
        if (!Blocks && AddressBox.Text.Length == 0) AddressBox.Focus();
    }

    void Field_Changed(object sender, TextChangedEventArgs e) => Refresh();
    void Field_Click(object sender, RoutedEventArgs e) => Refresh();

    /// <summary>The names typed, each read like a host rule's ("https://x.com/page" → "x.com"); null with a reason if one isn't a name.</summary>
    List<string>? ParseNames(out string? error)
    {
        error = null;
        var names = new List<string>();
        foreach (var token in NamesBox.Text.Split(new[] { ' ', '\t', '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (RuleDestination.Parse(RuleScope.Host, token, out var problem) is not { } name)
            {
                error = $"“{(token.Length > 60 ? token[..57] + "…" : token)}”: {problem ?? "not a host name"}";
                return null;
            }
            if (!names.Contains(name.Target, StringComparer.OrdinalIgnoreCase)) names.Add(name.Target);
        }
        return names;
    }

    HostsEdit? Current(out string? namesError, out string? addressError)
    {
        addressError = null;
        var names = ParseNames(out namesError);
        string? address = HostsFile.BlockAddress;
        if (!Blocks)
        {
            address = AddressBox.Text.Trim();
            if (address.Length == 0) address = null;
            else if (!HostsFile.IsAddress(address))
            {
                addressError = "Enter one IP address, such as 192.168.1.10 or 2001:db8::1.";
                address = null;
            }
        }
        if (names == null || names.Count == 0 || address == null) return null;
        var comment = CommentBox.Text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return new HostsEdit(address, names, comment, EnabledBox.IsChecked == true);
    }

    bool IsChange(HostsEdit edit) =>
        _entry == null || edit.Address != _entry.Address || edit.Comment != _entry.Comment || edit.Enabled != _entry.Enabled
        || !edit.Names.SequenceEqual(_entry.Names, StringComparer.OrdinalIgnoreCase);

    void Refresh()
    {
        if (_loading) return;
        var edit = Current(out var namesError, out var addressError);
        NamesError.Text = namesError ?? "";
        NamesError.Visibility = namesError != null ? Visibility.Visible : Visibility.Collapsed;
        AddressError.Text = addressError ?? "";
        AddressError.Visibility = addressError != null ? Visibility.Visible : Visibility.Collapsed;
        SaveButton.IsEnabled = edit != null && IsChange(edit);

        var warnings = edit == null ? new List<string>() : Warnings(edit);
        WarningText.Text = string.Join("\n\n", warnings);
        WarningBox.Visibility = warnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    List<string> Warnings(HostsEdit edit)
    {
        var warnings = new List<string>();
        if (edit.Enabled)
        {
            // Windows goes by the first entry for a name. A new entry goes at the end, so any existing one comes first.
            var line = _entry?.Line ?? int.MaxValue;
            foreach (var group in _file.FindNames(edit.Names, _entry).GroupBy(f => f.Name, StringComparer.OrdinalIgnoreCase).Take(3))
            {
                var other = group.First().Entry;
                warnings.Add(other.Line < line
                    ? $"{group.Key} is already on line {other.LineNumber} ({other.Effect.ToLowerInvariant()}), which comes first, so this entry won't change where it leads."
                    : $"{group.Key} is also on line {other.LineNumber}, further down, which stops counting for it.");
            }
        }
        if (edit.Names.Count > 9)
            warnings.Add("Windows reads at most 9 names from one line, so these are saved as several lines.");
        if (edit.Names.Any(n => MicrosoftDomains.Any(d => n.Equals(d, StringComparison.OrdinalIgnoreCase) || n.EndsWith("." + d, StringComparison.OrdinalIgnoreCase))))
            warnings.Add("Microsoft Defender may report a hosts file that redirects Microsoft's servers (as “HostsFileHijack”) and offer to undo it.");
        return warnings;
    }

    void Save_Click(object sender, RoutedEventArgs e)
    {
        if (Current(out _, out _) is not { } edit || !IsChange(edit)) return;
        Result = edit;
        DialogResult = true;
    }
}
