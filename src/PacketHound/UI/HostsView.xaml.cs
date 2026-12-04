using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using PacketHound.Core;

namespace PacketHound.UI;

/// <summary>The Hosts tab: the entries in the Windows hosts file, to add, change, turn off or delete.</summary>
public partial class HostsView : UserControl
{
    HostsFile? _file;
    ListCollectionView? _view;
    string[] _terms = Array.Empty<string>();

    public HostsView()
    {
        InitializeComponent();
        // The tab's content is only shown (and the file only read) when the tab is picked.
        IsVisibleChanged += (_, e) => { if (e.NewValue is true) EnsureLoaded(); };
        Loaded += (_, _) =>
        {
            if (TryFindResource("CellText") is Style cellText)
                foreach (var column in EntriesGrid.Columns.OfType<DataGridTextColumn>()) column.ElementStyle = cellText;
        };
    }

    /// <summary>Reads the hosts file the first time the tab is shown.</summary>
    public void EnsureLoaded()
    {
        if (_file == null) Load();
    }

    /// <summary>Opens the Add dialog with these names filled in (from the Activity list).</summary>
    public void AddNames(IEnumerable<string> names)
    {
        EnsureLoaded();
        if (_file != null) Add(names);
    }

    void Load()
    {
        try
        {
            Show(HostsFile.Load());
            ErrorText.Visibility = Visibility.Collapsed;
        }
        catch (Exception ex)
        {
            Log.Error("Could not read the hosts file", ex);
            _file = null;
            EntriesGrid.ItemsSource = null;
            ErrorText.Text = $"Could not read the hosts file ({HostsFile.DefaultPath}): {ex.Message}";
            ErrorText.Visibility = Visibility.Visible;
            UpdateCount();
        }
    }

    /// <summary>Shows the file, keeping the sort order, and selects the entries with <paramref name="select"/> names (or on the same lines as before).</summary>
    void Show(HostsFile file, IReadOnlyCollection<string>? select = null)
    {
        var lines = EntriesGrid.SelectedItems.OfType<HostsEntry>().Select(e => e.Line).ToHashSet();
        var sorts = _view?.SortDescriptions.ToList() ?? new List<SortDescription> { new(nameof(HostsEntry.Line), ListSortDirection.Ascending) };

        _file = file;
        _view = new ListCollectionView(file.Entries.ToList()) { Filter = Matches };
        foreach (var sort in sorts) _view.SortDescriptions.Add(sort);
        EntriesGrid.ItemsSource = _view;
        // The grid clears its column arrows when the source changes; put them back.
        foreach (var column in EntriesGrid.Columns)
            column.SortDirection = sorts.FirstOrDefault(s => s.PropertyName == column.SortMemberPath) is { PropertyName: not null } s ? s.Direction : null;

        var selected = file.Entries.Where(e => select != null
            ? e.Names.Any(n => select.Contains(n, StringComparer.OrdinalIgnoreCase))
            : lines.Contains(e.Line)).ToList();
        foreach (var entry in selected) EntriesGrid.SelectedItems.Add(entry);
        if (selected.Count > 0) EntriesGrid.ScrollIntoView(selected[0]);

        UndoButton.IsEnabled = file.HasBackup;
        FooterText.Text = $"{file.Path}. Changes are saved straight away and apply to every program on this PC. "
                          + "PacketHound keeps the version before its last change, so Undo puts it back. Turn an entry off with its switch to keep it without it counting.";
        UpdateCount();
        UpdateButtons();
    }

    void UpdateCount() =>
        CountText.Text = _file == null || _view == null ? "" : $"{_view.Count:N0} of {_file.Entries.Count:N0}";

    void UpdateButtons() => EditButton.IsEnabled = EntriesGrid.SelectedItems.Count == 1;

    bool Matches(object item) =>
        item is HostsEntry entry && _terms.All(term =>
            entry.NamesText.Contains(term, StringComparison.OrdinalIgnoreCase)
            || entry.Address.Contains(term, StringComparison.OrdinalIgnoreCase)
            || entry.Comment.Contains(term, StringComparison.OrdinalIgnoreCase)
            || entry.Effect.Contains(term, StringComparison.OrdinalIgnoreCase));

    void Search_TextChanged(object sender, TextChangedEventArgs e)
    {
        _terms = SearchBox.Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        _view?.Refresh();
        UpdateCount();
    }

    void Grid_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateButtons();

    List<HostsEntry> Selected => EntriesGrid.SelectedItems.OfType<HostsEntry>().OrderBy(e => e.Line).ToList();

    /// <summary>Makes a change and shows the result. If another program changed the file meanwhile, reads it again and says so.</summary>
    void Change(Func<HostsFile, HostsFile> change, string failure, IReadOnlyCollection<string>? select = null)
    {
        if (_file == null) return;
        try
        {
            Show(change(_file), select);
        }
        catch (HostsChangedException ex)
        {
            Load();
            MessageBox.Show(Window.GetWindow(this), ex.Message, "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            Log.Error(failure, ex);
            var hint = ex is UnauthorizedAccessException
                ? "\n\nSecurity software (Microsoft Defender included) can stop programs changing the hosts file; check whether it blocked PacketHound."
                : "";
            MessageBox.Show(Window.GetWindow(this), $"{failure}.\n\n{ex.Message}{hint}", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Error);
            // Show the file as it really is (a switch that was clicked flips back).
            Load();
        }
    }

    void Add(IEnumerable<string>? names = null)
    {
        if (_file == null) return;
        var dialog = new HostsEntryWindow(_file, null, names) { Owner = Window.GetWindow(this) };
        if (dialog.ShowDialog() == true && dialog.Result is { } edit)
            Change(f => f.Add(edit), "Could not add the entry", edit.Names);
    }

    void Edit(HostsEntry entry)
    {
        if (_file == null) return;
        var dialog = new HostsEntryWindow(_file, entry) { Owner = Window.GetWindow(this) };
        if (dialog.ShowDialog() == true && dialog.Result is { } edit)
            Change(f => f.Replace(entry, edit), "Could not change the entry", edit.Names);
    }

    void Add_Click(object sender, RoutedEventArgs e) => Add();

    void Edit_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is [var entry]) Edit(entry);
    }

    void Grid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FindAncestor<CheckBox>(e.OriginalSource) != null) return; // a quick double-click on the switch
        if (FindAncestor<DataGridRow>(e.OriginalSource)?.Item is HostsEntry entry) Edit(entry);
    }

    void SetEnabled(List<HostsEntry> entries, bool enabled)
    {
        if (!entries.Any(x => x.Enabled != enabled)) return;
        Change(f => f.SetEnabled(entries, enabled), enabled ? "Could not turn the entry on" : "Could not turn the entry off");
    }

    void EnabledSwitch_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { DataContext: HostsEntry entry }) return;
        // Clicking a switch in a selected row changes all the selected rows, like the Rules tab.
        var entries = Selected.Contains(entry) ? Selected : new List<HostsEntry> { entry };
        SetEnabled(entries, !entry.Enabled);
    }

    void Delete_Click(object sender, RoutedEventArgs e)
    {
        var entries = Selected;
        if (entries.Count == 0) return;
        var list = string.Join("\n", entries.Take(10).Select(x => $"Line {x.LineNumber}: {x.Address} {Shorten(x.NamesText)}"))
                   + (entries.Count > 10 ? $"\n… and {entries.Count - 10} more" : "");
        var what = entries.Count == 1 ? "this entry" : $"these {entries.Count} entries";
        if (MessageBox.Show(Window.GetWindow(this), $"Delete {what} from the hosts file?\n\n{list}\n\nTo keep an entry but stop it counting, turn it off with its switch instead.",
                "Delete hosts entries", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        Change(f => f.Remove(entries), "Could not delete the entries");
    }

    static string Shorten(string text) => text.Length > 70 ? text[..67] + "…" : text;

    void Reload_Click(object sender, RoutedEventArgs e) => Load();

    void Undo_Click(object sender, RoutedEventArgs e)
    {
        if (_file is not { HasBackup: true }) return;
        if (MessageBox.Show(Window.GetWindow(this),
                "Put back the hosts file as it was before PacketHound last changed it?\n\n"
                + "Changes made since then, by PacketHound or another program, are undone too. Clicking Undo again goes back to how it is now.",
                "Undo last change", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        Change(f => f.RestoreBackup(), "Could not put back the earlier hosts file");
    }

    const string BackupFilter = "Hosts file backup (*.txt)|*.txt|All files (*.*)|*.*";

    /// <summary>"12 entries (3 turned off)".</summary>
    static string Describe(HostsFile file)
    {
        var count = file.Entries.Count;
        var off = file.Entries.Count(e => !e.Enabled);
        return (count == 1 ? "1 entry" : $"{count:N0} entries") + (off > 0 ? $" ({off:N0} turned off)" : "");
    }

    void Backup_Click(object sender, RoutedEventArgs e)
    {
        if (_file == null) return;
        var owner = Window.GetWindow(this);
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Back up the hosts file",
            Filter = BackupFilter,
            FileName = $"hosts backup {DateTime.Now:yyyy-MM-dd}.txt",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog(owner) != true) return;
        try
        {
            _file.SaveCopy(dialog.FileName);
            Log.Info($"Backed up the hosts file ({_file.Entries.Count} entries) to {dialog.FileName}");
            MessageBox.Show(owner, $"Saved the hosts file, with {Describe(_file)}, to\n{dialog.FileName}\n\n"
                                   + "It's a copy of the file itself, so it can also be opened in Notepad.",
                "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            Log.Error("Could not back up the hosts file", ex);
            MessageBox.Show(owner, $"Could not back up the hosts file.\n\n{ex.Message}", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    void Restore_Click(object sender, RoutedEventArgs e)
    {
        if (_file == null) return;
        var owner = Window.GetWindow(this);
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Restore the hosts file",
            Filter = BackupFilter,
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog(owner) != true) return;
        HostsFile backup;
        try
        {
            backup = HostsFile.ReadBackup(dialog.FileName);
        }
        catch (Exception ex)
        {
            Log.Error("Could not read the hosts file backup", ex);
            MessageBox.Show(owner, $"Could not read the backup.\n\n{ex.Message}", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        if (backup.SameAs(_file))
        {
            MessageBox.Show(owner, "The hosts file is already the same as this backup.", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var empty = backup.Entries.Count == 0
            ? "\n\nThis backup has no entries, so nothing would be blocked or redirected any more."
            : "";
        if (MessageBox.Show(owner,
                $"Replace the hosts file with this backup?\n\n{dialog.FileName}\n"
                + $"Saved {File.GetLastWriteTime(dialog.FileName):g}, with {Describe(backup)}.\n\n"
                + $"The hosts file now has {Describe(_file)}; all of it is replaced.{empty}\n\n"
                + "Undo puts the current one back.",
                "Restore the hosts file", MessageBoxButton.OKCancel, empty.Length > 0 ? MessageBoxImage.Warning : MessageBoxImage.Question)
            != MessageBoxResult.OK) return;
        SearchBox.Text = "";
        Change(f => f.Restore(backup), "Could not restore the hosts file");
    }

    static T? FindAncestor<T>(object source) where T : DependencyObject
    {
        for (var d = source as DependencyObject; d != null;
             d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
            if (d is T match) return match;
        return null;
    }
}
