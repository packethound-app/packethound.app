using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using PacketHound.Core;

namespace PacketHound.UI;

public partial class MainWindow : Window
{
    readonly Controller _controller;
    readonly GridSorting _rulesSort;
    readonly GridSorting _activitySort;
    readonly DispatcherTimer _copiedTimer = new() { Interval = TimeSpan.FromSeconds(3) };
    ICollectionView? _rulesView;
    readonly ListCollectionView _activityView;
    string[] _activityTerms = Array.Empty<string>();

    public MainWindow(Controller controller)
    {
        InitializeComponent();
        ThemeManager.Attach(this);
        Title = $"PacketHound v{UpdateService.CurrentVersion}";
        _controller = controller;
        RestorePlacement();
        StateChanged += (_, _) => { if (WindowState != WindowState.Minimized) _maximized = WindowState == WindowState.Maximized; };
        Closing += (_, _) => SavePlacement();

        var cellText = (Style)FindResource("CellText");
        foreach (var column in RulesGrid.Columns.Concat(ActivityGrid.Columns).OfType<DataGridTextColumn>())
            column.ElementStyle = cellText;

        _rulesSort = new GridSorting(RulesGrid, controller.Settings, "Rules", new SortSetting("CreatedDate", Descending: true));
        _activitySort = new GridSorting(ActivityGrid, controller.Settings, "Activity", new SortSetting("Time", Descending: true));
        // This window's own view of the list (the window is recreated each time it's opened, and the
        // collection's shared default view would keep this window's filter after it closes).
        _activityView = new ListCollectionView(controller.Activity) { Filter = FilterActivity };
        // Host names arrive after the entry is added, so a search for one re-checks the row when it does.
        _activityView.LiveFilteringProperties.Add(nameof(ActivityEntry.Destination));
        _activityView.IsLiveFiltering = true;
        ((INotifyCollectionChanged)_activityView).CollectionChanged += (_, _) => UpdateActivityCount();
        ActivityGrid.ItemsSource = _activityView;
        _activitySort.Apply();
        DeferredList.ItemsSource = controller.Deferred;

        _copiedTimer.Tick += (_, _) => { _copiedTimer.Stop(); CopiedText.Visibility = Visibility.Collapsed; };

        controller.StateChanged += OnStateChanged;
        controller.RulesChanged += OnRulesChanged;
        controller.Updates.Changed += OnUpdatesChanged;
        Closed += (_, _) =>
        {
            controller.StateChanged -= OnStateChanged;
            controller.RulesChanged -= OnRulesChanged;
            controller.Updates.Changed -= OnUpdatesChanged;
            // The view listens to the Activity list for as long as it's attached, which would keep this
            // window alive (and filtering every new entry) after it closes.
            ActivityGrid.ItemsSource = null;
            _activityView.DetachFromSourceCollection();
        };

        Reload();
    }

    public void Reload()
    {
        StoreAppsAsWindows.IsChecked = _controller.Settings.TreatMicrosoftStoreAppsAsWindows;
        AskForTools.IsChecked = _controller.Settings.AskForScriptingTools;
        CheckForUpdates.IsChecked = _controller.Settings.CheckForUpdates;
        ThemeBox.SelectedItem = ThemeBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => (string)i.Tag == _controller.Settings.Theme.ToString()) ?? ThemeBox.Items[0];
        PromptDurationBox.SelectedItem = PromptDurationBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => (string)i.Tag == _controller.Settings.DefaultPromptDuration.ToString()) ?? PromptDurationBox.Items[0];
        // A value set by hand in settings.json that isn't in the list shows as the nearest longer choice.
        var keepDays = _controller.Settings.ActivityKeepDays;
        ActivityKeepBox.SelectedItem = ActivityKeepBox.Items.Cast<ComboBoxItem>()
            .FirstOrDefault(i => int.Parse((string)i.Tag) >= keepDays) ?? ActivityKeepBox.Items[^1];
        UpdateUpdates();
        try { StartAtLogon.IsChecked = AutoStart.IsEnabled(); } catch { StartAtLogon.IsChecked = false; }
        UpdateStatus();
        LoadRules();
    }

    // ---------------------------------------------------------------- window size and position

    // Maximized the last time it wasn't minimized, so closing while minimized remembers it.
    bool _maximized;

    void RestorePlacement()
    {
        if (_controller.Settings.MainWindowPlacement is not { } p) return;
        Width = Math.Max(MinWidth, p.Width);
        Height = Math.Max(MinHeight, p.Height);

        // Only reuse the position if the title bar would be on screen (a monitor may have been unplugged).
        var screen = new Rect(SystemParameters.VirtualScreenLeft, SystemParameters.VirtualScreenTop,
            SystemParameters.VirtualScreenWidth, SystemParameters.VirtualScreenHeight);
        var titleBar = new Rect(p.Left + 40, p.Top, Math.Max(0, Width - 80), 30);
        if (screen.IntersectsWith(titleBar))
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = p.Left;
            Top = p.Top;
        }
        if (p.Maximized) WindowState = WindowState.Maximized;
        _maximized = p.Maximized;
    }

    void SavePlacement()
    {
        var bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, ActualWidth, ActualHeight) : RestoreBounds;
        if (bounds.IsEmpty || bounds.Width <= 0 || bounds.Height <= 0) return;
        _controller.Settings.MainWindowPlacement = new WindowPlacement(bounds.Left, bounds.Top, bounds.Width, bounds.Height, _maximized);
        try
        {
            _controller.Settings.Save();
        }
        catch (Exception ex)
        {
            Log.Error("Could not save the window size", ex);
        }
    }

    void OnStateChanged(object? s, EventArgs e) => UpdateStatus();
    void OnRulesChanged(object? s, EventArgs e) => LoadRules();

    // ---------------------------------------------------------------- status

    void UpdateStatus()
    {
        var on = _controller.ProtectionEnabled;
        var until = _controller.PausedUntil;
        StatusDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, on ? "Success" : "Warning");
        StatusTitle.Text = on ? "Protection is on" : until is { } t ? $"Protection is paused until {t:t}" : "Protection is paused";
        StatusDetail.Text = on
            ? "Apps you haven't decided about yet are blocked, and PacketHound asks you about them. Windows itself is allowed automatically."
            : "Apps without a rule can connect freely. Your Block rules still apply."
              + (until != null ? " Protection turns back on by itself." : "");
        ToggleButton.Content = on ? "Pause protection ▾" : "Turn protection on";
        ToggleButton.Style = (Style)FindResource(on ? "BaseButton" : "PrimaryButton");

        // Quiet mode only means something while protection is on.
        var quiet = on && _controller.IsQuiet;
        QuietButton.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        QuietButton.Content = quiet ? "Stop quiet mode" : "Quiet mode ▾";
        QuietText.Visibility = quiet ? Visibility.Visible : Visibility.Collapsed;
        if (quiet)
            QuietText.Text = (_controller.QuietUntil is { } q && q != DateTime.MaxValue ? $"Quiet mode until {TimeText.When(q)}" : "Quiet mode is on")
                             + ": new apps are blocked without asking, and listed so you can decide later.";

        var disabled = _controller.DisabledFirewallProfiles();
        ErrorText.Inlines.Clear();
        if (disabled.Count > 0)
            ErrorText.Inlines.Add($"Windows Firewall is turned off for the {string.Join(", ", disabled)} profile(s), so nothing can be filtered there. Turn it on in Windows Security. ");
        if (_controller.LastError is { } error)
        {
            // Stays until dismissed: nothing else says the problem is over.
            ErrorText.Inlines.Add(error + "  ");
            var dismiss = new System.Windows.Documents.Hyperlink(new System.Windows.Documents.Run("Dismiss"));
            dismiss.Click += (_, _) => _controller.ClearError();
            ErrorText.Inlines.Add(dismiss);
        }
        ErrorText.Visibility = ErrorText.Inlines.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        var pending = _controller.PendingCount;
        PendingRun.Text = pending == 1 ? "1 app is waiting for your decision" : $"{pending} apps are waiting for your decision";
        PendingText.Visibility = pending > 0 ? Visibility.Visible : Visibility.Collapsed;

        var deferred = _controller.Deferred.Count;
        DeferredRun.Text = deferred == 1 ? "1 app you chose to decide later" : $"{deferred} apps you chose to decide later";
        DeferredText.Visibility = deferred > 0 ? Visibility.Visible : Visibility.Collapsed;
        DeferredPanel.Visibility = DeferredText.Visibility;

        try
        {
            FirewallInfo.Text = string.Join("    ", FirewallManager.Profiles.Select(p =>
                $"{FirewallManager.ProfileName(p)}: {(FirewallManager.IsFirewallEnabled(p) ? "on" : "OFF")}, outbound default {(FirewallManager.GetDefaultOutboundAction(p) == FirewallManager.ActionBlock ? "block" : "allow")}"));
        }
        catch (Exception ex)
        {
            FirewallInfo.Text = "Could not read firewall state: " + ex.Message;
        }
    }

    void Toggle_Click(object sender, RoutedEventArgs e)
    {
        if (!_controller.ProtectionEnabled)
        {
            ChangeProtection(() => _controller.EnableProtection());
            return;
        }

        // Pausing: pick how long.
        var menu = new ContextMenu { PlacementTarget = ToggleButton, Placement = PlacementMode.Bottom };
        foreach (var (label, duration) in Controller.PauseChoices)
        {
            var item = new MenuItem { Header = label };
            item.Click += (_, _) => ChangeProtection(() => _controller.PauseProtection(duration));
            menu.Items.Add(item);
        }
        menu.IsOpen = true;
    }

    void Quiet_Click(object sender, RoutedEventArgs e)
    {
        if (_controller.IsQuiet)
        {
            _controller.StopQuiet();
            return;
        }
        var menu = new ContextMenu { PlacementTarget = QuietButton, Placement = PlacementMode.Bottom };
        foreach (var (label, duration) in Controller.QuietChoices)
        {
            var item = new MenuItem { Header = label };
            item.Click += (_, _) => _controller.StartQuiet(duration);
            menu.Items.Add(item);
        }
        menu.IsOpen = true;
    }

    void ChangeProtection(Action change)
    {
        try
        {
            using (new WaitCursor()) change();
        }
        catch (Exception ex)
        {
            ShowError("Could not change protection", ex);
        }
        UpdateStatus();
        LoadRules();
    }

    void ShowPrompt_Click(object sender, RoutedEventArgs e) => _controller.ShowPrompt();
    void ShowDeferred_Click(object sender, RoutedEventArgs e) => ShowDeferred();

    /// <summary>Switches to the Rules tab, where the "decide later" apps are listed.</summary>
    public void ShowDeferred() => Tabs.SelectedItem = RulesTab;

    void DecideNow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: PendingRequest request })
            _controller.DecideNow(request.AppPath);
    }

    // ---------------------------------------------------------------- rules

    void LoadRules()
    {
        try
        {
            var selected = RulesGrid.SelectedItems.Cast<RuleRow>().Select(r => r.Name).ToHashSet();
            var programs = new Dictionary<string, ProgramState>(StringComparer.OrdinalIgnoreCase);
            var signatures = _controller.SignatureChanges;
            var rows = FirewallManager.GetPacketHoundRules().Select(r => new RuleRow
            {
                Rule = r,
                Program = programs.TryGetValue(r.ApplicationName, out var state)
                    ? state : programs[r.ApplicationName] = ProgramPresence.Check(r.ApplicationName),
                SignatureChange = r.IsWindowsAuto ? null : signatures.GetValueOrDefault(r.ApplicationName),
            }).ToList();
            rows.AddRange(_controller.SignedCopyRules.Select(s => new RuleRow { SignedCopy = s }));
            RulesGrid.ItemsSource = rows;
            _rulesView = CollectionViewSource.GetDefaultView(rows);
            _rulesView.Filter = FilterRule;
            _rulesSort.Apply();
            foreach (var row in rows.Where(r => selected.Contains(r.Name)))
                RulesGrid.SelectedItems.Add(row);
            UpdateRemoveMissing();
        }
        catch (Exception ex)
        {
            ShowError("Could not read firewall rules", ex);
        }
    }

    bool FilterRule(object o)
    {
        var row = (RuleRow)o;
        if (row.IsWindowsAuto && ShowWindowsRules.IsChecked != true) return false;
        var q = SearchBox.Text.Trim();
        return q.Length == 0
               || row.AppName.Contains(q, StringComparison.CurrentCultureIgnoreCase)
               || row.Path.Contains(q, StringComparison.CurrentCultureIgnoreCase)
               || row.AppliesTo.Contains(q, StringComparison.CurrentCultureIgnoreCase);
    }

    void Search_TextChanged(object sender, TextChangedEventArgs e) => RefreshRulesView();
    void Filter_Changed(object sender, RoutedEventArgs e) => RefreshRulesView();

    void RefreshRulesView()
    {
        _rulesView?.Refresh();
        UpdateRemoveMissing();
    }

    /// <summary>Rules on screen (after search and filter) whose program is gone.</summary>
    List<RuleRow> VisibleMissingRules() =>
        _rulesView?.Cast<RuleRow>().Where(r => r.IsMissing).ToList() ?? new List<RuleRow>();

    void UpdateRemoveMissing()
    {
        var count = VisibleMissingRules().Count;
        RemoveMissingButton.Content = $"Remove missing ({count})";
        RemoveMissingButton.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    void RemoveMissing_Click(object sender, RoutedEventArgs e)
    {
        var rows = VisibleMissingRules();
        if (rows.Count == 0) return;
        const int listed = 10;
        var list = string.Join("\n", rows.Take(listed).Select(r => $"•  {r.AppName}  ({r.Path})"));
        if (rows.Count > listed) list += $"\n…and {rows.Count - listed} more";
        var what = rows.Count == 1 ? "the rule for a program that is" : $"{rows.Count} rules for programs that are";
        if (MessageBox.Show(this, $"Delete {what} no longer on this PC?\n\n{list}\n\nIf you reinstall one, PacketHound will ask about it again.",
                "Remove missing programs", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        try
        {
            var failed = _controller.RemoveMissingProgramRules(rows.Select(r => r.Rule).OfType<FirewallRuleInfo>());
            if (failed.Count == 0) return;
            var problems = string.Join("\n", failed.Take(listed).Select(f => $"•  {f.Rule.DisplayName}: {f.Error.Message}"));
            if (failed.Count > listed) problems += $"\n…and {failed.Count - listed} more";
            MessageBox.Show(this, $"Could not delete {(rows.Count == 1 ? "the rule" : $"{failed.Count} of the {rows.Count} rules")}.\n\n{problems}",
                "PacketHound", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (Exception ex)
        {
            ShowError("Could not delete all of the rules", ex);
        }
    }
    void Refresh_Click(object sender, RoutedEventArgs e)
    {
        _controller.InvalidateRules();
        LoadRules();
        UpdateStatus();
        _controller.CheckSignatures(); // reloads the list again if it finds something new
    }

    /// <summary>The selected rules' programs that changed since their rules were made, one each.</summary>
    List<SignatureChange> SelectedSignatureChanges() =>
        RulesGrid.SelectedItems.Cast<RuleRow>().Select(r => r.SignatureChange).OfType<SignatureChange>()
            .DistinctBy(c => c.Path, StringComparer.OrdinalIgnoreCase).ToList();

    void AcceptSignature_Click(object sender, RoutedEventArgs e)
    {
        var changes = SelectedSignatureChanges();
        if (changes.Count == 0) return;
        var list = string.Join("\n\n", changes.Select(c => $"•  {AppDetails.For(c.Path).DisplayName}  ({c.Path})\n    Was {c.RecordedText}; now it {c.NowText}."));
        var unsigned = changes.Any(c => c.Now.Signer == null)
            ? "\n\nA program without a valid signature isn't checked again after this." : "";
        if (MessageBox.Show(this,
                $"Accept {(changes.Count == 1 ? "this program" : "these programs")} as {(changes.Count == 1 ? "it is" : "they are")} now?\n\n{list}\n\n"
                + $"Only do this if you expected the change, such as an update from the same company under a new name.{unsigned}",
                "Accept new signature", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK) return;
        try
        {
            foreach (var change in changes) _controller.AcceptSignature(change.Path);
        }
        catch (Exception ex)
        {
            ShowError("Could not accept the new signature", ex);
        }
    }

    void Allow_Click(object sender, RoutedEventArgs e) => ChangeSelected(allow: true);
    void Block_Click(object sender, RoutedEventArgs e) => ChangeSelected(allow: false);

    static T? FindAncestor<T>(object source) where T : DependencyObject
    {
        // Text elements such as a Run inside a TextBlock aren't visuals; walk them via the logical tree.
        for (var d = source as DependencyObject; d != null;
             d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
            if (d is T match) return match;
        return null;
    }

    void RuleSwitch_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { DataContext: RuleRow row } box) return;
        try
        {
            SetAction(row, allow: box.IsChecked == true);
        }
        catch (Exception ex)
        {
            ShowError("Could not change the rule", ex);
        }
        _controller.NotifyRulesChanged();
    }

    void ChangeSelected(bool allow)
    {
        var rows = RulesGrid.SelectedItems.Cast<RuleRow>().ToList();
        if (rows.Count == 0) return;
        try
        {
            foreach (var row in rows) SetAction(row, allow);
        }
        catch (Exception ex)
        {
            ShowError("Could not change the rule", ex);
        }
        _controller.NotifyRulesChanged();
    }

    void SetAction(RuleRow row, bool allow)
    {
        if (row.SignedCopy != null) _controller.SetSignedCopyAction(row.SignedCopy.Key, allow);
        else FirewallManager.ChangeRuleAction(row.Name, allow);
    }

    void RulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var rows = RulesGrid.SelectedItems.Cast<RuleRow>().ToList();
        AcceptSignatureButton.Visibility = rows.Any(r => r.SignatureChange != null) ? Visibility.Visible : Visibility.Collapsed;
        EditButton.IsEnabled = rows.Count == 1 && rows[0].CanEdit;
        EditButton.ToolTip = rows.Count switch
        {
            0 => "Select a rule to edit.",
            > 1 => "Select just one rule to edit.",
            _ => rows[0].CannotEditReason ?? "Change what this rule allows or blocks.",
        };
    }

    void Edit_Click(object sender, RoutedEventArgs e)
    {
        if (RulesGrid.SelectedItems.Count == 1 && RulesGrid.SelectedItem is RuleRow { CanEdit: true } row) EditRule(row);
    }

    void RulesGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FindAncestor<CheckBox>(e.OriginalSource) != null) return; // a quick double-click on the Allow/Block switch
        if (FindAncestor<DataGridRow>(e.OriginalSource)?.Item is RuleRow { CanEdit: true } row) EditRule(row);
    }

    void EditRule(RuleRow row)
    {
        if (row.Rule is not { } listed) return;
        List<FirewallRuleInfo> appRules;
        try
        {
            appRules = FirewallManager.GetPacketHoundRules()
                .Where(r => FirewallManager.PathEquals(r.ApplicationName, listed.ApplicationName)).ToList();
        }
        catch (Exception ex)
        {
            ShowError("Could not read firewall rules", ex);
            return;
        }
        // Read again: the rule may have changed since the list was loaded (in wf.msc, or a new address added).
        if (appRules.FirstOrDefault(r => r.Name == listed.Name) is not { } rule)
        {
            MessageBox.Show(this, "This rule no longer exists.", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
            LoadRules();
            return;
        }

        var dialog = new RuleEditWindow(_controller, rule, appRules) { Owner = this };
        if (dialog.ShowDialog() != true || dialog.SavedRuleName is not { } name) return;
        // The list was reloaded while saving; select the rule as it is now (its name changes with its destination).
        if (_rulesView?.Cast<RuleRow>().FirstOrDefault(r => r.Name == name) is { } saved)
        {
            RulesGrid.SelectedItems.Clear();
            RulesGrid.SelectedItem = saved;
            RulesGrid.ScrollIntoView(saved);
        }
    }

    void Delete_Click(object sender, RoutedEventArgs e)
    {
        var rows = RulesGrid.SelectedItems.Cast<RuleRow>().ToList();
        if (rows.Count == 0) return;
        var what = rows.Count == 1 ? $"the rule for {rows[0].AppName}" : $"{rows.Count} rules";
        if (MessageBox.Show(this, $"Delete {what}? PacketHound will ask again the next time the app connects.",
                "Delete rules", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        try
        {
            foreach (var row in rows)
            {
                if (row.SignedCopy != null) _controller.RemoveSignedCopyRule(row.SignedCopy.Key);
                else FirewallManager.RemoveRule(row.Name);
            }
        }
        catch (Exception ex)
        {
            ShowError("Could not delete the rule", ex);
        }
        _controller.NotifyRulesChanged();
    }

    void ClearActivity_Click(object sender, RoutedEventArgs e) => _controller.ClearActivity();

    void ActivitySearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        _activityTerms = ActivitySearchBox.Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        _activityView.Refresh();
        UpdateActivityCount();
    }

    /// <summary>Every word must match. ":80" means port 80 exactly (not 8080); other words match
    /// the app, its path, the destination (host and IP), protocol or result.</summary>
    bool FilterActivity(object o)
    {
        var entry = (ActivityEntry)o;
        foreach (var term in _activityTerms)
        {
            if (term.Length > 1 && term[0] == ':' && int.TryParse(term.AsSpan(1), out var port))
            {
                if (entry.RemotePort != port) return false;
            }
            else if (!(entry.AppName.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                       || entry.AppPath.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                       || entry.Destination.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                       || entry.Protocol.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                       || entry.Result.Contains(term, StringComparison.CurrentCultureIgnoreCase)))
            {
                return false;
            }
        }
        return true;
    }

    void UpdateActivityCount()
    {
        if (_activityTerms.Length == 0)
        {
            ActivityCountText.Text = "";
            return;
        }
        ActivityCountText.Text = $"{_activityView.Count:N0} of {_controller.Activity.Count:N0}";
    }

    void ActivityGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FindAncestor<DataGridRow>(e.OriginalSource)?.Item is ActivityEntry entry) CopyAddress(entry);
    }

    void ActivityGrid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        // Act on the row under the mouse; no menu outside the rows.
        if (FindAncestor<DataGridRow>(e.OriginalSource) is not { Item: ActivityEntry entry } row)
        {
            e.Handled = true;
            return;
        }
        if (!row.IsSelected)
        {
            ActivityGrid.SelectedItems.Clear();
            row.IsSelected = true;
        }
        DecideNowItem.IsEnabled = _controller.IsUndecided(entry.AppPath);
        CopyAddressItem.IsEnabled = entry.RemoteAddress.Length > 0;
        CopyHostItem.IsEnabled = entry.HostName != null;
        BlockHostItem.IsEnabled = entry.HostName != null;
    }

    void ActivityDecideNow_Click(object sender, RoutedEventArgs e)
    {
        if (ActivityGrid.SelectedItem is ActivityEntry entry) _controller.DecideNow(entry.AppPath);
    }

    void ActivityCopy_Click(object sender, RoutedEventArgs e)
    {
        if (ActivityGrid.SelectedItem is ActivityEntry entry) CopyAddress(entry);
    }

    void ActivityCopyHost_Click(object sender, RoutedEventArgs e)
    {
        if (ActivityGrid.SelectedItem is ActivityEntry { HostName: { } host }) CopyText(host);
    }

    void ActivityBlockHost_Click(object sender, RoutedEventArgs e)
    {
        var hosts = ActivityGrid.SelectedItems.OfType<ActivityEntry>().Select(a => a.HostName).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (hosts.Count == 0) return;
        Tabs.SelectedItem = HostsTab;
        HostsPanel.AddNames(hosts);
    }

    void CopyAddress(ActivityEntry entry)
    {
        if (entry.RemoteAddress.Length > 0) CopyText(entry.RemoteAddress);
    }

    void CopyText(string text)
    {
        try
        {
            Clipboard.SetText(text);
            CopiedText.Text = $"Copied {text}";
        }
        catch (Exception ex)
        {
            // Another app can hold the clipboard open for a moment.
            Log.Error("Could not copy to the clipboard", ex);
            CopiedText.Text = "Couldn't copy, try again";
        }
        CopiedText.Visibility = Visibility.Visible;
        _copiedTimer.Stop();
        _copiedTimer.Start();
    }

    // ---------------------------------------------------------------- settings

    void StartAtLogon_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (StartAtLogon.IsChecked == true) AutoStart.Enable();
            else AutoStart.Disable();
        }
        catch (Exception ex)
        {
            ShowError("Could not change the startup task", ex);
        }
        try { StartAtLogon.IsChecked = AutoStart.IsEnabled(); } catch { }
    }

    void OnUpdatesChanged(object? s, EventArgs e) => UpdateUpdates();

    void UpdateUpdates()
    {
        var updates = _controller.Updates;
        var available = updates.Available;

        UpdateBanner.Visibility = available != null ? Visibility.Visible : Visibility.Collapsed;
        if (available != null) UpdateBannerRun.Text = $"PacketHound {available.Version} is available. ";
        DownloadUpdateButton.Visibility = UpdateBanner.Visibility;

        CheckNowButton.IsEnabled = !updates.IsChecking;
        UpdateCheckText.Text = updates.Status.Length > 0
            ? updates.Status
            : $"Version {UpdateService.CurrentVersion}."
              + (_controller.Settings.LastUpdateCheckUtc is { } last ? $" Last checked {last.ToLocalTime():g}." : "");
    }

    async void CheckNow_Click(object sender, RoutedEventArgs e) => await _controller.Updates.CheckAsync(manual: true);

    void DownloadUpdate_Click(object sender, RoutedEventArgs e)
    {
        try { UpdateService.OpenDownloadPage(); }
        catch (Exception ex) { ShowError("Could not open the download page", ex); }
    }

    void ActivityKeep_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (ActivityKeepBox.SelectedItem is ComboBoxItem { Tag: string days }) _controller.SetActivityKeepDays(int.Parse(days));
    }

    void PromptDuration_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (PromptDurationBox.SelectedItem is ComboBoxItem { Tag: string tag } && Enum.TryParse<PromptDuration>(tag, out var duration))
            _controller.SetDefaultPromptDuration(duration);
    }

    void Theme_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (ThemeBox.SelectedItem is not ComboBoxItem { Tag: string tag } || !Enum.TryParse<ThemeChoice>(tag, out var choice)) return;
        if (choice == _controller.Settings.Theme) return;
        _controller.Settings.Theme = choice;
        _controller.Settings.Save();
        ThemeManager.Set(choice);
    }

    void CheckForUpdates_Click(object sender, RoutedEventArgs e)
    {
        _controller.Settings.CheckForUpdates = CheckForUpdates.IsChecked == true;
        _controller.Settings.Save();
    }

    void ClassifierSetting_Click(object sender, RoutedEventArgs e)
    {
        _controller.Settings.TreatMicrosoftStoreAppsAsWindows = StoreAppsAsWindows.IsChecked == true;
        _controller.Settings.AskForScriptingTools = AskForTools.IsChecked == true;
        _controller.Settings.Save();
        _controller.ApplyClassifierSettings();
    }

    void OpenWfMsc_Click(object sender, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo("wf.msc") { UseShellExecute = true });

    void OpenLogs_Click(object sender, RoutedEventArgs e)
    {
        System.IO.Directory.CreateDirectory(Settings.DataDirectory);
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{Settings.DataDirectory}\"") { UseShellExecute = true });
    }

    const string BackupFilter = "PacketHound rules backup (*.json)|*.json|All files (*.*)|*.*";

    void BackupRules_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Back up PacketHound rules",
            Filter = BackupFilter,
            FileName = $"PacketHound rules {DateTime.Now:yyyy-MM-dd}.json",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            RuleBackup backup;
            using (new WaitCursor())
            {
                backup = RuleBackup.FromCurrent(_controller.SignedCopyRules);
                backup.Save(dialog.FileName);
            }
            Log.Info($"Backed up {backup.Rules.Count} rule(s) and {backup.InstallerRules.Count} installer rule(s) to {dialog.FileName}");
            MessageBox.Show(this, $"Saved {Count(backup.Rules.Count, "rule")}{InstallerCount(backup.InstallerRules.Count)} to\n{dialog.FileName}",
                "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            ShowError("Could not back up the rules", ex);
        }
    }

    void RestoreRules_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Restore PacketHound rules",
            Filter = BackupFilter,
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog(this) != true) return;
        RuleBackup backup;
        try
        {
            backup = RuleBackup.Load(dialog.FileName);
        }
        catch (Exception ex)
        {
            ShowError("Could not read the backup", ex);
            return;
        }

        var rules = backup.Rules.Where(r => r.IsRestorable).ToList();
        var programs = rules.Select(r => FirewallManager.NormalizePath(r.Application)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        if (rules.Count == 0 && backup.InstallerRules.Count == 0)
        {
            MessageBox.Show(this, "This backup has no rules in it.", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (MessageBox.Show(this,
                $"This backup from {backup.Created:g} has {Count(rules.Count, "rule")} for {Count(programs, "program")}{InstallerCount(backup.InstallerRules.Count)}.\n\n"
                + "The rules you have now for those programs are replaced by the backup's. Other programs' rules stay as they are.\n\nRestore it?",
                "Restore rules", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        try
        {
            RestoreResult result;
            using (new WaitCursor()) result = _controller.RestoreRules(backup);
            var expired = result.Expired > 0 ? $"\n\n{Count(result.Expired, "timed rule")} skipped: {(result.Expired == 1 ? "its" : "their")} time was already up." : "";
            MessageBox.Show(this, $"Restored {Count(result.Rules, "rule")}{InstallerCount(result.InstallerRules)}.{expired}",
                "PacketHound", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            ShowError("Could not restore all of the rules", ex);
        }
    }

    static string Count(int n, string what) => n == 1 ? $"1 {what}" : $"{n:N0} {what}s";

    static string InstallerCount(int n) => n == 0 ? "" : $" and {Count(n, "installer/updater rule")}";

    void RestoreKeep_Click(object sender, RoutedEventArgs e) => Restore(removeRules: false);
    void RestoreRemove_Click(object sender, RoutedEventArgs e) => Restore(removeRules: true);

    void Restore(bool removeRules)
    {
        var msg = "This turns PacketHound's protection off and puts Windows Firewall's outbound default and audit settings back to how they were before PacketHound"
                  + (removeRules ? ", and deletes every rule PacketHound created." : ". Your PacketHound rules stay in Windows Firewall.");
        if (MessageBox.Show(this, msg + "\n\nContinue?", "Restore Windows defaults", MessageBoxButton.OKCancel,
                MessageBoxImage.Warning) != MessageBoxResult.OK) return;
        try
        {
            if (!ConfirmIdentity.Ask(this, removeRules
                    ? "Sign in to restore Windows defaults and delete all PacketHound rules."
                    : "Sign in to restore Windows defaults.")) return;
        }
        catch (Exception ex)
        {
            ShowError("Could not check your Windows sign-in", ex);
            return;
        }
        try
        {
            int removed;
            using (new WaitCursor()) removed = _controller.RestoreWindowsDefaults(removeRules);
            StartAtLogon.IsChecked = false;
            MessageBox.Show(this, removeRules ? $"Done. {removed} rules removed." : "Done.", "PacketHound",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            ShowError("Could not restore the defaults", ex);
        }
        UpdateStatus();
        LoadRules();
    }

    void ShowError(string what, Exception ex)
    {
        Log.Error(what, ex);
        MessageBox.Show(this, $"{what}.\n\n{ex.Message}", "PacketHound", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    sealed class WaitCursor : IDisposable
    {
        public WaitCursor() => Mouse.OverrideCursor = Cursors.Wait;
        public void Dispose() => Mouse.OverrideCursor = null;
    }
}
