using System.Windows;

namespace PacketHound.UI;

/// <summary>The first-run welcome: what protection does, with protection and start-at-sign-in both ticked.</summary>
public partial class WelcomeWindow : Window
{
    public WelcomeWindow()
    {
        InitializeComponent();
        ThemeManager.Attach(this);
    }

    public bool TurnOnProtection => ProtectionBox.IsChecked == true;
    public bool StartAtSignIn => StartBox.IsChecked == true;

    void Continue_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
