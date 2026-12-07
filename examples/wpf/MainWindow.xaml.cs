// Warden WPF example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  dotnet run      (or open WardenWpfExample.csproj in Visual Studio and press F5)

using System.Windows;
using Warden;

namespace WardenWpfExample;

public partial class MainWindow : Window
{
    // ---- Application credentials (replace with the values from your dashboard) ----
    private const string AppId = "YOUR_APP_ID";
    private const string PublicKey = "YOUR_PUBLIC_KEY";
    private const string Version = "1.0";
    private const string ApiUrl = "https://wardenauth.dev/api/v1";
    // -------------------------------------------------------------------------------

    private readonly WardenClient _app = new WardenClient(AppId, PublicKey, Version, ApiUrl);

    public MainWindow() => InitializeComponent();

    private static string Fmt(long? ts) =>
        ts is > 0 ? DateTimeOffset.FromUnixTimeSeconds(ts.Value).LocalDateTime.ToString("yyyy-MM-dd HH:mm") : "never";

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await _app.InitAsync();
            Status.Text = "Connected";
            SignInButton.IsEnabled = true;
        }
        catch (WardenException ex)
        {
            Status.Text = "Could not connect: " + ex.Message;
        }
    }

    private async void OnSignIn(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = "";
        SignInButton.IsEnabled = false;
        try
        {
            var user = await _app.LicenseAsync(KeyBox.Text.Trim());
            WelcomeText.Text = "Welcome, " + user.Username;
            DetailsText.Text = "Last login: " + Fmt(user.LastLogin) + "\n" +
                string.Join("\n", user.Subscriptions.Select(s => $"{s.Name} (level {s.Level}), expires {Fmt(s.Expiry)}"));
            LoginPanel.Visibility = Visibility.Collapsed;
            UserPanel.Visibility = Visibility.Visible;
        }
        catch (WardenException ex)
        {
            ErrorText.Text = ex.Message;
            SignInButton.IsEnabled = true;
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _app.Dispose();
        base.OnClosed(e);
    }
}
