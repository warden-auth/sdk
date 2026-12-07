# Warden WPF example

1. Open `MainWindow.xaml.cs` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `dotnet run`, or open `WardenWpfExample.csproj` in Visual Studio and press F5.

The SDK is `WardenClient.cs` (bundled) with no NuGet dependencies. It also works in .NET Framework 4.7.2+ WPF/WinForms projects. For your own apps you can instead install the `Warden.Client` package; the commands are under *Add Warden to your project* on your app's Overview.
