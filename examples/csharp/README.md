# Warden C# example

1. Open `Program.cs` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `dotnet run`, or open `WardenExample.csproj` in Visual Studio or Rider and press Run.

There are no NuGet packages to install. `WardenClient.cs` uses only the .NET base library (.NET 8 or newer). To use Warden in your own project, install the `Warden.Client` package (the commands are under *Add Warden to your project* on your app's Overview) or copy `WardenClient.cs` in.
