# Warden VB.NET example

1. Open `Program.vb` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `dotnet run`, or open `WardenExample.vbproj` in Visual Studio.

VB.NET can't compile C# source files, so the SDK is included as a small C# project (`Warden/Warden.csproj`) that this project references. To use Warden in your own VB.NET solution, add `Warden/Warden.csproj` to it and reference it the same way.
