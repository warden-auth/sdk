// Warden C# example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  dotnet run      (or open WardenExample.csproj in Visual Studio / Rider)

using Warden;

// ---- Application credentials (replace with the values from your dashboard) ----
const string appId = "YOUR_APP_ID";
const string publicKey = "YOUR_PUBLIC_KEY";
const string version = "1.0";
const string apiUrl = "https://wardenauth.dev/api/v1";
// -------------------------------------------------------------------------------

static string Fmt(long? ts) => ts is > 0 ? DateTimeOffset.FromUnixTimeSeconds(ts.Value).LocalDateTime.ToString("yyyy-MM-dd HH:mm") : "never";

static string Ask(string prompt)
{
    Console.Write(prompt);
    return Console.ReadLine()?.Trim() ?? "";
}

try
{
    using var app = new WardenClient(appId, publicKey, version, apiUrl);

    Console.WriteLine("Connecting...");
    await app.InitAsync();
    Console.WriteLine("Connected.\n");

    Console.WriteLine("[1] Login");
    Console.WriteLine("[2] Register");
    Console.WriteLine("[3] Upgrade (add a key to an account)");
    Console.WriteLine("[4] License key only");
    switch (Ask("\nChoose an option: "))
    {
        case "1":
            await app.LoginAsync(Ask("Username: "), Ask("Password: "));
            break;
        case "2":
            await app.RegisterAsync(Ask("Username: "), Ask("Password: "), Ask("License key: "));
            break;
        case "3":
            await app.UpgradeAsync(Ask("Username: "), Ask("License key: "));
            Console.WriteLine("Upgraded. Log in to use the new subscription.");
            return;
        case "4":
            await app.LicenseAsync(Ask("License key: "));
            break;
        default:
            Console.WriteLine("Unknown option.");
            return;
    }

    var user = app.User!;
    Console.WriteLine($"\nLogged in as {user.Username}");
    Console.WriteLine($"  IP address:   {user.Ip}");
    Console.WriteLine($"  Created:      {Fmt(user.CreateDate)}");
    Console.WriteLine($"  Last login:   {Fmt(user.LastLogin)}");
    Console.WriteLine("  Subscriptions:");
    foreach (var sub in user.Subscriptions)
        Console.WriteLine($"    - {sub.Name} (level {sub.Level}), expires {Fmt(sub.Expiry)}");

    // Your application code goes here. For example, read a server-side variable:
    //   var motd = await app.VarAsync("motd");

    Console.WriteLine($"\nSession valid: {await app.CheckAsync()}");
}
catch (WardenException ex)
{
    Console.WriteLine($"\nError: {ex.Message}");
}

Console.WriteLine("\nPress Enter to exit...");
Console.ReadLine();
