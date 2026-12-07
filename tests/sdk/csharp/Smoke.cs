using System;
using System.Linq;
using System.Threading.Tasks;
using Warden;

internal static class Smoke
{
    private static void Step(int n, bool ok, string what)
    {
        if (ok) return;
        Console.WriteLine("step " + n + " failed: " + what);
        Environment.Exit(1);
    }

    private static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "conformance") return await Conformance.RunAsync();

        var appId = Environment.GetEnvironmentVariable("WARDEN_APP_ID");
        var publicKey = Environment.GetEnvironmentVariable("WARDEN_PUBLIC_KEY");
        var apiUrl = Environment.GetEnvironmentVariable("WARDEN_API_URL");
        var key = Environment.GetEnvironmentVariable("WARDEN_KEY");
        // net8 and net472 runs share one app: give each its own "machines" so they don't collide.
        var tag = Environment.Version.Major >= 5 ? "net8" : "net472";

        try
        {
            await new WardenClient(appId, new string('1', 64), "1.0", apiUrl).InitAsync();
            Step(1, false, "wrong public key accepted");
        }
        catch (WardenException e) { Step(1, e.Message.ToLowerInvariant().Contains("signature"), e.Message); }

        using (var app = new WardenClient(appId, publicKey, "1.0", apiUrl) { Hwid = "smoke-hwid-" + tag + "-a" })
        {
            await app.InitAsync();
            Step(2, app.SessionId != null, "no session");
            var user = await app.LicenseAsync(key + "-" + tag);
            Step(3, user.Username == key + "-" + tag, "username " + user.Username);
            Step(4, await app.VarAsync("motd") == "hello world", "motd");
            await app.SetVarAsync("smoke", "42");
            Step(5, await app.GetVarAsync("smoke") == "42", "getvar");
            Step(6, await app.CheckAsync(), "check");

            var file = await app.FileAsync(Environment.GetEnvironmentVariable("WARDEN_FILE_ID"));
            Step(9, BitConverter.ToString(file).Replace("-", "").ToLowerInvariant() == Environment.GetEnvironmentVariable("WARDEN_FILE_HEX"), "file contents");
            Step(10, (await app.WebhookAsync("site", "nuget/index.json")).Contains("PackageBaseAddress"), "webhook");
            var chatTag = Environment.GetEnvironmentVariable("WARDEN_CHAT_TAG") + "-" + tag;
            await app.ChatSendAsync("general", chatTag);
            Step(11, (await app.ChatGetAsync("general")).Any(m => m.Message == chatTag), "chat");
            await app.LogAsync("smoke log " + chatTag);
            Step(12, true, "log");
            Step(13, (await app.FetchOnlineAsync()).Contains(key + "-" + tag), "fetch online");
            Step(14, (await app.FetchStatsAsync()).NumKeys >= 1, "fetch stats");
            Step(15, !(await app.CheckBlacklistAsync()), "check blacklist");
            Step(16, (await app.TamperAsync("hook", "smoke")).Action == "continue", "tamper");

            using (var other = new WardenClient(appId, publicKey, "1.0", apiUrl) { Hwid = "smoke-hwid-" + tag + "-b" })
            {
                await other.InitAsync();
                try
                {
                    await other.LicenseAsync(key + "-" + tag);
                    Step(7, false, "second machine accepted");
                }
                catch (WardenException e) { Step(7, e.Message.Contains("another machine") || e.Message.ToLowerInvariant().Contains("mismatch"), e.Message); }
            }

            await app.LogoutAsync();
            Step(8, app.SessionId == null, "logout");
        }
        Console.WriteLine("SMOKE OK (" + tag + ")");
        return 0;
    }
}
