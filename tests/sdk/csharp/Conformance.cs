using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Warden;

// `dotnet run -- conformance`: sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
internal static class Conformance
{
    public static async Task<int> RunAsync()
    {
        var url = Environment.GetEnvironmentVariable("WARDEN_CONF_URL");
        var publicKey = Environment.GetEnvironmentVariable("WARDEN_CONF_PUBLIC_KEY");
        var failures = new List<string>();

        foreach (var line in File.ReadAllLines(Environment.GetEnvironmentVariable("WARDEN_CONF_CASES")))
        {
            if (line.Trim().Length == 0 || line.StartsWith("#")) continue;
            var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            string name = parts[0], expect = parts[1];

            using (var app = new WardenClient(name, publicKey, "1.0", url) { Hwid = "conformance-hwid" })
            {
                bool ok = true;
                string message = "";
                try
                {
                    await app.InitAsync();
                }
                catch (WardenException e)
                {
                    ok = false;
                    message = e.Message;
                }
                catch (Exception e)
                {
                    ok = false;
                    message = e.Message;
                    failures.Add(name + ": threw " + e.GetType().Name + " instead of WardenException: " + e.Message);
                }

                if (expect == "ok")
                {
                    if (!ok || app.SessionId != "conformance-session") failures.Add(name + ": expected success, got \"" + message + "\"");
                }
                else if (ok) failures.Add(name + ": accepted, expected rejection (" + expect + ")");
                else if (expect != "error" && message.IndexOf(expect, StringComparison.OrdinalIgnoreCase) < 0)
                    failures.Add(name + ": message \"" + message + "\" should mention \"" + expect + "\"");
                else if (app.SessionId != null) failures.Add(name + ": rejected response still set a session");
            }
        }

        Console.WriteLine(failures.Count > 0 ? string.Join("\n", failures) : "CONFORMANCE OK (" + Environment.Version + ")");
        return failures.Count > 0 ? 1 : 0;
    }
}
