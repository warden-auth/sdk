// Warden Unity example.
// 1. Copy the Assets/Warden folder into your project's Assets folder.
// 2. Add this component to any GameObject in your first scene.
// 3. Fill in the block below (or the same fields in the Inspector) from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).

using System;
using System.Linq;
using UnityEngine;
using Warden;

public class WardenLogin : MonoBehaviour
{
    // ---- Application credentials (replace with the values from your dashboard) ----
    [SerializeField] private string appId = "YOUR_APP_ID";
    [SerializeField] private string publicKey = "YOUR_PUBLIC_KEY";
    [SerializeField] private string version = "1.0";
    [SerializeField] private string apiUrl = "https://wardenauth.dev/api/v1";
    // -------------------------------------------------------------------------------

    private WardenClient _app;
    private string _status = "Connecting…";
    private string _key = "";
    private string _error = "";
    private bool _busy = true;
    private User _user;

    /// <summary>True once a license has been accepted. Gate your game on this.</summary>
    public bool IsAuthenticated => _user != null;

    private async void Start()
    {
        try
        {
            _app = new WardenClient(appId, publicKey, version, apiUrl);
            await _app.InitAsync();
            _status = "Connected";
        }
        catch (WardenException e)
        {
            _status = "Could not connect: " + e.Message;
        }
        _busy = false;
    }

    private async void SignIn()
    {
        _busy = true;
        _error = "";
        try
        {
            _user = await _app.LicenseAsync(_key.Trim());
        }
        catch (WardenException e)
        {
            _error = e.Message;
        }
        _busy = false;
    }

    private static string Fmt(long ts) =>
        ts > 0 ? DateTimeOffset.FromUnixTimeSeconds(ts).LocalDateTime.ToString("yyyy-MM-dd HH:mm") : "never";

    private void OnGUI()
    {
        GUILayout.BeginArea(new Rect(20, 20, 380, 260), GUI.skin.box);
        GUILayout.Label("Warden + Unity");
        GUILayout.Label(_status);

        if (_user == null)
        {
            GUILayout.Label("License key");
            _key = GUILayout.TextField(_key);
            GUI.enabled = !_busy && _app != null;
            if (GUILayout.Button("Sign in")) SignIn();
            GUI.enabled = true;
            if (_error.Length > 0) GUILayout.Label(_error);
        }
        else
        {
            GUILayout.Label("Welcome, " + _user.Username);
            GUILayout.Label(string.Join("\n", _user.Subscriptions.Select(s => s.Name + " (level " + s.Level + "), expires " + Fmt(s.Expiry))));
            // Your game starts here: e.g. load the next scene.
        }
        GUILayout.EndArea();
    }

    private void OnDestroy() => _app?.Dispose();
}
