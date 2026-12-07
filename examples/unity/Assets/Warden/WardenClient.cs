// Warden C# SDK: a single file with no NuGet packages.
// Compatible with .NET 8+, .NET Framework 4.7.2+, Unity (2021+) and anything that
// supports .NET Standard 2.0 / C# 7.3, so it works for console, WPF, WinForms, Unity and
// (via a project reference) VB.NET.
//
// Every response is verified against your application's Ed25519 public key, and the
// nonce and timestamp are checked, so spoofed or replayed responses are rejected.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace Warden
{
    public sealed class WardenException : Exception
    {
        public WardenException(string message, IDictionary<string, object> response = null) : base(message)
        {
            Response = response ?? new Dictionary<string, object>();
        }

        /// <summary>The parsed server response, when the server rejected the request.</summary>
        public IDictionary<string, object> Response { get; private set; }
    }

    public sealed class Subscription
    {
        public string Name { get; set; }
        public int Level { get; set; }
        /// <summary>Unix seconds.</summary>
        public long Expiry { get; set; }
        /// <summary>Seconds remaining.</summary>
        public long TimeLeft { get; set; }
    }

    public sealed class User
    {
        public string Username { get; set; }
        public string Ip { get; set; }
        public string Hwid { get; set; }
        /// <summary>Unix seconds.</summary>
        public long CreateDate { get; set; }
        /// <summary>Unix seconds, or null if never.</summary>
        public long? LastLogin { get; set; }
        public List<Subscription> Subscriptions { get; set; } = new List<Subscription>();
    }

    public sealed class AppInfo
    {
        public long NumUsers { get; set; }
        public long NumOnlineUsers { get; set; }
        public long NumKeys { get; set; }
        public string Version { get; set; }
    }

    /// <summary>A file's details. Release and Notes are the dashboard release label and notes, or null.</summary>
    public sealed class WardenFileInfo
    {
        public string Name { get; set; }
        public long Size { get; set; }
        public string Sha256 { get; set; }
        public string Version { get; set; }
        public string Release { get; set; }
        public string Notes { get; set; }
    }

    public sealed class TamperResult
    {
        /// <summary>"continue", "refuse" or "banned".</summary>
        public string Action { get; set; }
        public string Message { get; set; }
    }

    public sealed class ChatMessage
    {
        public string Author { get; set; }
        public string Message { get; set; }
        public long Timestamp { get; set; }
    }

    public sealed class WardenClient : IDisposable
    {
        private const int MaxClockSkewSeconds = 300;
        private readonly HttpClient _http;
        private readonly byte[] _publicKey;
        private readonly string _appId;
        private readonly string _version;
        private readonly string _apiUrl;

        public string SessionId { get; private set; }
        public User User { get; private set; }
        public AppInfo AppInfo { get; private set; } = new AppInfo();
        /// <summary>Hashed machine id sent with auth calls. You may override it before InitAsync().</summary>
        public string Hwid { get; set; }
        /// <summary>Extra HTTP headers sent with every request.</summary>
        public IDictionary<string, string> Headers { get; } = new Dictionary<string, string>();

        public WardenClient(string appId, string publicKey, string version = "1.0", string apiUrl = "https://wardenauth.dev/api/v1")
        {
            _appId = appId;
            _version = version;
            _apiUrl = (apiUrl ?? "").TrimEnd('/');
            try { _publicKey = Hex.Decode(publicKey); }
            catch (FormatException) { throw new WardenException("Invalid public key. Copy it from the Warden dashboard."); }
            if (_publicKey.Length != 32) throw new WardenException("Invalid public key. Copy it from the Warden dashboard.");
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            Hwid = HardwareId.Get();
        }

        private async Task<Dictionary<string, object>> RequestAsync(string type, IDictionary<string, string> parameters = null)
        {
            var nonce = Hex.Encode(RandomBytes(16));
            var payload = new Dictionary<string, string> { { "type", type }, { "app_id", _appId }, { "nonce", nonce } };
            if (SessionId != null && type != "init") payload["sessionid"] = SessionId;
            if (parameters != null)
                foreach (var kv in parameters)
                    if (kv.Value != null) payload[kv.Key] = kv.Value;

            string body;
            byte[] raw;
            string signature = null, timestamp = null;
            int status;
            using (var request = new HttpRequestMessage(HttpMethod.Post, _apiUrl))
            {
                request.Content = new StringContent(Json.Serialize(payload), Encoding.UTF8, "application/json");
                foreach (var h in Headers) request.Headers.TryAddWithoutValidation(h.Key, h.Value);
                HttpResponseMessage res;
                try { res = await _http.SendAsync(request).ConfigureAwait(false); }
                catch (Exception e) { throw new WardenException("Could not reach the Warden server: " + e.Message); }
                using (res)
                {
                    status = (int)res.StatusCode;
                    // Raw bytes: the signature covers exactly what was sent, not a re-encoded string.
                    raw = await res.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                    body = new UTF8Encoding(false).GetString(raw);
                    IEnumerable<string> values;
                    if (res.Headers.TryGetValues("x-warden-signature", out values)) signature = values.FirstOrDefault();
                    if (res.Headers.TryGetValues("x-warden-timestamp", out values)) timestamp = values.FirstOrDefault();
                }
            }

            if (signature == null || timestamp == null)
            {
                string message = null;
                try { message = Json.Parse(body) is Dictionary<string, object> d ? d.GetString("message") : null; }
                catch (FormatException) { }
                throw new WardenException(message ?? "Unexpected response (HTTP " + status + ")");
            }

            bool valid;
            try
            {
                var prefix = Encoding.ASCII.GetBytes(timestamp + ".");
                var signed = new byte[prefix.Length + raw.Length];
                Buffer.BlockCopy(prefix, 0, signed, 0, prefix.Length);
                Buffer.BlockCopy(raw, 0, signed, prefix.Length, raw.Length);
                valid = Ed25519.Verify(_publicKey, Hex.Decode(signature), signed);
            }
            catch (FormatException) { valid = false; }
            catch (ArgumentException) { valid = false; }
            if (!valid) throw new WardenException("Response signature is invalid. The server may be spoofed.");

            long ts;
            if (!long.TryParse(timestamp, NumberStyles.Integer, CultureInfo.InvariantCulture, out ts) ||
                Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - ts) > MaxClockSkewSeconds)
                throw new WardenException("Response timestamp is outside the allowed window. Check your system clock.");

            Dictionary<string, object> data;
            try { data = Json.Parse(body) as Dictionary<string, object>; }
            catch (FormatException) { data = null; }
            if (data == null) throw new WardenException("Malformed response.");
            if (data.GetString("nonce") != nonce) throw new WardenException("Response nonce mismatch (possible replay).");
            if (!(data.TryGetValue("success", out var ok) && ok is bool b && b))
                throw new WardenException(data.GetString("message") ?? "Request failed", data);
            return data;
        }

        private User SetUser(Dictionary<string, object> data)
        {
            var info = data.TryGetValue("info", out var i) ? i as Dictionary<string, object> : null;
            if (info == null) throw new WardenException("Missing user info.");
            var user = new User
            {
                Username = info.GetString("username"),
                Ip = info.GetString("ip"),
                Hwid = info.GetString("hwid"),
                CreateDate = info.GetLong("createdate") ?? 0,
                LastLogin = info.GetLong("lastlogin"),
            };
            if (info.TryGetValue("subscriptions", out var subs) && subs is List<object> list)
                foreach (var s in list.OfType<Dictionary<string, object>>())
                    user.Subscriptions.Add(new Subscription
                    {
                        Name = s.GetString("subscription"),
                        Level = (int)(s.GetLong("level") ?? 0),
                        Expiry = s.GetLong("expiry") ?? 0,
                        TimeLeft = s.GetLong("timeleft") ?? 0,
                    });
            User = user;
            return user;
        }

        private static AppInfo ToAppInfo(object value)
        {
            var d = value as Dictionary<string, object> ?? new Dictionary<string, object>();
            return new AppInfo
            {
                NumUsers = d.GetLong("numUsers") ?? 0,
                NumOnlineUsers = d.GetLong("numOnlineUsers") ?? 0,
                NumKeys = d.GetLong("numKeys") ?? 0,
                Version = d.GetString("version"),
            };
        }

        private static Dictionary<string, string> P(params string[] kv)
        {
            var d = new Dictionary<string, string>();
            for (var i = 0; i + 1 < kv.Length; i += 2) d[kv[i]] = kv[i + 1];
            return d;
        }

        public async Task InitAsync(string fileHash = null)
        {
            var data = await RequestAsync("init", P("ver", _version, "hash", fileHash ?? FileHash(), "hwid", Hwid)).ConfigureAwait(false);
            SessionId = data.GetString("sessionid");
            AppInfo = ToAppInfo(data.TryGetValue("appinfo", out var a) ? a : null);
        }

        public async Task<User> LoginAsync(string username, string password) =>
            SetUser(await RequestAsync("login", P("username", username, "pass", password, "hwid", Hwid)).ConfigureAwait(false));

        public async Task<User> RegisterAsync(string username, string password, string key, string email = null) =>
            SetUser(await RequestAsync("register", P("username", username, "pass", password, "key", key, "email", email, "hwid", Hwid)).ConfigureAwait(false));

        public async Task<User> LicenseAsync(string key) =>
            SetUser(await RequestAsync("license", P("key", key, "hwid", Hwid)).ConfigureAwait(false));

        public async Task UpgradeAsync(string username, string key) =>
            await RequestAsync("upgrade", P("username", username, "key", key, "hwid", Hwid)).ConfigureAwait(false);

        public async Task<bool> CheckAsync()
        {
            try { await RequestAsync("check").ConfigureAwait(false); return true; }
            catch (WardenException) { return false; }
        }

        public async Task<bool> CheckBlacklistAsync()
        {
            try { await RequestAsync("checkblacklist", P("hwid", Hwid)).ConfigureAwait(false); return true; }
            catch (WardenException) { return false; }
        }

        public async Task<string> VarAsync(string name) =>
            (await RequestAsync("var", P("varid", name)).ConfigureAwait(false)).GetString("value");

        public async Task<string> GetVarAsync(string name) =>
            (await RequestAsync("getvar", P("var", name)).ConfigureAwait(false)).GetString("response");

        public async Task SetVarAsync(string name, string value) =>
            await RequestAsync("setvar", P("var", name, "data", value)).ConfigureAwait(false);

        public async Task<byte[]> FileAsync(string fileId)
        {
            var data = await RequestAsync("file", P("fileid", fileId)).ConfigureAwait(false);
            var contents = data.GetString("contents");
            if (contents != null) return Convert.FromBase64String(contents);
            return await _http.GetByteArrayAsync(data.GetString("url")).ConfigureAwait(false);
        }

        /// <summary>A file's details without downloading it.</summary>
        public async Task<WardenFileInfo> FileInfoAsync(string fileId)
        {
            var data = await RequestAsync("file", P("fileid", fileId, "meta", "1")).ConfigureAwait(false);
            return new WardenFileInfo
            {
                Name = data.GetString("name"),
                Size = data.GetLong("size") ?? 0,
                Sha256 = data.GetString("sha256"),
                Version = data.GetString("version"),
                Release = data.GetString("release"),
                Notes = data.GetString("notes"),
            };
        }

        public async Task<string> WebhookAsync(string webId, string parameters = "", string body = null, string contentType = "application/json") =>
            (await RequestAsync("webhook", P("webid", webId, "params", parameters, "body", body, "conttype", contentType)).ConfigureAwait(false)).GetString("response");

        public async Task LogAsync(string message) =>
            await RequestAsync("log", P("message", message, "pcuser", Environment.UserName)).ConfigureAwait(false);

        public async Task BanAsync(string reason = "") =>
            await RequestAsync("ban", P("reason", reason)).ConfigureAwait(false);

        /// <summary>
        /// Report tampering your program detected. kind: "debugger", "tool", "hook" or "modified";
        /// detail names what was found (e.g. "x64dbg.exe"). Follow the returned Action: "continue",
        /// "refuse" (stop, and show Message) or "banned", following the app's tamper setting.
        /// </summary>
        public async Task<TamperResult> TamperAsync(string kind, string detail = "")
        {
            var data = await RequestAsync("tamper", P("kind", kind, "detail", detail, "hwid", Hwid)).ConfigureAwait(false);
            var action = data.GetString("action");
            return new TamperResult { Action = string.IsNullOrEmpty(action) ? "continue" : action, Message = data.GetString("message") ?? "" };
        }

        public async Task<List<string>> FetchOnlineAsync()
        {
            var data = await RequestAsync("fetchonline").ConfigureAwait(false);
            var users = data.TryGetValue("users", out var u) ? u as List<object> : null;
            return (users ?? new List<object>()).OfType<Dictionary<string, object>>().Select(x => x.GetString("credential")).ToList();
        }

        public async Task<AppInfo> FetchStatsAsync()
        {
            var data = await RequestAsync("fetchstats").ConfigureAwait(false);
            AppInfo = ToAppInfo(data.TryGetValue("appinfo", out var a) ? a : null);
            return AppInfo;
        }

        public async Task<List<ChatMessage>> ChatGetAsync(string channel)
        {
            var data = await RequestAsync("chatget", P("channel", channel)).ConfigureAwait(false);
            var messages = data.TryGetValue("messages", out var m) ? m as List<object> : null;
            return (messages ?? new List<object>()).OfType<Dictionary<string, object>>()
                .Select(x => new ChatMessage { Author = x.GetString("author"), Message = x.GetString("message"), Timestamp = x.GetLong("timestamp") ?? 0 })
                .ToList();
        }

        public async Task ChatSendAsync(string channel, string message) =>
            await RequestAsync("chatsend", P("channel", channel, "message", message)).ConfigureAwait(false);

        public async Task LogoutAsync()
        {
            await RequestAsync("logout").ConfigureAwait(false);
            SessionId = null;
            User = null;
        }

        /// <summary>SHA-256 of the running executable, for the dashboard's hash check.</summary>
        public static string FileHash()
        {
            try
            {
                var path = Process.GetCurrentProcess().MainModule?.FileName;
                if (string.IsNullOrEmpty(path)) return "";
                using (var stream = File.OpenRead(path))
                using (var sha = SHA256.Create())
                    return Hex.Encode(sha.ComputeHash(stream));
            }
            catch { return ""; }
        }

        private static byte[] RandomBytes(int n)
        {
            var bytes = new byte[n];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            return bytes;
        }

        public void Dispose() => _http.Dispose();
    }

    internal static class HardwareId
    {
        public static string Get()
        {
            var raw = "";
            try
            {
#if UNITY_5_3_OR_NEWER
                // Inside Unity: works on every platform (and the Registry API isn't available there).
                raw = UnityEngine.SystemInfo.deviceUniqueIdentifier;
                if (raw == UnityEngine.SystemInfo.unsupportedIdentifier) raw = "";
#else
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                        raw = key?.GetValue("MachineGuid") as string ?? "";
                }
                else if (File.Exists("/etc/machine-id"))
                {
                    raw = File.ReadAllText("/etc/machine-id").Trim();
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    var psi = new ProcessStartInfo("ioreg", "-rd1 -c IOPlatformExpertDevice") { RedirectStandardOutput = true, UseShellExecute = false };
                    using (var p = Process.Start(psi))
                    {
                        var line = p.StandardOutput.ReadToEnd().Split('\n').FirstOrDefault(l => l.Contains("IOPlatformUUID")) ?? "";
                        raw = line.Split('"').Reverse().Skip(1).FirstOrDefault() ?? "";
                    }
                }
#endif
            }
            catch { /* fall back to machine name */ }
            if (string.IsNullOrEmpty(raw)) raw = Environment.MachineName;
            using (var sha = SHA256.Create())
                return Hex.Encode(sha.ComputeHash(Encoding.UTF8.GetBytes("warden:" + raw)));
        }
    }

    internal static class Hex
    {
        public static string Encode(byte[] bytes)
        {
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (var b in bytes) sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        public static byte[] Decode(string hex)
        {
            if (hex == null || hex.Length % 2 != 0) throw new FormatException("Invalid hex.");
            var bytes = new byte[hex.Length / 2];
            for (var i = 0; i < bytes.Length; i++)
                if (!byte.TryParse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[i]))
                    throw new FormatException("Invalid hex.");
            return bytes;
        }
    }

    internal static class DictionaryExtensions
    {
        public static string GetString(this IDictionary<string, object> d, string key) =>
            d.TryGetValue(key, out var v) ? v as string : null;

        public static long? GetLong(this IDictionary<string, object> d, string key)
        {
            if (!d.TryGetValue(key, out var v) || v == null) return null;
            if (v is double dbl) return (long)dbl;
            return long.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) ? l : (long?)null;
        }
    }

    /// <summary>Minimal JSON reader/writer, enough for the Warden API (no System.Text.Json dependency).</summary>
    internal static class Json
    {
        public static string Serialize(IDictionary<string, string> values)
        {
            var sb = new StringBuilder("{");
            var first = true;
            foreach (var kv in values)
            {
                if (!first) sb.Append(',');
                first = false;
                WriteString(sb, kv.Key);
                sb.Append(':');
                WriteString(sb, kv.Value);
            }
            return sb.Append('}').ToString();
        }

        private static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (var c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        /// <summary>Parses to Dictionary&lt;string, object&gt;, List&lt;object&gt;, string, double, bool or null.</summary>
        public static object Parse(string text)
        {
            var i = 0;
            var value = ReadValue(text, ref i);
            SkipWs(text, ref i);
            if (i != text.Length) throw new FormatException("Trailing characters in JSON.");
            return value;
        }

        private static void SkipWs(string s, ref int i)
        {
            while (i < s.Length && char.IsWhiteSpace(s[i])) i++;
        }

        private static object ReadValue(string s, ref int i)
        {
            SkipWs(s, ref i);
            if (i >= s.Length) throw new FormatException("Unexpected end of JSON.");
            var c = s[i];
            if (c == '{')
            {
                var obj = new Dictionary<string, object>();
                i++;
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return obj; }
                while (true)
                {
                    SkipWs(s, ref i);
                    var key = ReadString(s, ref i);
                    SkipWs(s, ref i);
                    Expect(s, ref i, ':');
                    obj[key] = ReadValue(s, ref i);
                    SkipWs(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect(s, ref i, '}');
                    return obj;
                }
            }
            if (c == '[')
            {
                var list = new List<object>();
                i++;
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return list; }
                while (true)
                {
                    list.Add(ReadValue(s, ref i));
                    SkipWs(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect(s, ref i, ']');
                    return list;
                }
            }
            if (c == '"') return ReadString(s, ref i);
            if (Match(s, ref i, "true")) return true;
            if (Match(s, ref i, "false")) return false;
            if (Match(s, ref i, "null")) return null;
            var start = i;
            while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
            if (start == i) throw new FormatException("Invalid JSON value.");
            return double.Parse(s.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        private static bool Match(string s, ref int i, string word)
        {
            if (string.CompareOrdinal(s, i, word, 0, word.Length) != 0) return false;
            i += word.Length;
            return true;
        }

        private static void Expect(string s, ref int i, char c)
        {
            if (i >= s.Length || s[i] != c) throw new FormatException("Expected '" + c + "' in JSON.");
            i++;
        }

        private static string ReadString(string s, ref int i)
        {
            Expect(s, ref i, '"');
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                var c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                var e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (i + 4 > s.Length) throw new FormatException("Invalid \\u escape.");
                        sb.Append((char)int.Parse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 4;
                        break;
                    default: throw new FormatException("Invalid escape in JSON string.");
                }
            }
            throw new FormatException("Unterminated JSON string.");
        }
    }

    /// <summary>Ed25519 signature verification (RFC 8032, section 5.1.7) using only BigInteger and SHA-512.</summary>
    public static class Ed25519
    {
        private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
        private static readonly BigInteger D = Mod(-121665 * Inv(121666));
        private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
        private static readonly Point Base = Decode(ToBytes32(Mod(4 * Inv(5)))) ?? throw new InvalidOperationException();

        private struct Point
        {
            public BigInteger X, Y, Z, T;
            public Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; }
        }

        private static BigInteger Mod(BigInteger a) { var r = a % P; return r.Sign < 0 ? r + P : r; }
        private static BigInteger Inv(BigInteger a) => BigInteger.ModPow(Mod(a), P - 2, P);

        // BigInteger(byte[]) is little-endian two's complement; a trailing 0 keeps it unsigned.
        private static BigInteger FromLittleEndian(byte[] b, int offset, int count)
        {
            var buf = new byte[count + 1];
            Array.Copy(b, offset, buf, 0, count);
            return new BigInteger(buf);
        }

        private static byte[] ToBytes32(BigInteger v)
        {
            var raw = v.ToByteArray();
            var bytes = new byte[32];
            Array.Copy(raw, bytes, Math.Min(32, raw.Length));
            return bytes;
        }

        private static Point Add(Point a, Point b)
        {
            var A = Mod((a.Y - a.X) * (b.Y - b.X));
            var B = Mod((a.Y + a.X) * (b.Y + b.X));
            var C = Mod(2 * a.T * b.T * D);
            var Dd = Mod(2 * a.Z * b.Z);
            BigInteger E = B - A, F = Dd - C, G = Dd + C, H = B + A;
            return new Point(Mod(E * F), Mod(G * H), Mod(F * G), Mod(E * H));
        }

        private static Point Multiply(BigInteger s, Point point)
        {
            var result = new Point(0, 1, 1, 0);
            while (s > 0)
            {
                if (!s.IsEven) result = Add(result, point);
                point = Add(point, point);
                s >>= 1;
            }
            return result;
        }

        private static Point? Decode(byte[] data, int offset = 0)
        {
            if (data.Length - offset < 32) return null;
            var y = FromLittleEndian(data, offset, 32);
            var sign = (int)(y >> 255);
            y &= (BigInteger.One << 255) - 1;
            if (y >= P) return null;
            var x2 = Mod((y * y - 1) * Inv(D * y * y + 1));
            BigInteger x;
            if (x2.IsZero)
            {
                if (sign == 1) return null;
                x = 0;
            }
            else
            {
                x = BigInteger.ModPow(x2, (P + 3) / 8, P);
                if (!Mod(x * x - x2).IsZero) x = Mod(x * SqrtM1);
                if (!Mod(x * x - x2).IsZero) return null;
                if ((int)(x & 1) != sign) x = P - x;
            }
            return new Point(x, y, 1, Mod(x * y));
        }

        public static bool Verify(byte[] publicKey, byte[] signature, byte[] message)
        {
            if (publicKey == null || signature == null || message == null) return false;
            if (publicKey.Length != 32 || signature.Length != 64) return false;
            var a = Decode(publicKey);
            var r = Decode(signature, 0);
            var s = FromLittleEndian(signature, 32, 32);
            if (a == null || r == null || s >= L) return false;

            var input = new byte[32 + 32 + message.Length];
            Array.Copy(signature, 0, input, 0, 32);
            Array.Copy(publicKey, 0, input, 32, 32);
            Array.Copy(message, 0, input, 64, message.Length);
            byte[] hash;
            using (var sha = SHA512.Create()) hash = sha.ComputeHash(input);
            var h = FromLittleEndian(hash, 0, 64) % L;

            var left = Multiply(s, Base);
            var right = Add(r.Value, Multiply(h, a.Value));
            return Mod(left.X * right.Z - right.X * left.Z).IsZero && Mod(left.Y * right.Z - right.Y * left.Z).IsZero;
        }
    }
}
