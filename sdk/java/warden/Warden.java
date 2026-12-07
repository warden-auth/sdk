// Warden Java SDK: a single file with no dependencies (Java 17+).
// Drop it into your project as warden/Warden.java.
//
//   var app = new Warden("YOUR_APP_ID", "YOUR_PUBLIC_KEY", "1.0", "https://wardenauth.dev/api/v1");
//   app.init();
//   Warden.User user = app.license(key);
//
// Every response is verified against your application's Ed25519 public key, and the nonce
// and timestamp are checked, so a fake or tampered auth server is rejected.
package warden;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class Warden {
    public static final String SDK_VERSION = "1.2.0";
    private static final long MAX_CLOCK_SKEW = 300; // seconds
    // DER prefix that wraps a raw 32-byte Ed25519 key into an X.509 SubjectPublicKeyInfo.
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    public static final class WardenException extends Exception {
        private final Map<String, Object> response;

        public WardenException(String message) {
            this(message, Collections.emptyMap());
        }

        public WardenException(String message, Map<String, Object> response) {
            super(message);
            this.response = response;
        }

        /** The parsed server response, when the server rejected the request. */
        public Map<String, Object> getResponse() {
            return response;
        }
    }

    public record Subscription(String name, int level, long expiry, long timeLeft) {}

    public record User(String username, String ip, String hwid, long createDate, Long lastLogin, List<Subscription> subscriptions) {}

    public record AppInfo(long numUsers, long numOnlineUsers, long numKeys, String version) {}

    /** A file's details. release and notes are the dashboard release label and notes, or null. */
    public record FileInfo(String name, long size, String sha256, String version, String release, String notes) {}

    /** action is "continue", "refuse" or "banned". */
    public record TamperResult(String action, String message) {}

    public record ChatMessage(String author, String message, long timestamp) {}

    private final String appId;
    private final String version;
    private final String apiUrl;
    private final PublicKey publicKey;
    private final HttpClient http = HttpClient.newBuilder()
            // HTTP/1.1: the default h2c upgrade on plain http is rejected by some servers (incl. Node).
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(15))
            .build();
    private final SecureRandom random = new SecureRandom();

    private String sessionId;
    private User user;
    private AppInfo appInfo = new AppInfo(0, 0, 0, null);
    /** Hashed machine id sent with auth calls. May be overridden before {@link #init()}. */
    public String hwid = HardwareId.get();
    /** Extra HTTP headers sent with every request. */
    public final Map<String, String> headers = new LinkedHashMap<>();

    public Warden(String appId, String publicKeyHex, String version, String apiUrl) throws WardenException {
        this.appId = appId;
        this.version = version;
        this.apiUrl = apiUrl.replaceAll("/+$", "");
        try {
            byte[] raw = HexFormat.of().parseHex(publicKeyHex);
            if (raw.length != 32) throw new IllegalArgumentException();
            byte[] spki = new byte[ED25519_SPKI_PREFIX.length + 32];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(raw, 0, spki, ED25519_SPKI_PREFIX.length, 32);
            this.publicKey = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        } catch (Exception e) {
            throw new WardenException("Invalid public key. Copy it from the Warden dashboard.");
        }
    }

    public Warden(String appId, String publicKeyHex) throws WardenException {
        this(appId, publicKeyHex, "1.0", "https://wardenauth.dev/api/v1");
    }

    public String getSessionId() { return sessionId; }
    public User getUser() { return user; }
    public AppInfo getAppInfo() { return appInfo; }

    // --- transport ---------------------------------------------------------------------

    private Map<String, Object> request(String type, String... kv) throws WardenException {
        byte[] nonceBytes = new byte[16];
        random.nextBytes(nonceBytes);
        String nonce = HexFormat.of().formatHex(nonceBytes);

        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("type", type);
        payload.put("app_id", appId);
        payload.put("nonce", nonce);
        if (sessionId != null && !type.equals("init")) payload.put("sessionid", sessionId);
        for (int i = 0; i + 1 < kv.length; i += 2) if (kv[i + 1] != null) payload.put(kv[i], kv[i + 1]);

        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(apiUrl))
                .timeout(Duration.ofSeconds(15))
                .header("content-type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.serialize(payload)));
        headers.forEach(builder::header);

        HttpResponse<byte[]> res;
        try {
            res = http.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            throw new WardenException("Could not reach the Warden server: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new WardenException("Request interrupted.");
        }

        // Raw bytes: the signature covers exactly what was sent, not a re-encoded string.
        byte[] raw = res.body();
        String body = new String(raw, StandardCharsets.UTF_8);
        String signature = res.headers().firstValue("x-warden-signature").orElse(null);
        String timestamp = res.headers().firstValue("x-warden-timestamp").orElse(null);
        if (signature == null || timestamp == null) {
            String message = null;
            try {
                if (Json.parse(body) instanceof Map<?, ?> m && m.get("message") instanceof String s) message = s;
            } catch (IllegalArgumentException ignored) {
            }
            throw new WardenException(message != null ? message : "Unexpected response (HTTP " + res.statusCode() + ")");
        }

        boolean valid;
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update((timestamp + ".").getBytes(StandardCharsets.US_ASCII));
            verifier.update(raw);
            valid = verifier.verify(HexFormat.of().parseHex(signature));
        } catch (Exception e) {
            valid = false;
        }
        if (!valid) throw new WardenException("Response signature is invalid. The server may be spoofed.");

        long ts;
        try {
            ts = Long.parseLong(timestamp);
        } catch (NumberFormatException e) {
            ts = 0;
        }
        if (Math.abs(System.currentTimeMillis() / 1000 - ts) > MAX_CLOCK_SKEW) {
            throw new WardenException("Response timestamp is outside the allowed window. Check your system clock.");
        }

        @SuppressWarnings("unchecked")
        Object parsed;
        try {
            parsed = Json.parse(body);
        } catch (IllegalArgumentException e) {
            parsed = null;
        }
        Map<String, Object> data = parsed instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
        if (data == null) throw new WardenException("Malformed response.");
        if (!nonce.equals(data.get("nonce"))) throw new WardenException("Response nonce mismatch (possible replay).");
        if (!Boolean.TRUE.equals(data.get("success"))) {
            throw new WardenException(Objects.toString(data.get("message"), "Request failed"), data);
        }
        return data;
    }

    private static String str(Map<String, Object> m, String key) {
        return m.get(key) instanceof String s ? s : null;
    }

    private static Long num(Map<String, Object> m, String key) {
        return m.get(key) instanceof Number n ? n.longValue() : null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object value) {
        return value instanceof Map<?, ?> m ? (Map<String, Object>) m : Collections.emptyMap();
    }

    @SuppressWarnings("unchecked")
    private static List<Object> arr(Object value) {
        return value instanceof List<?> l ? (List<Object>) l : Collections.emptyList();
    }

    private User setUser(Map<String, Object> data) {
        Map<String, Object> info = obj(data.get("info"));
        List<Subscription> subs = new ArrayList<>();
        for (Object o : arr(info.get("subscriptions"))) {
            Map<String, Object> s = obj(o);
            subs.add(new Subscription(str(s, "subscription"), num(s, "level") == null ? 0 : num(s, "level").intValue(),
                    Objects.requireNonNullElse(num(s, "expiry"), 0L), Objects.requireNonNullElse(num(s, "timeleft"), 0L)));
        }
        user = new User(str(info, "username"), str(info, "ip"), str(info, "hwid"),
                Objects.requireNonNullElse(num(info, "createdate"), 0L), num(info, "lastlogin"), Collections.unmodifiableList(subs));
        return user;
    }

    private static AppInfo toAppInfo(Object value) {
        Map<String, Object> d = obj(value);
        return new AppInfo(Objects.requireNonNullElse(num(d, "numUsers"), 0L), Objects.requireNonNullElse(num(d, "numOnlineUsers"), 0L),
                Objects.requireNonNullElse(num(d, "numKeys"), 0L), str(d, "version"));
    }

    // --- API -----------------------------------------------------------------------------

    public void init() throws WardenException {
        init(fileHash());
    }

    public void init(String fileHash) throws WardenException {
        Map<String, Object> data = request("init", "ver", version, "hash", fileHash, "hwid", hwid);
        sessionId = str(data, "sessionid");
        appInfo = toAppInfo(data.get("appinfo"));
    }

    public User login(String username, String password) throws WardenException {
        return setUser(request("login", "username", username, "pass", password, "hwid", hwid));
    }

    public User register(String username, String password, String key) throws WardenException {
        return register(username, password, key, null);
    }

    public User register(String username, String password, String key, String email) throws WardenException {
        return setUser(request("register", "username", username, "pass", password, "key", key, "email", email, "hwid", hwid));
    }

    public User license(String key) throws WardenException {
        return setUser(request("license", "key", key, "hwid", hwid));
    }

    public void upgrade(String username, String key) throws WardenException {
        request("upgrade", "username", username, "key", key, "hwid", hwid);
    }

    public boolean check() {
        try {
            request("check");
            return true;
        } catch (WardenException e) {
            return false;
        }
    }

    public boolean checkBlacklist() {
        try {
            request("checkblacklist", "hwid", hwid);
            return true;
        } catch (WardenException e) {
            return false;
        }
    }

    public String var(String name) throws WardenException {
        return str(request("var", "varid", name), "value");
    }

    public String getVar(String name) throws WardenException {
        return str(request("getvar", "var", name), "response");
    }

    public void setVar(String name, String value) throws WardenException {
        request("setvar", "var", name, "data", value);
    }

    /** A file's details without downloading it. */
    public FileInfo fileInfo(String fileId) throws WardenException {
        Map<String, Object> d = request("file", "fileid", fileId, "meta", "1");
        Long size = num(d, "size");
        return new FileInfo(str(d, "name"), size == null ? 0 : size, str(d, "sha256"), str(d, "version"), str(d, "release"), str(d, "notes"));
    }

    public byte[] file(String fileId) throws WardenException {
        Map<String, Object> data = request("file", "fileid", fileId);
        String contents = str(data, "contents");
        if (contents != null) return Base64.getDecoder().decode(contents);
        try {
            return http.send(HttpRequest.newBuilder(URI.create(str(data, "url"))).build(), HttpResponse.BodyHandlers.ofByteArray()).body();
        } catch (IOException | InterruptedException e) {
            throw new WardenException("Could not download file: " + e.getMessage());
        }
    }

    public String webhook(String webId, String params, String body, String contentType) throws WardenException {
        return str(request("webhook", "webid", webId, "params", params, "body", body, "conttype", contentType), "response");
    }

    public String webhook(String webId) throws WardenException {
        return webhook(webId, "", null, "application/json");
    }

    public void log(String message) throws WardenException {
        request("log", "message", message, "pcuser", System.getProperty("user.name"));
    }

    public void ban(String reason) throws WardenException {
        request("ban", "reason", reason);
    }

    /**
     * Report tampering your program detected. kind: "debugger", "tool", "hook" or "modified";
     * detail names what was found (e.g. "x64dbg.exe"). Follow the returned action: "continue",
     * "refuse" (stop, and show message) or "banned", following the app's tamper setting.
     */
    public TamperResult tamper(String kind, String detail) throws WardenException {
        Map<String, Object> data = request("tamper", "kind", kind, "detail", detail == null ? "" : detail, "hwid", hwid);
        String action = str(data, "action");
        return new TamperResult(action == null || action.isEmpty() ? "continue" : action, str(data, "message") == null ? "" : str(data, "message"));
    }

    public List<String> fetchOnline() throws WardenException {
        List<String> names = new ArrayList<>();
        for (Object o : arr(request("fetchonline").get("users"))) names.add(str(obj(o), "credential"));
        return names;
    }

    public AppInfo fetchStats() throws WardenException {
        appInfo = toAppInfo(request("fetchstats").get("appinfo"));
        return appInfo;
    }

    public List<ChatMessage> chatGet(String channel) throws WardenException {
        List<ChatMessage> out = new ArrayList<>();
        for (Object o : arr(request("chatget", "channel", channel).get("messages"))) {
            Map<String, Object> m = obj(o);
            out.add(new ChatMessage(str(m, "author"), str(m, "message"), Objects.requireNonNullElse(num(m, "timestamp"), 0L)));
        }
        return out;
    }

    public void chatSend(String channel, String message) throws WardenException {
        request("chatsend", "channel", channel, "message", message);
    }

    public void logout() throws WardenException {
        request("logout");
        sessionId = null;
        user = null;
    }

    /** SHA-256 of the running jar/class directory entry point, for the dashboard's hash check. */
    public static String fileHash() {
        try {
            Path path = Path.of(Warden.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (!Files.isRegularFile(path)) return "";
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
        } catch (Exception e) {
            return "";
        }
    }

    // --- hardware id ---------------------------------------------------------------------

    static final class HardwareId {
        static String get() {
            String raw = "";
            String os = System.getProperty("os.name", "").toLowerCase();
            try {
                if (os.contains("win")) {
                    Process p = new ProcessBuilder("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid").start();
                    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    var match = java.util.regex.Pattern.compile("MachineGuid\\s+REG_SZ\\s+(\\S+)").matcher(out);
                    if (match.find()) raw = match.group(1);
                } else if (os.contains("mac")) {
                    Process p = new ProcessBuilder("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").start();
                    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    var match = java.util.regex.Pattern.compile("\"IOPlatformUUID\" = \"([^\"]+)\"").matcher(out);
                    if (match.find()) raw = match.group(1);
                } else {
                    for (String f : new String[] {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
                        Path path = Path.of(f);
                        if (Files.exists(path)) {
                            raw = Files.readString(path).trim();
                            break;
                        }
                    }
                }
            } catch (Exception ignored) {
                // fall back to host name
            }
            if (raw.isEmpty()) {
                try {
                    raw = java.net.InetAddress.getLocalHost().getHostName();
                } catch (Exception e) {
                    raw = "unknown";
                }
            }
            try {
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(("warden:" + raw).getBytes(StandardCharsets.UTF_8)));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    // --- minimal JSON --------------------------------------------------------------------

    static final class Json {
        static String serialize(Map<String, String> values) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, String> e : values.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeString(sb, e.getKey());
                sb.append(':');
                writeString(sb, e.getValue());
            }
            return sb.append('}').toString();
        }

        private static void writeString(StringBuilder sb, String s) {
            sb.append('"');
            for (char c : s.toCharArray()) {
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                        else sb.append(c);
                    }
                }
            }
            sb.append('"');
        }

        /** Parses to Map, List, String, Double, Boolean or null. */
        static Object parse(String text) {
            int[] i = {0};
            Object value = readValue(text, i);
            skipWs(text, i);
            if (i[0] != text.length()) throw new IllegalArgumentException("Trailing characters in JSON");
            return value;
        }

        private static void skipWs(String s, int[] i) {
            while (i[0] < s.length() && Character.isWhitespace(s.charAt(i[0]))) i[0]++;
        }

        private static void expect(String s, int[] i, char c) {
            if (i[0] >= s.length() || s.charAt(i[0]) != c) throw new IllegalArgumentException("Expected '" + c + "' in JSON");
            i[0]++;
        }

        private static Object readValue(String s, int[] i) {
            skipWs(s, i);
            if (i[0] >= s.length()) throw new IllegalArgumentException("Unexpected end of JSON");
            char c = s.charAt(i[0]);
            if (c == '{') {
                Map<String, Object> obj = new LinkedHashMap<>();
                i[0]++;
                skipWs(s, i);
                if (i[0] < s.length() && s.charAt(i[0]) == '}') {
                    i[0]++;
                    return obj;
                }
                while (true) {
                    skipWs(s, i);
                    String key = readString(s, i);
                    skipWs(s, i);
                    expect(s, i, ':');
                    obj.put(key, readValue(s, i));
                    skipWs(s, i);
                    if (i[0] < s.length() && s.charAt(i[0]) == ',') {
                        i[0]++;
                        continue;
                    }
                    expect(s, i, '}');
                    return obj;
                }
            }
            if (c == '[') {
                List<Object> list = new ArrayList<>();
                i[0]++;
                skipWs(s, i);
                if (i[0] < s.length() && s.charAt(i[0]) == ']') {
                    i[0]++;
                    return list;
                }
                while (true) {
                    list.add(readValue(s, i));
                    skipWs(s, i);
                    if (i[0] < s.length() && s.charAt(i[0]) == ',') {
                        i[0]++;
                        continue;
                    }
                    expect(s, i, ']');
                    return list;
                }
            }
            if (c == '"') return readString(s, i);
            if (s.startsWith("true", i[0])) {
                i[0] += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i[0])) {
                i[0] += 5;
                return Boolean.FALSE;
            }
            if (s.startsWith("null", i[0])) {
                i[0] += 4;
                return null;
            }
            int start = i[0];
            while (i[0] < s.length() && "+-0123456789.eE".indexOf(s.charAt(i[0])) >= 0) i[0]++;
            if (start == i[0]) throw new IllegalArgumentException("Invalid JSON value");
            return Double.parseDouble(s.substring(start, i[0]));
        }

        private static String readString(String s, int[] i) {
            expect(s, i, '"');
            StringBuilder sb = new StringBuilder();
            while (i[0] < s.length()) {
                char c = s.charAt(i[0]++);
                if (c == '"') return sb.toString();
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                if (i[0] >= s.length()) break;
                char e = s.charAt(i[0]++);
                switch (e) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i[0] + 4 > s.length()) throw new IllegalArgumentException("Invalid \\u escape");
                        sb.append((char) Integer.parseInt(s.substring(i[0], i[0] + 4), 16));
                        i[0] += 4;
                    }
                    default -> throw new IllegalArgumentException("Invalid escape in JSON string");
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }
    }
}
