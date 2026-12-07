import warden.Warden;

public class Smoke {
    static void step(int n, boolean ok, String what) {
        if (ok) return;
        System.out.println("step " + n + " failed: " + what);
        System.exit(1);
    }

    public static void main(String[] args) throws Exception {
        String appId = System.getenv("WARDEN_APP_ID");
        String publicKey = System.getenv("WARDEN_PUBLIC_KEY");
        String apiUrl = System.getenv("WARDEN_API_URL");
        String key = System.getenv("WARDEN_KEY");

        try {
            new Warden(appId, "11".repeat(32), "1.0", apiUrl).init();
            step(1, false, "wrong public key accepted");
        } catch (Warden.WardenException e) {
            step(1, e.getMessage().toLowerCase().contains("signature"), e.getMessage());
        }

        Warden app = new Warden(appId, publicKey, "1.0", apiUrl);
        app.hwid = "smoke-hwid-machine-a";
        app.init();
        step(2, app.getSessionId() != null, "no session");
        step(3, key.equals(app.license(key).username()), "username");
        step(4, "hello world".equals(app.var("motd")), "motd");
        app.setVar("smoke", "42");
        step(5, "42".equals(app.getVar("smoke")), "getvar");
        step(6, app.check(), "check");

        step(9, java.util.HexFormat.of().formatHex(app.file(System.getenv("WARDEN_FILE_ID"))).equals(System.getenv("WARDEN_FILE_HEX")), "file contents");
        step(10, app.webhook("site", "nuget/index.json", null, "application/json").contains("PackageBaseAddress"), "webhook");
        String tag = System.getenv("WARDEN_CHAT_TAG");
        app.chatSend("general", tag);
        step(11, app.chatGet("general").stream().anyMatch(m -> tag.equals(m.message())), "chat");
        app.log("smoke log " + tag);
        step(12, true, "log");
        step(13, app.fetchOnline().contains(key), "fetchOnline");
        step(14, app.fetchStats().numKeys() >= 1, "fetchStats");
        step(15, !app.checkBlacklist(), "checkBlacklist");
        step(16, app.tamper("hook", "smoke").action().equals("continue"), "tamper");

        Warden other = new Warden(appId, publicKey, "1.0", apiUrl);
        other.hwid = "smoke-hwid-machine-b";
        other.init();
        try {
            other.license(key);
            step(7, false, "second machine accepted");
        } catch (Warden.WardenException e) {
            step(7, e.getMessage().contains("another machine") || e.getMessage().toLowerCase().contains("mismatch"), e.getMessage());
        }

        app.logout();
        step(8, app.getSessionId() == null, "logout");
        System.out.println("SMOKE OK");
    }
}
