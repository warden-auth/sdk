import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import warden.Warden;

// sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
public class Conformance {
    public static void main(String[] args) throws Exception {
        String url = System.getenv("WARDEN_CONF_URL");
        String publicKey = System.getenv("WARDEN_CONF_PUBLIC_KEY");
        List<String> failures = new ArrayList<>();

        for (String line : Files.readAllLines(Path.of(System.getenv("WARDEN_CONF_CASES")))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] parts = line.trim().split("\\s+");
            String name = parts[0], expect = parts[1];

            Warden app = new Warden(name, publicKey, "1.0", url);
            app.hwid = "conformance-hwid";
            boolean ok = true;
            String message = "";
            try {
                app.init();
            } catch (Warden.WardenException e) {
                ok = false;
                message = e.getMessage();
            } catch (RuntimeException e) {
                ok = false;
                message = String.valueOf(e.getMessage());
                failures.add(name + ": threw " + e.getClass().getSimpleName() + " instead of WardenException: " + message);
            }

            if (expect.equals("ok")) {
                if (!ok || !"conformance-session".equals(app.getSessionId())) failures.add(name + ": expected success, got \"" + message + "\"");
            } else if (ok) {
                failures.add(name + ": accepted, expected rejection (" + expect + ")");
            } else if (!expect.equals("error") && !message.toLowerCase().contains(expect.toLowerCase())) {
                failures.add(name + ": message \"" + message + "\" should mention \"" + expect + "\"");
            } else if (app.getSessionId() != null) {
                failures.add(name + ": rejected response still set a session");
            }
        }

        System.out.println(failures.isEmpty() ? "CONFORMANCE OK" : String.join("\n", failures));
        System.exit(failures.isEmpty() ? 0 : 1);
    }
}
