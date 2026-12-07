// Warden Java example (Java 17+).
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run (Java 22+):   java Main.java
//    Run (Java 17+):   javac -d out Main.java warden/Warden.java && java -cp out Main

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import warden.Warden;

public class Main {
    // ---- Application credentials (replace with the values from your dashboard) ----
    static final String APP_ID = "YOUR_APP_ID";
    static final String PUBLIC_KEY = "YOUR_PUBLIC_KEY";
    static final String VERSION = "1.0";
    static final String API_URL = "https://wardenauth.dev/api/v1";
    // -------------------------------------------------------------------------------

    static final BufferedReader in = new BufferedReader(new InputStreamReader(System.in));

    static String ask(String prompt) throws IOException {
        System.out.print(prompt);
        System.out.flush();
        String line = in.readLine();
        return line == null ? "" : line.trim();
    }

    static String fmt(Long ts) {
        if (ts == null || ts <= 0) return "never";
        return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(ts));
    }

    public static void main(String[] args) throws IOException {
        try {
            Warden app = new Warden(APP_ID, PUBLIC_KEY, VERSION, API_URL);

            System.out.println("Connecting...");
            app.init();
            System.out.println("Connected.\n");

            System.out.println("[1] Login");
            System.out.println("[2] Register");
            System.out.println("[3] Upgrade (add a key to an account)");
            System.out.println("[4] License key only");
            switch (ask("\nChoose an option: ")) {
                case "1" -> app.login(ask("Username: "), ask("Password: "));
                case "2" -> app.register(ask("Username: "), ask("Password: "), ask("License key: "));
                case "3" -> {
                    app.upgrade(ask("Username: "), ask("License key: "));
                    System.out.println("Upgraded. Log in to use the new subscription.");
                    return;
                }
                case "4" -> app.license(ask("License key: "));
                default -> {
                    System.out.println("Unknown option.");
                    return;
                }
            }

            Warden.User user = app.getUser();
            System.out.println("\nLogged in as " + user.username());
            System.out.println("  IP address:   " + user.ip());
            System.out.println("  Created:      " + fmt(user.createDate()));
            System.out.println("  Last login:   " + fmt(user.lastLogin()));
            System.out.println("  Subscriptions:");
            for (Warden.Subscription sub : user.subscriptions()) {
                System.out.println("    - " + sub.name() + " (level " + sub.level() + "), expires " + fmt(sub.expiry()));
            }

            // Your application code goes here. For example, read a server-side variable:
            //   String motd = app.var("motd");

            System.out.println("\nSession valid: " + app.check());
        } catch (Warden.WardenException e) {
            System.out.println("\nError: " + e.getMessage());
        }

        System.out.println("\nPress Enter to exit...");
        in.readLine();
    }
}
