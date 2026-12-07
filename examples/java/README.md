# Warden Java example

1. Open `Main.java` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it:
   - Java 22 or newer: `java Main.java`
   - Java 17 or newer: `javac -d out Main.java warden/Warden.java` then `java -cp out Main`

There are no dependencies. `warden/Warden.java` uses only the JDK (`java.net.http` and the built-in Ed25519 verifier). To use Warden in your own project, copy `warden/Warden.java` into your source tree (package `warden`), or drop it into a Maven/Gradle project under `src/main/java/warden/`.
