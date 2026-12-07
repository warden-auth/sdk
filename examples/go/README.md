# Warden Go example

1. Open `main.go` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `go run .` (Go 1.21+).

There are no dependencies. `warden/warden.go` uses only the Go standard library (`crypto/ed25519`, `net/http`, `encoding/json`). To use Warden in your own module, copy `warden/warden.go` into a `warden` folder and import `"<your module>/warden"`.
