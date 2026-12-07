# Warden Ruby example

1. Open `main.rb` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `ruby main.rb` (Ruby 3.0+).

There are no gems to install. `warden_auth.rb` uses only the standard library (`net/http`, `json`, and `openssl` for the Ed25519 signature checks). To use Warden in your own project, copy `warden_auth.rb` in and `require_relative "warden_auth"`. The module is called `WardenAuth` so it doesn't clash with the unrelated `warden` Rack gem.
