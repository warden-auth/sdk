# Warden Lua example

1. Open `main.lua` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it with `lua main.lua` (Lua 5.3 or 5.4).

There are no rocks to install. `warden.lua` carries its own SHA-2, Ed25519 verifier and JSON parser. For HTTP it uses LuaSocket (plus LuaSec for `https://`) when installed, otherwise the `curl` command, which ships with Windows 10+, macOS and most Linux distributions.

To use Warden in your own project, copy `warden.lua` in and `local warden = require("warden")`. In a host with its own HTTP API (a game engine, a mod framework), pass it in:

```lua
local app = warden.new{
  app_id = "...", public_key = "...", api_url = "...",
  -- must return status, headers (table), body
  http = function(url, body, headers) return my_post(url, body, headers) end,
}
```
