-- Warden Lua example.
-- 1. Fill in the block below from the Warden dashboard
--    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
-- 2. Run:  lua main.lua

package.path = (arg[0]:match("^(.*)[/\\]") or ".") .. "/?.lua;" .. package.path
local warden = require("warden")

-- ---- Application credentials (replace with the values from your dashboard) ----
local APP_ID = "YOUR_APP_ID"
local PUBLIC_KEY = "YOUR_PUBLIC_KEY"
local VERSION = "1.0"
local API_URL = "https://wardenauth.dev/api/v1"
-- -------------------------------------------------------------------------------

local function ask(prompt)
  io.write(prompt)
  io.flush()
  return ((io.read("l") or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function fmt(ts)
  if not ts or ts <= 0 then return "never" end
  return os.date("%Y-%m-%d %H:%M", ts)
end

local ok, err = pcall(function()
  local app = warden.new{ app_id = APP_ID, public_key = PUBLIC_KEY, version = VERSION, api_url = API_URL }

  print("Connecting...")
  app:init()
  print("Connected.\n")

  print("[1] Login")
  print("[2] Register")
  print("[3] Upgrade (add a key to an account)")
  print("[4] License key only")
  local choice = ask("\nChoose an option: ")
  local user
  if choice == "1" then
    user = app:login(ask("Username: "), ask("Password: "))
  elseif choice == "2" then
    user = app:register(ask("Username: "), ask("Password: "), ask("License key: "))
  elseif choice == "3" then
    app:upgrade(ask("Username: "), ask("License key: "))
    print("Upgraded. Log in to use the new subscription.")
    return
  elseif choice == "4" then
    user = app:license(ask("License key: "))
  else
    print("Unknown option.")
    return
  end

  print("\nLogged in as " .. user.username)
  print("  IP address:   " .. tostring(user.ip))
  print("  Created:      " .. fmt(user.create_date))
  print("  Last login:   " .. fmt(user.last_login))
  print("  Subscriptions:")
  for _, sub in ipairs(user.subscriptions) do
    print(string.format("    - %s (level %d), expires %s", sub.name, sub.level, fmt(sub.expiry)))
  end

  -- Your application code goes here. For example, read a server-side variable:
  --   local motd = app:var("motd")

  print("\nSession valid: " .. tostring(app:check()))
end)
if not ok then print("\nError: " .. tostring(err)) end

ask("\nPress Enter to exit...")
