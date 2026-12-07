local here = (arg[0]:match("^(.*)[/\\]") or ".")
package.path = here .. "/../../../sdk/lua/?.lua;" .. package.path
local warden = require("warden")

local function step(n, ok, what)
  if ok then return end
  print("step " .. n .. " failed: " .. tostring(what))
  os.exit(1)
end

local cfg = { app_id = os.getenv("WARDEN_APP_ID"), version = "1.0", api_url = os.getenv("WARDEN_API_URL") }
local key = os.getenv("WARDEN_KEY")
local function client(public_key)
  local opts = { public_key = public_key }
  for k, v in pairs(cfg) do opts[k] = v end
  return warden.new(opts)
end

local ok, err = pcall(function() client(string.rep("11", 32)):init() end)
step(1, not ok and tostring(err):lower():find("signature"), ok and "wrong public key accepted" or err)

local app = client(os.getenv("WARDEN_PUBLIC_KEY"))
app.hwid = "smoke-hwid-machine-a"
app:init()
step(2, app.session_id, "no session")
step(3, app:license(key).username == key, "username")
step(4, app:var("motd") == "hello world", "motd")
app:set_var("smoke", "42")
step(5, app:get_var("smoke") == "42", "getvar")
step(6, app:check(), "check")

local data = app:file(os.getenv("WARDEN_FILE_ID")) or ""
step(9, (data:gsub(".", function(c) return string.format("%02x", c:byte()) end)) == os.getenv("WARDEN_FILE_HEX"), "file contents")
step(10, (app:webhook("site", "nuget/index.json") or ""):find("PackageBaseAddress", 1, true), "webhook")
local tag = os.getenv("WARDEN_CHAT_TAG")
app:chat_send("general", tag)
local seen = false
for _, m in ipairs(app:chat_get("general")) do seen = seen or m.message == tag end
step(11, seen, "chat")
app:log("smoke log " .. tag)
step(12, true, "log")
local listed = false
for _, name in ipairs(app:fetch_online()) do listed = listed or name == key end
step(13, listed, "fetch_online")
step(14, app:fetch_stats().num_keys >= 1, "fetch_stats")
step(15, app:check_blacklist() == false, "check_blacklist")
step(16, app:tamper("hook", "smoke").action == "continue", "tamper")

local other = client(os.getenv("WARDEN_PUBLIC_KEY"))
other.hwid = "smoke-hwid-machine-b"
other:init()
ok, err = pcall(function() other:license(key) end)
step(7, not ok and (tostring(err):find("another machine") or tostring(err):lower():find("mismatch")), ok and "second machine accepted" or err)

app:logout()
step(8, app.session_id == nil, "logout")
print("SMOKE OK")
