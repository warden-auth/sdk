-- sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
local here = (arg[0]:match("^(.*)[/\\]") or ".")
package.path = here .. "/../../../sdk/lua/?.lua;" .. package.path
local warden = require("warden")

local failures = {}
for line in io.lines(os.getenv("WARDEN_CONF_CASES")) do
  line = line:gsub("%s+$", "")
  if line ~= "" and line:sub(1, 1) ~= "#" then
    local name, expect = line:match("^(%S+)%s+(%S+)")
    local app = warden.new{ app_id = name, public_key = os.getenv("WARDEN_CONF_PUBLIC_KEY"), version = "1.0", api_url = os.getenv("WARDEN_CONF_URL") }
    app.hwid = "conformance-hwid"
    local ok, err = pcall(function() app:init() end)
    local message = ok and "" or tostring(err)
    if not ok and getmetatable(err) ~= warden.Error then
      failures[#failures + 1] = name .. ": raised a plain error instead of warden.Error: " .. message
    end
    if expect == "ok" then
      if not ok or app.session_id ~= "conformance-session" then failures[#failures + 1] = name .. ": expected success, got " .. message end
    elseif ok then
      failures[#failures + 1] = name .. ": accepted, expected rejection (" .. expect .. ")"
    elseif expect ~= "error" and not message:lower():find(expect:lower(), 1, true) then
      failures[#failures + 1] = name .. ": message '" .. message .. "' should mention '" .. expect .. "'"
    elseif app.session_id then
      failures[#failures + 1] = name .. ": rejected response still set a session"
    end
  end
end

print(#failures > 0 and table.concat(failures, "\n") or "CONFORMANCE OK")
os.exit(#failures > 0 and 1 or 0)
