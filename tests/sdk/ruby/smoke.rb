# frozen_string_literal: true

require_relative "../../../sdk/ruby/warden_auth"

def step(n, ok, what)
  return if ok

  puts "step #{n} failed: #{what}"
  exit 1
end

cfg = { app_id: ENV.fetch("WARDEN_APP_ID"), version: "1.0", api_url: ENV.fetch("WARDEN_API_URL") }
key = ENV.fetch("WARDEN_KEY")

begin
  WardenAuth::Client.new(public_key: "11" * 32, **cfg).init
  step(1, false, "wrong public key accepted")
rescue WardenAuth::Error => e
  step(1, e.message.downcase.include?("signature"), e.message)
end

app = WardenAuth::Client.new(public_key: ENV.fetch("WARDEN_PUBLIC_KEY"), **cfg)
app.hwid = "smoke-hwid-machine-a"
app.init
step(2, app.session_id, "no session")
step(3, app.license(key).username == key, "username")
step(4, app.var("motd") == "hello world", "motd")
app.set_var("smoke", "42")
step(5, app.get_var("smoke") == "42", "getvar")
step(6, app.check, "check")

step(9, app.file(ENV.fetch("WARDEN_FILE_ID")).unpack1("H*") == ENV.fetch("WARDEN_FILE_HEX"), "file contents")
step(10, app.webhook("site", params: "nuget/index.json").include?("PackageBaseAddress"), "webhook")
tag = ENV.fetch("WARDEN_CHAT_TAG")
app.chat_send("general", tag)
step(11, app.chat_get("general").any? { |m| m.message == tag }, "chat")
app.log("smoke log #{tag}")
step(12, true, "log")
step(13, app.fetch_online.include?(key), "fetch_online")
step(14, app.fetch_stats.num_keys >= 1, "fetch_stats")
step(15, app.check_blacklist == false, "check_blacklist")
step(16, app.tamper("hook", "smoke")[:action] == "continue", "tamper")

other = WardenAuth::Client.new(public_key: ENV.fetch("WARDEN_PUBLIC_KEY"), **cfg)
other.hwid = "smoke-hwid-machine-b"
other.init
begin
  other.license(key)
  step(7, false, "second machine accepted")
rescue WardenAuth::Error => e
  step(7, e.message.include?("another machine") || e.message.downcase.include?("mismatch"), e.message)
end

app.logout
step(8, app.session_id.nil?, "logout")
puts "SMOKE OK"
