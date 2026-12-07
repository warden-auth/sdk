# frozen_string_literal: true

# sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
require_relative "../../../sdk/ruby/warden_auth"

failures = []
File.readlines(ENV.fetch("WARDEN_CONF_CASES"), chomp: true).each do |line|
  next if line.strip.empty? || line.start_with?("#")

  name, expect = line.split
  app = WardenAuth::Client.new(app_id: name, public_key: ENV.fetch("WARDEN_CONF_PUBLIC_KEY"), version: "1.0", api_url: ENV.fetch("WARDEN_CONF_URL"))
  app.hwid = "conformance-hwid"
  ok = true
  message = ""
  begin
    app.init
  rescue WardenAuth::Error => e
    ok = false
    message = e.message
  rescue StandardError => e
    ok = false
    message = e.message
    failures << "#{name}: raised #{e.class} instead of WardenAuth::Error: #{message}"
  end

  if expect == "ok"
    failures << "#{name}: expected success, got #{message.inspect}" if !ok || app.session_id != "conformance-session"
  elsif ok
    failures << "#{name}: accepted, expected rejection (#{expect})"
  elsif expect != "error" && !message.downcase.include?(expect.downcase)
    failures << "#{name}: message #{message.inspect} should mention #{expect.inspect}"
  elsif app.session_id
    failures << "#{name}: rejected response still set a session"
  end
end

puts(failures.empty? ? "CONFORMANCE OK" : failures.join("\n"))
exit(failures.empty? ? 0 : 1)
