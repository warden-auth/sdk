# frozen_string_literal: true

# Warden Ruby example.
# 1. Fill in the block below from the Warden dashboard
#    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
# 2. Run:  ruby main.rb

require_relative "warden_auth"

# ---- Application credentials (replace with the values from your dashboard) ----
APP_ID = "YOUR_APP_ID"
PUBLIC_KEY = "YOUR_PUBLIC_KEY"
VERSION = "1.0"
API_URL = "https://wardenauth.dev/api/v1"
# -------------------------------------------------------------------------------

def ask(prompt)
  print prompt
  $stdout.flush
  ($stdin.gets || "").strip
end

def fmt(ts)
  ts.to_i.positive? ? Time.at(ts).strftime("%Y-%m-%d %H:%M") : "never"
end

begin
  app = WardenAuth::Client.new(app_id: APP_ID, public_key: PUBLIC_KEY, version: VERSION, api_url: API_URL)

  puts "Connecting..."
  app.init
  puts "Connected.\n\n"

  puts "[1] Login"
  puts "[2] Register"
  puts "[3] Upgrade (add a key to an account)"
  puts "[4] License key only"
  user =
    case ask("\nChoose an option: ")
    when "1" then app.login(ask("Username: "), ask("Password: "))
    when "2" then app.register(ask("Username: "), ask("Password: "), ask("License key: "))
    when "3"
      app.upgrade(ask("Username: "), ask("License key: "))
      puts "Upgraded. Log in to use the new subscription."
      nil
    when "4" then app.license(ask("License key: "))
    else
      puts "Unknown option."
      nil
    end

  if user
    puts "\nLogged in as #{user.username}"
    puts "  IP address:   #{user.ip}"
    puts "  Created:      #{fmt(user.create_date)}"
    puts "  Last login:   #{fmt(user.last_login)}"
    puts "  Subscriptions:"
    user.subscriptions.each { |sub| puts "    - #{sub.name} (level #{sub.level}), expires #{fmt(sub.expiry)}" }

    # Your application code goes here. For example, read a server-side variable:
    #   motd = app.var("motd")

    puts "\nSession valid: #{app.check}"
  end
rescue WardenAuth::Error => e
  puts "\nError: #{e.message}"
end

ask("\nPress Enter to exit...")
