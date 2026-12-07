# frozen_string_literal: true

# Warden Ruby SDK: a single file using only the standard library (Ruby 3.0+).
#
#   require_relative "warden_auth"
#   app = WardenAuth::Client.new(app_id: "YOUR_APP_ID", public_key: "YOUR_PUBLIC_KEY",
#                                version: "1.0", api_url: "https://wardenauth.dev/api/v1")
#   app.init
#   user = app.license(key)
#
# Every response is verified against your application's Ed25519 public key, and the nonce
# and timestamp are checked, so a fake or tampered auth server is rejected.
# (Named WardenAuth so it doesn't clash with the unrelated `warden` Rack gem.)

require "digest"
require "etc"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "socket"
require "uri"

module WardenAuth
  VERSION = "1.2.0"
  MAX_CLOCK_SKEW = 300 # seconds
  # DER prefix that wraps a raw 32-byte Ed25519 key into an X.509 SubjectPublicKeyInfo.
  ED25519_SPKI_PREFIX = ["302a300506032b6570032100"].pack("H*")

  class Error < StandardError
    # The server's reply when it rejected the request.
    attr_reader :response

    def initialize(message, response = {})
      super(message)
      @response = response
    end
  end

  Subscription = Struct.new(:name, :level, :expiry, :time_left, keyword_init: true)
  User = Struct.new(:username, :ip, :hwid, :create_date, :last_login, :subscriptions, keyword_init: true)
  AppInfo = Struct.new(:num_users, :num_online_users, :num_keys, :version, keyword_init: true)
  ChatMessage = Struct.new(:author, :message, :timestamp, keyword_init: true)

  class Client
    # Hashed machine id sent with auth calls. May be overridden before #init.
    attr_accessor :hwid
    # Extra HTTP headers sent with every request.
    attr_reader :headers
    attr_reader :session_id, :user, :app_info

    def initialize(app_id:, public_key:, version: "1.0", api_url: "https://wardenauth.dev/api/v1")
      raise Error, "Invalid public key. Copy it from the Warden dashboard." unless public_key.is_a?(String) && public_key.match?(/\A\h{64}\z/)

      @app_id = app_id
      @version = version
      @uri = URI(api_url.sub(%r{/+\z}, ""))
      @public_key = OpenSSL::PKey.read(ED25519_SPKI_PREFIX + [public_key].pack("H*"))
      @hwid = WardenAuth.hardware_id
      @headers = {}
      @session_id = nil
      @user = nil
      @app_info = AppInfo.new(num_users: 0, num_online_users: 0, num_keys: 0, version: nil)
    end

    # Starts a session. Must be called before anything else.
    def init(hash: WardenAuth.file_hash)
      data = request("init", ver: @version, hash: hash, hwid: @hwid)
      @session_id = data["sessionid"]
      @app_info = to_app_info(data["appinfo"])
      nil
    end

    def login(username, password)
      set_user(request("login", username: username, pass: password, hwid: @hwid))
    end

    # Creates an account by redeeming a license key.
    def register(username, password, key, email: nil)
      set_user(request("register", username: username, pass: password, key: key, email: email, hwid: @hwid))
    end

    # Logs in with just a license key.
    def license(key)
      set_user(request("license", key: key, hwid: @hwid))
    end

    def upgrade(username, key)
      request("upgrade", username: username, key: key, hwid: @hwid)
      nil
    end

    # Whether the session is still authenticated.
    def check
      request("check")
      true
    rescue Error
      false
    end

    # Whether this machine's IP or HWID is blacklisted.
    def check_blacklist
      request("checkblacklist", hwid: @hwid)
      true
    rescue Error
      false
    end

    # Fetches a global variable.
    def var(name)
      request("var", varid: name)["value"]
    end

    def get_var(name)
      request("getvar", var: name)["response"]
    end

    def set_var(name, value)
      request("setvar", var: name, data: value)
      nil
    end

    # A file's details without downloading it: name, size, sha256, version, and release and
    # notes (the dashboard release label and notes, or nil).
    def file_info(file_id)
      data = request("file", fileid: file_id, meta: "1")
      data.slice("name", "size", "sha256", "version", "release", "notes")
    end

    # Downloads a file into memory.
    def file(file_id)
      data = request("file", fileid: file_id)
      return data["contents"].unpack1("m") if data["contents"]

      Net::HTTP.get(URI(data["url"]))
    end

    def webhook(web_id, params: "", body: nil, content_type: "application/json")
      request("webhook", webid: web_id, params: params, body: body, conttype: content_type)["response"]
    end

    def log(message)
      request("log", message: message, pcuser: Etc.getlogin.to_s)
      nil
    end

    def ban(reason = "")
      request("ban", reason: reason)
      nil
    end

    # Report tampering your program detected. kind is "debugger", "tool", "hook" or "modified";
    # detail names what was found (e.g. "x64dbg.exe"). Returns { action:, message: }: follow the
    # action, "continue", "refuse" (stop, and show message) or "banned", per the app's tamper setting.
    def tamper(kind, detail = "")
      data = request("tamper", kind: kind, detail: detail, hwid: @hwid)
      action = data["action"].to_s
      { action: action.empty? ? "continue" : action, message: data["message"].to_s }
    end

    def fetch_online
      (request("fetchonline")["users"] || []).map { |u| u["credential"] }
    end

    def fetch_stats
      @app_info = to_app_info(request("fetchstats")["appinfo"])
    end

    def chat_get(channel)
      (request("chatget", channel: channel)["messages"] || []).map do |m|
        ChatMessage.new(author: m["author"], message: m["message"], timestamp: m["timestamp"].to_i)
      end
    end

    def chat_send(channel, message)
      request("chatsend", channel: channel, message: message)
      nil
    end

    def logout
      request("logout")
      @session_id = nil
      @user = nil
    end

    private

    def request(type, params = {})
      nonce = SecureRandom.hex(16)
      payload = { type: type, app_id: @app_id, nonce: nonce }
      payload[:sessionid] = @session_id if @session_id && type != "init"
      params.each { |k, v| payload[k] = v unless v.nil? }

      res = begin
        Net::HTTP.start(@uri.host, @uri.port, use_ssl: @uri.scheme == "https", open_timeout: 15, read_timeout: 15) do |http|
          req = Net::HTTP::Post.new(@uri.request_uri, "content-type" => "application/json")
          @headers.each { |k, v| req[k] = v }
          req.body = JSON.generate(payload)
          http.request(req)
        end
      rescue StandardError => e
        raise Error, "Could not reach the Warden server: #{e.message}"
      end

      raw = res.body.to_s.dup.force_encoding(Encoding::UTF_8)
      signature = res["x-warden-signature"]
      timestamp = res["x-warden-timestamp"]
      unless signature && timestamp
        message = (JSON.parse(raw)["message"] rescue nil) # rubocop:disable Style/RescueModifier
        raise Error, message.is_a?(String) ? message : "Unexpected response (HTTP #{res.code})"
      end

      valid = signature.match?(/\A\h{128}\z/) &&
              (@public_key.verify(nil, [signature].pack("H*"), "#{timestamp}.#{raw}".b) rescue false) # rubocop:disable Style/RescueModifier
      raise Error, "Response signature is invalid. The server may be spoofed." unless valid
      raise Error, "Response timestamp is outside the allowed window. Check your system clock." if (Time.now.to_i - timestamp.to_i).abs > MAX_CLOCK_SKEW

      data = JSON.parse(raw) rescue nil # rubocop:disable Style/RescueModifier
      raise Error, "Malformed response." unless data.is_a?(Hash)
      raise Error, "Response nonce mismatch (possible replay)." unless data["nonce"] == nonce
      raise Error.new(data["message"].is_a?(String) ? data["message"] : "Request failed", data) unless data["success"] == true

      data
    end

    def set_user(data)
      info = data["info"] || {}
      subs = (info["subscriptions"] || []).map do |s|
        Subscription.new(name: s["subscription"], level: s["level"].to_i, expiry: s["expiry"].to_i, time_left: s["timeleft"].to_i)
      end
      @user = User.new(username: info["username"], ip: info["ip"], hwid: info["hwid"], create_date: info["createdate"].to_i,
                       last_login: info["lastlogin"]&.to_i, subscriptions: subs)
    end

    def to_app_info(d)
      d ||= {}
      AppInfo.new(num_users: d["numUsers"].to_i, num_online_users: d["numOnlineUsers"].to_i, num_keys: d["numKeys"].to_i, version: d["version"])
    end
  end

  # SHA-256 of the entry script, for the dashboard's hash check.
  def self.file_hash
    File.file?($PROGRAM_NAME) ? Digest::SHA256.file($PROGRAM_NAME).hexdigest : ""
  rescue StandardError
    ""
  end

  # A hashed, stable identifier for this machine.
  def self.hardware_id
    raw = ""
    begin
      if Gem.win_platform?
        out = `reg query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid 2>NUL`
        raw = out[/MachineGuid\s+REG_SZ\s+(\S+)/, 1].to_s
      elsif RUBY_PLATFORM.include?("darwin")
        raw = `ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null`[/"IOPlatformUUID" = "([^"]+)"/, 1].to_s
      else
        path = ["/etc/machine-id", "/var/lib/dbus/machine-id"].find { |f| File.readable?(f) }
        raw = File.read(path).strip if path
      end
    rescue StandardError
      raw = ""
    end
    raw = Socket.gethostname if raw.empty?
    Digest::SHA256.hexdigest("warden:#{raw}")
  end
end
