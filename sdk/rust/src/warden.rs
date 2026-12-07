//! Warden Rust SDK: a single module file. Put it in your crate as `src/warden.rs`, add
//! `mod warden;` to main.rs, and add its dependencies:
//!
//! ```text
//! cargo add ureq@3 serde_json ed25519-dalek@2 sha2@0.10
//! ```
//!
//! ```ignore
//! let mut app = warden::Warden::new("YOUR_APP_ID", "YOUR_PUBLIC_KEY", "1.0", "https://wardenauth.dev/api/v1")?;
//! app.init()?;
//! let user = app.license(&key)?;
//! ```
//!
//! Every response is verified against your application's Ed25519 public key, and the nonce
//! and timestamp are checked, so a fake or tampered auth server is rejected.

#![allow(dead_code)]

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const SDK_VERSION: &str = "1.3.0";

/// Used when `Warden::new` is given an empty API URL.
pub const DEFAULT_API_URL: &str = "https://wardenauth.dev/api/v1";
const MAX_CLOCK_SKEW: i64 = 300; // seconds

/// Every failure. `response` holds the server's reply when it rejected the request.
#[derive(Debug, Clone)]
pub struct WardenError {
    pub message: String,
    pub response: Option<Value>,
}

impl fmt::Display for WardenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WardenError {}

fn fail<T>(message: impl Into<String>) -> Result<T, WardenError> {
    Err(WardenError { message: message.into(), response: None })
}

pub type Result<T, E = WardenError> = std::result::Result<T, E>;

#[derive(Debug, Clone, Default)]
pub struct Subscription {
    pub name: String,
    pub level: i64,
    pub expiry: i64,
    pub time_left: i64,
}

#[derive(Debug, Clone, Default)]
pub struct User {
    pub username: String,
    pub ip: String,
    pub hwid: String,
    pub create_date: i64,
    /// 0 if never.
    pub last_login: i64,
    pub subscriptions: Vec<Subscription>,
}

#[derive(Debug, Clone, Default)]
pub struct AppInfo {
    pub num_users: i64,
    pub num_online_users: i64,
    pub num_keys: i64,
    pub version: String,
}

/// A file's details. `release` and `notes` are the dashboard release label and notes (empty if none).
#[derive(Debug, Clone, Default)]
pub struct FileInfo {
    pub name: String,
    pub size: i64,
    pub sha256: String,
    pub version: String,
    pub release: String,
    pub notes: String,
}

/// What to do after `tamper`: `action` is "continue", "refuse" or "banned".
#[derive(Debug, Clone, Default)]
pub struct TamperResult {
    pub action: String,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ChatMessage {
    pub author: String,
    pub message: String,
    pub timestamp: i64,
}

pub struct Warden {
    app_id: String,
    version: String,
    api_url: String,
    public_key: VerifyingKey,
    agent: ureq::Agent,
    /// Hashed machine id sent with auth calls. Set it before `init` to override.
    pub hwid: String,
    /// Extra HTTP headers sent with every request.
    pub headers: Vec<(String, String)>,
    pub session_id: Option<String>,
    pub user: Option<User>,
    pub app_info: AppInfo,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

/// 16 unpredictable bytes from the OS-seeded std hasher keys, mixed with the clock.
fn nonce() -> String {
    let mut h = Sha256::new();
    for _ in 0..4 {
        let mut s = RandomState::new().build_hasher();
        s.write_u128(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos());
        h.update(s.finish().to_le_bytes());
    }
    h.update(std::process::id().to_le_bytes());
    to_hex(&h.finalize()[..16])
}

fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn n(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64))).unwrap_or(0)
}

fn to_app_info(v: &Value) -> AppInfo {
    AppInfo { num_users: n(v, "numUsers"), num_online_users: n(v, "numOnlineUsers"), num_keys: n(v, "numKeys"), version: s(v, "version") }
}

impl Warden {
    /// `public_key` is the hex Ed25519 key from the dashboard.
    pub fn new(app_id: &str, public_key: &str, version: &str, api_url: &str) -> Result<Self> {
        let key: [u8; 32] = match from_hex(public_key).and_then(|k| k.try_into().ok()) {
            Some(k) => k,
            None => return fail("Invalid public key. Copy it from the Warden dashboard."),
        };
        let Ok(public_key) = VerifyingKey::from_bytes(&key) else {
            return fail("Invalid public key. Copy it from the Warden dashboard.");
        };
        Ok(Self {
            app_id: app_id.to_string(),
            version: version.to_string(),
            api_url: if api_url.is_empty() { DEFAULT_API_URL } else { api_url }.trim_end_matches('/').to_string(),
            public_key,
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(15)))
                .http_status_as_error(false)
                .build()
                .into(),
            hwid: hardware_id(),
            headers: Vec::new(),
            session_id: None,
            user: None,
            app_info: AppInfo::default(),
        })
    }

    // --- transport -------------------------------------------------------------------

    fn request(&self, kind: &str, params: &[(&str, &str)]) -> Result<Value> {
        let nonce = nonce();
        let mut payload = Map::new();
        payload.insert("type".into(), kind.into());
        payload.insert("app_id".into(), self.app_id.clone().into());
        payload.insert("nonce".into(), nonce.clone().into());
        if let (Some(sid), false) = (&self.session_id, kind == "init") {
            payload.insert("sessionid".into(), sid.clone().into());
        }
        for (k, v) in params {
            payload.insert((*k).into(), (*v).into());
        }
        let body = Value::Object(payload).to_string();

        let mut req = self.agent.post(&self.api_url).header("content-type", "application/json");
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        // The agent is built with http_status_as_error(false): error replies are signed too.
        let mut res = match req.send(&body) {
            Ok(r) => r,
            Err(e) => return fail(format!("Could not reach the Warden server: {e}")),
        };
        let status = res.status().as_u16();
        let header = |name: &str| res.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        let (signature, timestamp) = (header("x-warden-signature"), header("x-warden-timestamp"));
        let raw = match res.body_mut().read_to_string() {
            Ok(r) => r,
            Err(e) => return fail(format!("Could not read the response: {e}")),
        };

        let (Some(signature), Some(timestamp)) = (signature, timestamp) else {
            let msg = serde_json::from_str::<Value>(&raw).ok().map(|v| s(&v, "message")).filter(|m| !m.is_empty());
            return fail(msg.unwrap_or_else(|| format!("Unexpected response (HTTP {status})")));
        };

        let valid = from_hex(&signature)
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .map(|b| self.public_key.verify(format!("{timestamp}.{raw}").as_bytes(), &Signature::from_bytes(&b)).is_ok())
            .unwrap_or(false);
        if !valid {
            return fail("Response signature is invalid. The server may be spoofed.");
        }
        let ts: i64 = timestamp.parse().unwrap_or(0);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        if (now - ts).abs() > MAX_CLOCK_SKEW {
            return fail("Response timestamp is outside the allowed window. Check your system clock.");
        }

        let Ok(data) = serde_json::from_str::<Value>(&raw) else {
            return fail("Malformed response.");
        };
        if s(&data, "nonce") != nonce {
            return fail("Response nonce mismatch (possible replay).");
        }
        if data.get("success").and_then(Value::as_bool) != Some(true) {
            let msg = s(&data, "message");
            return Err(WardenError { message: if msg.is_empty() { "Request failed".into() } else { msg }, response: Some(data) });
        }
        Ok(data)
    }

    fn set_user(&mut self, data: &Value) -> User {
        let info = data.get("info").cloned().unwrap_or_default();
        let subscriptions = info
            .get("subscriptions")
            .and_then(Value::as_array)
            .map(|subs| {
                subs.iter()
                    .map(|x| Subscription { name: s(x, "subscription"), level: n(x, "level"), expiry: n(x, "expiry"), time_left: n(x, "timeleft") })
                    .collect()
            })
            .unwrap_or_default();
        let user = User {
            username: s(&info, "username"),
            ip: s(&info, "ip"),
            hwid: s(&info, "hwid"),
            create_date: n(&info, "createdate"),
            last_login: n(&info, "lastlogin"),
            subscriptions,
        };
        self.user = Some(user.clone());
        user
    }

    // --- API ---------------------------------------------------------------------------

    /// Starts a session. Must be called before anything else.
    pub fn init(&mut self) -> Result<()> {
        let (version, hash, hwid) = (self.version.clone(), file_hash(), self.hwid.clone());
        let data = self.request("init", &[("ver", &version), ("hash", &hash), ("hwid", &hwid)])?;
        self.session_id = Some(s(&data, "sessionid"));
        self.app_info = to_app_info(data.get("appinfo").unwrap_or(&Value::Null));
        Ok(())
    }

    pub fn login(&mut self, username: &str, password: &str) -> Result<User> {
        let hwid = self.hwid.clone();
        let data = self.request("login", &[("username", username), ("pass", password), ("hwid", &hwid)])?;
        Ok(self.set_user(&data))
    }

    /// Creates an account by redeeming a license key.
    pub fn register(&mut self, username: &str, password: &str, key: &str, email: Option<&str>) -> Result<User> {
        let hwid = self.hwid.clone();
        let mut params = vec![("username", username), ("pass", password), ("key", key), ("hwid", hwid.as_str())];
        if let Some(email) = email {
            params.push(("email", email));
        }
        let data = self.request("register", &params)?;
        Ok(self.set_user(&data))
    }

    /// Logs in with just a license key.
    pub fn license(&mut self, key: &str) -> Result<User> {
        let hwid = self.hwid.clone();
        let data = self.request("license", &[("key", key), ("hwid", &hwid)])?;
        Ok(self.set_user(&data))
    }

    pub fn upgrade(&self, username: &str, key: &str) -> Result<()> {
        self.request("upgrade", &[("username", username), ("key", key), ("hwid", &self.hwid)]).map(|_| ())
    }

    /// Whether the session is still authenticated.
    pub fn check(&self) -> bool {
        self.request("check", &[]).is_ok()
    }

    /// Whether this machine's IP or HWID is blacklisted.
    pub fn check_blacklist(&self) -> bool {
        self.request("checkblacklist", &[("hwid", &self.hwid)]).is_ok()
    }

    /// Fetches a global variable.
    pub fn var(&self, name: &str) -> Result<String> {
        Ok(s(&self.request("var", &[("varid", name)])?, "value"))
    }

    pub fn get_var(&self, name: &str) -> Result<String> {
        Ok(s(&self.request("getvar", &[("var", name)])?, "response"))
    }

    pub fn set_var(&self, name: &str, value: &str) -> Result<()> {
        self.request("setvar", &[("var", name), ("data", value)]).map(|_| ())
    }

    /// Downloads a file into memory.
    /// A file's details without downloading it.
    pub fn file_info(&self, file_id: &str) -> Result<FileInfo> {
        let d = self.request("file", &[("fileid", file_id), ("meta", "1")])?;
        Ok(FileInfo {
            name: s(&d, "name"),
            size: n(&d, "size"),
            sha256: s(&d, "sha256"),
            version: s(&d, "version"),
            release: s(&d, "release"),
            notes: s(&d, "notes"),
        })
    }

    pub fn file(&self, file_id: &str) -> Result<Vec<u8>> {
        let data = self.request("file", &[("fileid", file_id)])?;
        let contents = s(&data, "contents");
        if !contents.is_empty() {
            return match base64_decode(&contents) {
                Some(b) => Ok(b),
                None => fail("Malformed file contents."),
            };
        }
        // Only files over 10 MB come back as a URL, so lift ureq's default 10 MB body limit.
        match self.agent.get(&s(&data, "url")).call() {
            Ok(mut r) if r.status().is_success() => {
                r.body_mut().with_config().limit(u64::MAX).read_to_vec().or_else(|e| fail(format!("Could not download file: {e}")))
            }
            Ok(r) => fail(format!("Could not download file (HTTP {}).", r.status().as_u16())),
            Err(e) => fail(format!("Could not download file: {e}")),
        }
    }

    pub fn webhook(&self, web_id: &str, params: &str, body: Option<&str>, content_type: &str) -> Result<String> {
        let mut p = vec![("webid", web_id), ("params", params), ("conttype", content_type)];
        if let Some(body) = body {
            p.push(("body", body));
        }
        Ok(s(&self.request("webhook", &p)?, "response"))
    }

    pub fn log(&self, message: &str) -> Result<()> {
        let pc_user = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default();
        self.request("log", &[("message", message), ("pcuser", &pc_user)]).map(|_| ())
    }

    pub fn ban(&self, reason: &str) -> Result<()> {
        self.request("ban", &[("reason", reason)]).map(|_| ())
    }

    /// Report tampering your program detected. `kind` is "debugger", "tool", "hook" or "modified";
    /// `detail` names what was found (e.g. "x64dbg.exe"). Follow the returned `action`: "continue",
    /// "refuse" (stop, and show `message`) or "banned", following the app's tamper setting.
    pub fn tamper(&self, kind: &str, detail: &str) -> Result<TamperResult> {
        let data = self.request("tamper", &[("kind", kind), ("detail", detail), ("hwid", self.hwid.as_str())])?;
        let action = s(&data, "action");
        Ok(TamperResult { action: if action.is_empty() { "continue".to_string() } else { action }, message: s(&data, "message") })
    }

    pub fn fetch_online(&self) -> Result<Vec<String>> {
        let data = self.request("fetchonline", &[])?;
        Ok(data.get("users").and_then(Value::as_array).map(|u| u.iter().map(|x| s(x, "credential")).collect()).unwrap_or_default())
    }

    pub fn fetch_stats(&mut self) -> Result<AppInfo> {
        let data = self.request("fetchstats", &[])?;
        self.app_info = to_app_info(data.get("appinfo").unwrap_or(&Value::Null));
        Ok(self.app_info.clone())
    }

    pub fn chat_get(&self, channel: &str) -> Result<Vec<ChatMessage>> {
        let data = self.request("chatget", &[("channel", channel)])?;
        Ok(data
            .get("messages")
            .and_then(Value::as_array)
            .map(|m| m.iter().map(|x| ChatMessage { author: s(x, "author"), message: s(x, "message"), timestamp: n(x, "timestamp") }).collect())
            .unwrap_or_default())
    }

    pub fn chat_send(&self, channel: &str, message: &str) -> Result<()> {
        self.request("chatsend", &[("channel", channel), ("message", message)]).map(|_| ())
    }

    pub fn logout(&mut self) -> Result<()> {
        self.request("logout", &[])?;
        self.session_id = None;
        self.user = None;
        Ok(())
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in input.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        buf = (buf << 6) | ALPHABET.iter().position(|&a| a == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// SHA-256 of the running executable, for the dashboard's hash check.
pub fn file_hash() -> String {
    std::env::current_exe().and_then(std::fs::read).map(|b| sha256_hex(&b)).unwrap_or_default()
}

/// A hashed, stable identifier for this machine.
pub fn hardware_id() -> String {
    let mut raw = String::new();
    if cfg!(windows) {
        if let Ok(out) = std::process::Command::new("reg").args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().find(|l| l.contains("MachineGuid")) {
                raw = line.split_whitespace().last().unwrap_or_default().to_string();
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Ok(out) = std::process::Command::new("ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().find(|l| l.contains("IOPlatformUUID")) {
                raw = line.split('"').rev().nth(1).unwrap_or_default().to_string();
            }
        }
    } else {
        for f in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(id) = std::fs::read_to_string(f) {
                raw = id.trim().to_string();
                break;
            }
        }
    }
    if raw.is_empty() {
        raw = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "unknown".into());
    }
    sha256_hex(format!("warden:{raw}").as_bytes())
}
