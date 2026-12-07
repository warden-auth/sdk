// Warden JavaScript/TypeScript SDK. Zero dependencies; works in Node 20+ and modern browsers.
//
//   import { Warden } from "warden-auth"
//   const app = new Warden({ appId, publicKey, version: "1.0", apiUrl: "https://wardenauth.dev/api/v1" })
//   await app.init()
//   const user = await app.license(key)
//
// Every response is verified against your application's Ed25519 public key, and the nonce
// and timestamp are checked, so a fake or tampered auth server is rejected.

const MAX_CLOCK_SKEW = 300 // seconds
const isNode = typeof process !== "undefined" && !!process.versions?.node

export class WardenError extends Error {
  constructor(message, response = {}) {
    super(message)
    this.name = "WardenError"
    this.response = response
  }
}

// --- helpers --------------------------------------------------------------------

const enc = new TextEncoder()

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 || /[^0-9a-f]/i.test(hex)) throw new WardenError("Invalid hex value.")
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")

function randomHex(n) {
  const b = new Uint8Array(n)
  globalThis.crypto.getRandomValues(b)
  return bytesToHex(b)
}

async function sha256Hex(data) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data)
  return bytesToHex(new Uint8Array(buf))
}

// Loads a Node built-in without bundlers (Vite, webpack) trying to include it in browser builds.
const nodeImport = (name) => import(/* @vite-ignore */ /* webpackIgnore: true */ `node:${name}`)

// --- Ed25519 verification ---------------------------------------------------------
// WebCrypto first (Node 20+, Chrome 137+, Firefox 129+, Safari 17+); a BigInt
// implementation of RFC 8032 §5.1.7 covers everything else.

const P = 2n ** 255n - 19n
const L = 2n ** 252n + 27742317777372353535851937790883648493n
const mod = (a) => ((a % P) + P) % P
function pow(b, e) {
  let r = 1n
  b = mod(b)
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P
    b = (b * b) % P
    e >>= 1n
  }
  return r
}
const inv = (a) => pow(a, P - 2n)
const D = mod(-121665n * inv(121666n))
const SQRT_M1 = pow(2n, (P - 1n) / 4n)

function add([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = mod((y1 - x1) * (y2 - x2))
  const b = mod((y1 + x1) * (y2 + x2))
  const c = mod(2n * t1 * t2 * D)
  const d = mod(2n * z1 * z2)
  const e = b - a, f = d - c, g = d + c, h = b + a
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)]
}

function mul(s, p) {
  let r = [0n, 1n, 1n, 0n]
  while (s > 0n) {
    if (s & 1n) r = add(r, p)
    p = add(p, p)
    s >>= 1n
  }
  return r
}

const leToBig = (b) => b.reduceRight((acc, x) => (acc << 8n) | BigInt(x), 0n)

function decode(bytes) {
  if (bytes.length !== 32) return null
  let y = leToBig(bytes)
  const sign = Number(y >> 255n)
  y &= (1n << 255n) - 1n
  if (y >= P) return null
  const x2 = mod((y * y - 1n) * inv(D * y * y + 1n))
  let x
  if (x2 === 0n) {
    if (sign) return null
    x = 0n
  } else {
    x = pow(x2, (P + 3n) / 8n)
    if (mod(x * x - x2) !== 0n) x = mod(x * SQRT_M1)
    if (mod(x * x - x2) !== 0n) return null
    if (Number(x & 1n) !== sign) x = P - x
  }
  return [x, y, 1n, mod(x * y)]
}

let BASE
async function verifyFallback(publicKey, signature, message) {
  if (signature.length !== 64) return false
  BASE ??= decode(leBytes(mod(4n * inv(5n)))) // the Ed25519 base point: y = 4/5
  const A = decode(publicKey)
  const R = decode(signature.slice(0, 32))
  const s = leToBig(signature.slice(32))
  if (!A || !R || s >= L) return false
  const hBuf = await sha512(concat(signature.slice(0, 32), publicKey, message))
  const h = leToBig(hBuf) % L
  const left = mul(s, BASE)
  const right = add(R, mul(h, A))
  return mod(left[0] * right[2] - right[0] * left[2]) === 0n && mod(left[1] * right[2] - right[1] * left[2]) === 0n
}

function leBytes(n) {
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn)
    n >>= 8n
  }
  return out
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

async function sha512(data) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-512", data))
}

async function makeVerifier(publicKey) {
  try {
    const key = await globalThis.crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"])
    return (sig, msg) => globalThis.crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg)
  } catch {
    return (sig, msg) => verifyFallback(publicKey, sig, msg)
  }
}

// Exposed for testing the fallback path directly.
export const _ed25519VerifyFallback = verifyFallback

// --- hardware id ----------------------------------------------------------------------

export async function getHwid() {
  let raw = ""
  if (isNode) {
    try {
      const { execFileSync } = await nodeImport("child_process")
      const fs = await nodeImport("fs")
      if (process.platform === "win32") {
        const out = execFileSync("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"], { encoding: "utf8" })
        raw = out.match(/MachineGuid\s+REG_SZ\s+(\S+)/)?.[1] ?? ""
      } else if (process.platform === "darwin") {
        const out = execFileSync("ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], { encoding: "utf8" })
        raw = out.match(/"IOPlatformUUID" = "([^"]+)"/)?.[1] ?? ""
      } else {
        for (const p of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
          if (fs.existsSync(p)) {
            raw = fs.readFileSync(p, "utf8").trim()
            break
          }
        }
      }
      if (!raw) raw = (await nodeImport("os")).hostname()
    } catch {
      raw = ""
    }
  } else {
    // Browsers expose no machine id: use a random id remembered in localStorage.
    try {
      raw = localStorage.getItem("warden_device_id") ?? ""
      if (!raw) {
        raw = randomHex(16)
        localStorage.setItem("warden_device_id", raw)
      }
    } catch {
      raw = randomHex(16)
    }
  }
  return sha256Hex(`warden:${raw}`)
}

async function fileHash() {
  if (!isNode || !process.argv[1]) return ""
  try {
    const fs = await nodeImport("fs")
    return await sha256Hex(fs.readFileSync(process.argv[1]))
  } catch {
    return ""
  }
}

// --- client -------------------------------------------------------------------------

function toUser(info) {
  return {
    username: info.username,
    ip: info.ip ?? null,
    hwid: info.hwid ?? null,
    createdate: info.createdate ?? 0,
    lastlogin: info.lastlogin ?? null,
    subscriptions: (info.subscriptions ?? []).map((s) => ({
      name: s.subscription,
      level: s.level,
      expiry: s.expiry,
      timeleft: s.timeleft,
    })),
  }
}

export class Warden {
  /**
   * @param {{ appId: string, publicKey: string, version?: string, apiUrl?: string, timeoutMs?: number }} options
   */
  constructor({ appId, publicKey, version = "1.0", apiUrl = "https://wardenauth.dev/api/v1", timeoutMs = 15000 }) {
    this.appId = appId
    this.version = version
    this.apiUrl = apiUrl.replace(/\/+$/, "")
    this.timeoutMs = timeoutMs
    this._publicKey = hexToBytes(publicKey)
    if (this._publicKey.length !== 32) throw new WardenError("Invalid public key. Copy it from the Warden dashboard.")
    this._verify = null
    /** Extra HTTP headers sent with every request. */
    this.headers = {}
    this.sessionId = null
    this.user = null
    this.appInfo = {}
    /** Hashed machine id. Resolved during init(); you may set it yourself before init(). */
    this.hwid = null
  }

  async _request(type, params = {}) {
    this._verify ??= await makeVerifier(this._publicKey)
    const nonce = randomHex(16)
    const payload = { type, app_id: this.appId, nonce }
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) payload[k] = String(v)
    if (this.sessionId && type !== "init") payload.sessionid = this.sessionId

    let res
    try {
      res = await fetch(this.apiUrl, {
        method: "POST",
        headers: { "content-type": "application/json", ...this.headers },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeoutMs),
      })
    } catch (e) {
      throw new WardenError(`Could not reach the Warden server: ${e?.message ?? e}`)
    }
    // Raw bytes: the signature covers exactly what was sent (res.text() would drop a BOM and
    // replace invalid UTF-8, so a re-encoded copy isn't guaranteed to match).
    const raw = new Uint8Array(await res.arrayBuffer())
    const body = new TextDecoder().decode(raw)
    const signature = res.headers.get("x-warden-signature")
    const timestamp = res.headers.get("x-warden-timestamp")
    if (!signature || !timestamp) {
      let message
      try {
        message = JSON.parse(body)?.message
      } catch {}
      throw new WardenError(typeof message === "string" ? message : `Unexpected response (HTTP ${res.status})`)
    }

    let valid = false
    try {
      valid = await this._verify(hexToBytes(signature), concat(enc.encode(`${timestamp}.`), raw))
    } catch {
      valid = false
    }
    if (!valid) throw new WardenError("Response signature is invalid. The server may be spoofed.")
    const skew = Math.abs(Date.now() / 1000 - Number(timestamp))
    if (!(skew <= MAX_CLOCK_SKEW)) {
      throw new WardenError("Response timestamp is outside the allowed window. Check your system clock.")
    }

    let data
    try {
      data = JSON.parse(body)
    } catch {}
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new WardenError("Malformed response.")
    if (data.nonce !== nonce) throw new WardenError("Response nonce mismatch (possible replay).")
    if (data.success !== true) {
      throw new WardenError(typeof data.message === "string" ? data.message : "Request failed", data)
    }
    return data
  }

  _loggedIn(data) {
    this.user = toUser(data.info)
    return this.user
  }

  async init(hash) {
    this.hwid ??= await getHwid()
    const data = await this._request("init", { ver: this.version, hash: hash ?? (await fileHash()), hwid: this.hwid })
    this.sessionId = data.sessionid
    this.appInfo = data.appinfo ?? {}
    return data
  }

  async login(username, password) {
    return this._loggedIn(await this._request("login", { username, pass: password, hwid: this.hwid }))
  }

  async register(username, password, key, email) {
    return this._loggedIn(await this._request("register", { username, pass: password, key, email, hwid: this.hwid }))
  }

  async license(key) {
    return this._loggedIn(await this._request("license", { key, hwid: this.hwid }))
  }

  async upgrade(username, key) {
    await this._request("upgrade", { username, key, hwid: this.hwid })
  }

  async check() {
    try {
      await this._request("check")
      return true
    } catch {
      return false
    }
  }

  async checkBlacklist() {
    try {
      this.hwid ??= await getHwid()
      await this._request("checkblacklist", { hwid: this.hwid })
      return true
    } catch {
      return false
    }
  }

  async var(name) {
    return (await this._request("var", { varid: name })).value
  }

  async getVar(name) {
    return (await this._request("getvar", { var: name })).response
  }

  async setVar(name, value) {
    await this._request("setvar", { var: name, data: value })
  }

  /** @returns {Promise<Uint8Array>} */
  async file(fileId) {
    const data = await this._request("file", { fileid: fileId })
    if (data.contents !== undefined) {
      const bin = atob(data.contents)
      return Uint8Array.from(bin, (c) => c.charCodeAt(0))
    }
    return new Uint8Array(await (await fetch(data.url)).arrayBuffer())
  }

  /** A file's details without downloading it: name, size, sha256, version, release and notes. */
  async fileInfo(fileId) {
    const d = await this._request("file", { fileid: fileId, meta: "1" })
    return { name: d.name, size: d.size, sha256: d.sha256, version: d.version, release: d.release ?? null, notes: d.notes ?? null }
  }

  async webhook(webId, params = "", body = "", contentType = "application/json") {
    return (await this._request("webhook", { webid: webId, params, body: body || undefined, conttype: contentType })).response
  }

  async log(message) {
    const pcuser = isNode ? (process.env.USERNAME ?? process.env.USER) : undefined
    await this._request("log", { message, pcuser })
  }

  async ban(reason = "") {
    await this._request("ban", { reason })
  }

  /**
   * Report tampering your program detected. kind: "debugger", "tool", "hook" or "modified";
   * detail names what was found (e.g. "x64dbg.exe"). Resolves to { action, message }, where action
   * is "continue", "refuse" (stop, and show message) or "banned", following the app's tamper setting.
   */
  async tamper(kind, detail = "") {
    this.hwid ??= await getHwid()
    const data = await this._request("tamper", { kind, detail, hwid: this.hwid })
    return { action: data.action || "continue", message: data.message || "" }
  }

  async fetchOnline() {
    return (await this._request("fetchonline")).users.map((u) => u.credential)
  }

  async fetchStats() {
    this.appInfo = (await this._request("fetchstats")).appinfo
    return this.appInfo
  }

  async chatGet(channel) {
    return (await this._request("chatget", { channel })).messages
  }

  async chatSend(channel, message) {
    await this._request("chatsend", { channel, message })
  }

  async logout() {
    await this._request("logout")
    this.sessionId = null
    this.user = null
  }
}

export default Warden
