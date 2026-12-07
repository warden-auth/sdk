import { Warden, WardenError } from "../../../sdk/js/index.js"

const env = process.env
const cfg = { appId: env.WARDEN_APP_ID, version: "1.0", apiUrl: env.WARDEN_API_URL }
const key = env.WARDEN_KEY

function step(n, ok, what) {
  if (!ok) {
    console.log(`step ${n} failed: ${what}`)
    process.exit(1)
  }
}

try {
  await new Warden({ ...cfg, publicKey: "11".repeat(32) }).init()
  step(1, false, "wrong public key accepted")
} catch (e) {
  step(1, e instanceof WardenError && /signature/i.test(e.message), e.message)
}

const app = new Warden({ ...cfg, publicKey: env.WARDEN_PUBLIC_KEY })
app.hwid = "smoke-hwid-machine-a"
await app.init()
step(2, app.sessionId, "no session")
step(3, (await app.license(key)).username === key, "username")
step(4, (await app.var("motd")) === "hello world", "motd")
await app.setVar("smoke", "42")
step(5, (await app.getVar("smoke")) === "42", "getvar")
step(6, await app.check(), "check")

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
step(9, hex(await app.file(env.WARDEN_FILE_ID)) === env.WARDEN_FILE_HEX, "file contents")
step(10, (await app.webhook("site", "nuget/index.json")).includes("PackageBaseAddress"), "webhook")
const tag = env.WARDEN_CHAT_TAG
await app.chatSend("general", tag)
step(11, (await app.chatGet("general")).some((m) => m.message === tag), "chat")
await app.log(`smoke log ${tag}`)
step(12, true, "log")
step(13, (await app.fetchOnline()).includes(key), "fetchOnline")
step(14, (await app.fetchStats()).numKeys >= 1, "fetchStats")
step(15, (await app.checkBlacklist()) === false, "checkBlacklist")
step(16, (await app.tamper("hook", "smoke")).action === "continue", "tamper")

const other = new Warden({ ...cfg, publicKey: env.WARDEN_PUBLIC_KEY })
other.hwid = "smoke-hwid-machine-b"
await other.init()
try {
  await other.license(key)
  step(7, false, "second machine accepted")
} catch (e) {
  step(7, /another machine|mismatch/i.test(e.message), e.message)
}

await app.logout()
step(8, app.sessionId === null, "logout")

// Default HWID resolution works on this machine too.
const auto = new Warden({ ...cfg, publicKey: env.WARDEN_PUBLIC_KEY })
await auto.init()
step(16, /^[0-9a-f]{64}$/.test(auto.hwid), `hwid ${auto.hwid}`)
console.log("SMOKE OK")
