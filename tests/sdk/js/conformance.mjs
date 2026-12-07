import { readFileSync } from "node:fs"
import { Warden, WardenError, _ed25519VerifyFallback } from "../../../sdk/js/index.js"

// `node conformance.mjs fallback` checks the BigInt Ed25519 fallback instead of WebCrypto.
const fallback = process.argv[2] === "fallback"
const env = process.env
const publicKey = Uint8Array.from(env.WARDEN_CONF_PUBLIC_KEY.match(/../g), (h) => parseInt(h, 16))
const failures = []

for (const line of readFileSync(env.WARDEN_CONF_CASES, "utf8").split(/\r?\n/)) {
  if (!line.trim() || line.startsWith("#")) continue
  const [name, expect] = line.trim().split(/\s+/)
  const app = new Warden({ appId: name, publicKey: env.WARDEN_CONF_PUBLIC_KEY, version: "1.0", apiUrl: env.WARDEN_CONF_URL })
  app.hwid = "conformance-hwid"
  if (fallback) app._verify = (sig, msg) => _ed25519VerifyFallback(publicKey, sig, msg)
  let ok = true
  let message = ""
  try {
    await app.init()
  } catch (e) {
    if (!(e instanceof WardenError)) failures.push(`${name}: threw ${e?.name} instead of WardenError: ${e?.message}`)
    ok = false
    message = e?.message ?? String(e)
  }
  if (expect === "ok") {
    if (!ok || app.sessionId !== "conformance-session") failures.push(`${name}: expected success, got ${JSON.stringify(message)}`)
  } else if (ok) {
    failures.push(`${name}: accepted, expected rejection (${expect})`)
  } else if (expect !== "error" && !message.toLowerCase().includes(expect.toLowerCase())) {
    failures.push(`${name}: message ${JSON.stringify(message)} should mention ${JSON.stringify(expect)}`)
  } else if (app.sessionId) {
    failures.push(`${name}: rejected response still set a session`)
  }
}

console.log(failures.length ? failures.join("\n") : `CONFORMANCE OK (${fallback ? "BigInt fallback" : "WebCrypto"})`)
process.exit(failures.length ? 1 : 0)
