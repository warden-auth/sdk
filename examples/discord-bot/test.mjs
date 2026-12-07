// Runs every command against a real Warden server, without Discord. Used by
// tests/bot/run_bot_test.py; needs WARDEN_URL and WARDEN_SELLER_KEY for a throwaway app.
import { definitions, runCommand } from "./commands.mjs"
import { WardenSellerApi } from "./warden.mjs"

const api = new WardenSellerApi({ siteUrl: process.env.WARDEN_URL, sellerKey: process.env.WARDEN_SELLER_KEY })
const failures = []
const check = (ok, what) => ok || failures.push(what)

// Definitions are valid Discord payloads: lowercase names, descriptions, admin-only.
for (const d of definitions) {
  check(/^[a-z0-9_-]{1,32}$/.test(d.name) && d.description.length <= 100 && d.default_member_permissions === "8", `definition /${d.name}`)
  for (const o of d.options ?? []) check(/^[a-z0-9_-]{1,32}$/.test(o.name) && o.description.length <= 100, `option ${d.name}.${o.name}`)
}

const gen = await runCommand(api, "genkey", { amount: 2, days: 7, level: 1, note: "bot test" })
const keys = gen.content.match(/```\n([\s\S]*?)\n```/)?.[1].split("\n") ?? []
check(keys.length === 2 && gen.content.startsWith("Generated 2 keys (7 days)"), `genkey: ${gen.content}`)
const key = keys[0]

const info = await runCommand(api, "keyinfo", { key })
check(info.content.includes(key) && info.content.includes("unused") && info.content.includes("note: bot test") && info.content.includes("Not redeemed yet"), `keyinfo: ${info.content}`)

check((await runCommand(api, "ban", { key, reason: "testing" })).content === `Banned \`${key}\`.`, "ban")
check((await runCommand(api, "keyinfo", { key })).content.includes(": banned"), "keyinfo after ban")
check((await runCommand(api, "unban", { key })).content === `Unbanned \`${key}\`.`, "unban")
check((await runCommand(api, "keyinfo", { key })).content.includes(": unused"), "keyinfo after unban")
check((await runCommand(api, "resetkey", { key })).content.includes("can be used on a new machine"), "resetkey")

const stats = await runCommand(api, "stats")
check(/\*\*\d+\*\* users, \*\*\d+\*\* online, \*\*[2-9]\d*\*\* keys/.test(stats.content), `stats: ${stats.content}`)

const missing = await runCommand(api, "keyinfo", { key: "NOPE-NOT-A-KEY" })
check(missing.content === "Couldn't do that: Key not found.", `unknown key: ${missing.content}`)

const bad = await runCommand(new WardenSellerApi({ siteUrl: process.env.WARDEN_URL, sellerKey: "0".repeat(64) }), "stats")
check(bad.content === "Couldn't do that: Invalid seller key.", `wrong seller key: ${bad.content}`)

console.log(failures.length ? `FAILED:\n${failures.join("\n")}` : "BOT OK")
process.exit(failures.length ? 1 : 0)
