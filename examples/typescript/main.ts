// Warden TypeScript (Node) example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  npm install && npm start      (Node 20+; warden.js + warden.d.ts are bundled)

import { createInterface } from "node:readline"
import { Warden, WardenError, type User } from "./warden.js"

// ---- Application credentials (replace with the values from your dashboard) ----
const appId = "YOUR_APP_ID"
const publicKey = "YOUR_PUBLIC_KEY"
const version = "1.0"
const apiUrl = "https://wardenauth.dev/api/v1"
// -------------------------------------------------------------------------------

// Reading through the line iterator buffers input, so this also works when input is piped in.
const rl = createInterface({ input: process.stdin, terminal: false })
const lines = rl[Symbol.asyncIterator]()
async function ask(question: string): Promise<string> {
  process.stdout.write(question)
  const { value } = await lines.next()
  return (value ?? "").trim()
}

const fmt = (ts: number | null): string => (ts ? new Date(ts * 1000).toLocaleString() : "never")

function printUser(user: User): void {
  console.log(`\nLogged in as ${user.username}`)
  console.log(`  IP address:   ${user.ip}`)
  console.log(`  Created:      ${fmt(user.createdate)}`)
  console.log(`  Last login:   ${fmt(user.lastlogin)}`)
  console.log("  Subscriptions:")
  for (const sub of user.subscriptions) console.log(`    - ${sub.name} (level ${sub.level}), expires ${fmt(sub.expiry)}`)
}

async function main(): Promise<void> {
  const app = new Warden({ appId, publicKey, version, apiUrl })
  console.log("Connecting...")
  await app.init()
  console.log(`Connected. Users: ${app.appInfo.numUsers ?? 0}  Online: ${app.appInfo.numOnlineUsers ?? 0}\n`)

  console.log("[1] Login\n[2] Register\n[3] Upgrade (add a key to an account)\n[4] License key only")
  const choice = await ask("\nChoose an option: ")

  let user: User
  if (choice === "1") {
    user = await app.login(await ask("Username: "), await ask("Password: "))
  } else if (choice === "2") {
    user = await app.register(await ask("Username: "), await ask("Password: "), await ask("License key: "))
  } else if (choice === "3") {
    await app.upgrade(await ask("Username: "), await ask("License key: "))
    console.log("Upgraded. Log in to use the new subscription.")
    return
  } else if (choice === "4") {
    user = await app.license(await ask("License key: "))
  } else {
    console.log("Unknown option.")
    return
  }

  printUser(user)

  // Your application code goes here. For example, read a server-side variable:
  //   const motd = await app.var("motd")

  console.log(`\nSession valid: ${await app.check()}`)
}

try {
  await main()
} catch (e) {
  console.log(`\nError: ${e instanceof WardenError ? e.message : String(e)}`)
  process.exitCode = 1
}
await ask("\nPress Enter to exit...")
rl.close()
