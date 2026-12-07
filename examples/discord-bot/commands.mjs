// Slash commands: their Discord definitions and what each one does. No Discord library needed
// here, so the logic can be tested against a Warden server without a bot token (see test.mjs).

const STRING = 3
const INTEGER = 4
const BOOLEAN = 5
const ADMINISTRATOR = "8" // default permission: only server admins see these commands

const keyOption = { type: STRING, name: "key", description: "The license key", required: true, max_length: 128 }

export const definitions = [
  {
    name: "genkey",
    description: "Generate license keys",
    options: [
      { type: INTEGER, name: "amount", description: "How many (1-50)", min_value: 1, max_value: 50 },
      { type: INTEGER, name: "days", description: "Duration in days (default 30; 36500 for lifetime)", min_value: 1, max_value: 36500 },
      { type: INTEGER, name: "level", description: "Subscription level (default 1)", min_value: 0, max_value: 1000 },
      { type: STRING, name: "note", description: "Note shown in the dashboard", max_length: 200 },
    ],
  },
  { name: "keyinfo", description: "Look up a license key", options: [keyOption] },
  {
    name: "ban",
    description: "Ban a license key",
    options: [
      keyOption,
      { type: STRING, name: "reason", description: "Why", max_length: 200 },
      { type: BOOLEAN, name: "user", description: "Also ban the account that redeemed it" },
    ],
  },
  { name: "unban", description: "Unban a license key", options: [keyOption] },
  { name: "resetkey", description: "Unlock a key from its machine (HWID reset)", options: [keyOption] },
  { name: "stats", description: "Users, online users and keys for this application" },
].map((c) => ({ ...c, default_member_permissions: ADMINISTRATOR, dm_permission: false }))

const ts = (iso) => (iso ? `<t:${Math.floor(new Date(iso).getTime() / 1000)}:R>` : "never")
const days = (seconds) => (seconds >= 36500 * 86400 ? "lifetime" : `${Math.round(seconds / 86400)} days`)

/**
 * Runs a command. `options` is a plain object of the command's options by name.
 * Returns { content } to send back; replies are private to whoever ran the command.
 */
export async function runCommand(api, name, options = {}) {
  try {
    switch (name) {
      case "genkey": {
        const amount = options.amount ?? 1
        const data = await api.call("add", { amount, expiry: options.days ?? 30, level: options.level ?? 1, note: options.note })
        return { content: `Generated ${data.keys.length} key${data.keys.length === 1 ? "" : "s"} (${days((options.days ?? 30) * 86400)}):\n\`\`\`\n${data.keys.join("\n")}\n\`\`\`` }
      }
      case "keyinfo": {
        const k = await api.call("info", { key: options.key })
        return {
          content: [
            `**\`${k.key}\`**: ${k.status}`,
            `Level ${k.level}, ${days(k.duration)}${k.note ? `, note: ${k.note}` : ""}`,
            k.usedby ? `Redeemed by **${k.usedby}** ${ts(k.usedon)}` : "Not redeemed yet",
            k.hwid ? "Locked to a machine" : "Not locked to a machine",
            `Created ${ts(k.created)}`,
          ].join("\n"),
        }
      }
      case "ban":
        await api.call("ban", { key: options.key, reason: options.reason, userToo: options.user ? "1" : undefined })
        return { content: `Banned \`${options.key}\`${options.user ? " and its account" : ""}.` }
      case "unban":
        await api.call("unban", { key: options.key })
        return { content: `Unbanned \`${options.key}\`.` }
      case "resetkey":
        await api.call("resetkey", { key: options.key })
        return { content: `\`${options.key}\` can be used on a new machine now.` }
      case "stats": {
        const s = await api.call("stats")
        return { content: `**${s.numUsers}** users, **${s.numOnlineUsers}** online, **${s.numKeys}** keys` }
      }
      default:
        return { content: `Unknown command /${name}.` }
    }
  } catch (e) {
    return { content: `Couldn't do that: ${e.message}` }
  }
}
