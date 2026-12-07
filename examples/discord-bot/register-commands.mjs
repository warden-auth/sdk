// Registers the slash commands with Discord for one server (instant, unlike global commands).
import { definitions } from "./commands.mjs"

const { DISCORD_TOKEN, DISCORD_CLIENT_ID, DISCORD_GUILD_ID } = process.env
if (!DISCORD_TOKEN || !DISCORD_CLIENT_ID || !DISCORD_GUILD_ID) {
  throw new Error("Set DISCORD_TOKEN, DISCORD_CLIENT_ID and DISCORD_GUILD_ID in .env (see README.md)")
}

const res = await fetch(`https://discord.com/api/v10/applications/${DISCORD_CLIENT_ID}/guilds/${DISCORD_GUILD_ID}/commands`, {
  method: "PUT",
  headers: { authorization: `Bot ${DISCORD_TOKEN}`, "content-type": "application/json" },
  body: JSON.stringify(definitions),
})
if (!res.ok) throw new Error(`Discord rejected the commands: ${res.status} ${await res.text()}`)
console.log(`Registered ${definitions.length} commands: ${definitions.map((d) => `/${d.name}`).join(", ")}`)
