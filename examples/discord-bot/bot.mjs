// Warden Discord bot: manage license keys from your Discord server.
//   npm install
//   npm run register   # once, and again after changing commands.mjs
//   npm start
import { Client, Events, GatewayIntentBits, MessageFlags } from "discord.js"
import { runCommand } from "./commands.mjs"
import { WardenSellerApi } from "./warden.mjs"

const { DISCORD_TOKEN, ADMIN_ROLE_ID, WARDEN_URL, WARDEN_SELLER_KEY } = process.env
if (!DISCORD_TOKEN) throw new Error("Set DISCORD_TOKEN in .env (see README.md)")

const api = new WardenSellerApi({ siteUrl: WARDEN_URL, sellerKey: WARDEN_SELLER_KEY })
const client = new Client({ intents: [GatewayIntentBits.Guilds] })

client.once(Events.ClientReady, (c) => console.log(`Logged in as ${c.user.tag}`))

client.on(Events.InteractionCreate, async (interaction) => {
  if (!interaction.isChatInputCommand()) return
  // Commands are admin-only by default (Server Settings -> Integrations can change that).
  // ADMIN_ROLE_ID adds a second check: only members with that role may run them.
  if (ADMIN_ROLE_ID && !interaction.member?.roles?.cache?.has(ADMIN_ROLE_ID)) {
    await interaction.reply({ content: "You don't have permission to do that.", flags: MessageFlags.Ephemeral })
    return
  }
  await interaction.deferReply({ flags: MessageFlags.Ephemeral }) // keys and user details stay private
  const options = Object.fromEntries(interaction.options.data.map((o) => [o.name, o.value]))
  const { content } = await runCommand(api, interaction.commandName, options)
  await interaction.editReply({ content: content.slice(0, 2000) })
})

await client.login(DISCORD_TOKEN)
