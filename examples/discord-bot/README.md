# Warden Discord bot

Manage your license keys from your Discord server with slash commands. Every reply is private to whoever ran the command, so keys and customer details aren't posted in the channel.

| Command | What it does |
| --- | --- |
| `/genkey [amount] [days] [level] [note]` | Generate keys (up to 50; 36500 days for lifetime) |
| `/keyinfo key` | Status, level, duration, who redeemed it and when, machine lock |
| `/ban key [reason] [user]` | Ban a key, and optionally the account that redeemed it |
| `/unban key` | Unban a key |
| `/resetkey key` | Unlock a key from its machine, so it works on a new one |
| `/stats` | Users, online users and keys |

## Set up

1. **Create the bot.** In the [Discord Developer Portal](https://discord.com/developers/applications), click **New Application**, open **Bot**, and click **Reset Token** to get the token.
2. **Invite it.** Under **OAuth2 → URL Generator**, tick `bot` and `applications.commands`, open the generated URL and pick your server.
3. **Configure it.** Copy `.env.example` to `.env` and fill it in: the bot token, its Application ID, your server's ID, your Warden site's URL, and your app's **Seller key** from the Warden dashboard (Overview → Credentials).
4. **Run it** (Node 20.6+):

```bash
npm install
npm run register   # once, and again whenever you change commands.mjs
npm start
```

## Who can use it

The commands are admin-only by default. To let other roles use them, go to **Server Settings → Integrations → your bot**. To restrict them further, set `ADMIN_ROLE_ID` in `.env`: then only members with that role can run them.

## Keep the seller key safe

The seller key can create and delete license keys. Run the bot on a server or machine you control, never inside software you ship, and never commit `.env`. If it leaks, use **Rotate seller key** in your app's Settings and update `.env`.

## Change it

`commands.mjs` holds each command's Discord definition and what it does, using the Seller API (`warden.mjs`). Add a command in both places, then run `npm run register`. Every Seller API action is listed in the Warden docs under **Seller API**.
