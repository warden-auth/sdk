<script setup>
// Warden Vue example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  npm install && npm run dev

import { onMounted, ref } from "vue"
import { Warden } from "./warden.js"

// ---- Application credentials (replace with the values from your dashboard) ----
const appId = "YOUR_APP_ID"
const publicKey = "YOUR_PUBLIC_KEY"
const version = "1.0"
const apiUrl = "https://wardenauth.dev/api/v1"
// -------------------------------------------------------------------------------

const app = new Warden({ appId, publicKey, version, apiUrl })
const status = ref("Connecting…")
const key = ref("")
const user = ref(null)
const error = ref("")
const fmt = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "never")

onMounted(async () => {
  try {
    await app.init()
    status.value = "Connected"
  } catch (e) {
    status.value = `Could not connect: ${e.message}`
  }
})

async function signIn() {
  error.value = ""
  try {
    user.value = await app.license(key.value.trim())
  } catch (e) {
    error.value = e.message
  }
}
</script>

<template>
  <main style="font-family: system-ui, sans-serif; max-width: 420px; margin: 64px auto; padding: 16px">
    <h1>Warden + Vue</h1>
    <p style="color: #666">{{ status }}</p>

    <section v-if="user">
      <h2>Welcome, {{ user.username }}</h2>
      <p>Last login: {{ fmt(user.lastlogin) }}</p>
      <ul>
        <li v-for="s in user.subscriptions" :key="s.name">{{ s.name }} (level {{ s.level }}), expires {{ fmt(s.expiry) }}</li>
      </ul>
      <!-- Your application goes here. -->
    </section>

    <form v-else @submit.prevent="signIn">
      <input v-model="key" placeholder="License key" style="width: 100%; padding: 8px" />
      <button type="submit" style="margin-top: 8px; padding: 8px 16px">Sign in</button>
      <p v-if="error" style="color: crimson">{{ error }}</p>
    </form>
  </main>
</template>
