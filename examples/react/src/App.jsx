// Warden React example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Run:  npm install && npm run dev

import { useEffect, useRef, useState } from "react"
import { Warden } from "./warden.js"

// ---- Application credentials (replace with the values from your dashboard) ----
const appId = "YOUR_APP_ID"
const publicKey = "YOUR_PUBLIC_KEY"
const version = "1.0"
const apiUrl = "https://wardenauth.dev/api/v1"
// -------------------------------------------------------------------------------

const fmt = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "never")

export default function App() {
  const app = useRef(null)
  const [status, setStatus] = useState("Connecting…")
  const [key, setKey] = useState("")
  const [user, setUser] = useState(null)
  const [error, setError] = useState("")

  useEffect(() => {
    const client = new Warden({ appId, publicKey, version, apiUrl })
    app.current = client
    client.init().then(
      () => setStatus("Connected"),
      (e) => setStatus(`Could not connect: ${e.message}`)
    )
  }, [])

  async function signIn(e) {
    e.preventDefault()
    setError("")
    try {
      setUser(await app.current.license(key.trim()))
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <main style={{ fontFamily: "system-ui, sans-serif", maxWidth: 420, margin: "64px auto", padding: 16 }}>
      <h1>Warden + React</h1>
      <p style={{ color: "#666" }}>{status}</p>

      {user ? (
        <section>
          <h2>Welcome, {user.username}</h2>
          <p>Last login: {fmt(user.lastlogin)}</p>
          <ul>
            {user.subscriptions.map((s) => (
              <li key={s.name}>
                {s.name} (level {s.level}), expires {fmt(s.expiry)}
              </li>
            ))}
          </ul>
          {/* Your application goes here. */}
        </section>
      ) : (
        <form onSubmit={signIn}>
          <input value={key} onChange={(e) => setKey(e.target.value)} placeholder="License key" style={{ width: "100%", padding: 8 }} />
          <button type="submit" style={{ marginTop: 8, padding: "8px 16px" }}>
            Sign in
          </button>
          {error && <p style={{ color: "crimson" }}>{error}</p>}
        </form>
      )}
    </main>
  )
}
