# warden-auth (JavaScript / TypeScript SDK)

Zero-dependency client for Warden. Works in Node 20+ and modern browsers (React, Vue, and so on). TypeScript types are included.

```bash
npm install https://wardenauth.dev/packages/npm/warden-auth-1.0.0.tgz
```

The exact command for your site is on your app's Overview → *Add Warden to your project*.

```ts
import { Warden, WardenError } from "warden-auth"

const app = new Warden({ appId: "YOUR_APP_ID", publicKey: "YOUR_PUBLIC_KEY", version: "1.0",
                         apiUrl: "https://wardenauth.dev/api/v1" })
await app.init()
const user = await app.license(key)
console.log(`Welcome ${user.username}!`)
```

In browsers there's no machine ID, so the HWID is a random ID stored in `localStorage`. Browser HWID locking is therefore per browser profile, not per machine.
