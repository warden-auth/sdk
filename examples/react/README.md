# Warden React example

1. Open `src/App.jsx` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it: `npm install && npm run dev`, then open the URL Vite prints.

The SDK is bundled as `src/warden.js`. For your own apps, install the `warden-auth` package instead. The command is under *Add Warden to your project* on your app's Overview.

Browsers have no machine ID, so the HWID is a random ID kept in `localStorage`: HWID locking applies per browser profile.
