# Warden client protocol

This is the contract between the Warden server (`app/api/v1/route.ts`, `lib/api/`) and every SDK in `sdk/`. An SDK is correct when it follows this document and passes both test suites:

- **Conformance** (`python tests/sdk/run_conformance.py`): a mock server sends hostile responses (tampered, stale, replayed, mis-signed…) and checks each SDK accepts or rejects exactly as described in [§4](#4-response-verification). No database needed.
- **Smoke** (`python tests/sdk/run_smoke.py`): the same 15-step scenario against a real server.

Both run in CI for every SDK on every pull request.

## 1. Transport

- One endpoint: `POST {site}/api/v1`, body `Content-Type: application/json`.
- The body is a flat JSON object whose values are **strings**. Omit parameters that have no value; don't send `null`.
- HTTP/1.1 is enough. SDKs should not rely on HTTP/2 upgrade (h2c), because some servers reject it on plain `http://`.
- Timeouts: 15 s is the convention.
- CORS is open (`*`) and exposes the two signature headers, so browser SDKs work.

## 2. Request

Every request carries:

| Field | Value |
| --- | --- |
| `type` | The action, lower-case (see [§6](#6-actions)). |
| `app_id` | The application ID from the dashboard. |
| `nonce` | 16 random bytes as 32 lower-case hex characters, fresh for **every** request. Uniqueness is what matters, but use the OS CSPRNG where one exists. |
| `sessionid` | The session from `init`, on every request **except** `init`. |

…plus the action's own parameters.

## 3. Response

- `init` for an **unknown `app_id`**, an unknown `type`, or a non-POST request gets an **unsigned** JSON error: `{"success": false, "message": "…"}` (HTTP 4xx), with no signature headers. SDKs surface `message` as the error.
- Every other response is **signed**, whatever the HTTP status (including 4xx/5xx). SDKs must read the body of error statuses too, and not treat them as transport errors.

A signed response has:

| Header | Meaning |
| --- | --- |
| `x-warden-timestamp` | Unix time in seconds (decimal string) when the server signed it. |
| `x-warden-signature` | 128 hex characters: the Ed25519 signature of the UTF-8 bytes of `timestamp + "." + body`. |

The body is a JSON object with at least `success` (boolean), `message` (string) and `nonce` (the request's nonce echoed back, truncated to 128 characters, or `null` if none was sent).

## 4. Response verification

On every signed response, in this order, an SDK must:

1. **Verify the signature** over `timestamp + "." + body` using the application's public key (32 bytes, given to the SDK as 64 hex characters). Use the **raw response bytes** exactly as received. Do not re-serialise the JSON or change its encoding. The body can contain non-ASCII UTF-8 and JSON escapes such as ` `. Reject malformed signature headers (wrong length or non-hex) as invalid signatures. The verifier must follow RFC 8032 §5.1.7, including rejecting `S ≥ L`. *Error message contains "signature".*
2. **Check the timestamp** is within **300 seconds** of the local clock, in either direction. *Error message contains "timestamp".*
3. **Parse the JSON** (after verifying, never before trusting it).
4. **Check `nonce`** equals the nonce this request sent. *Error message contains "nonce".*
5. If `success` is not `true`, fail with the server's `message` (and expose the parsed body to callers as the error's response data where the language allows).

Only then does the SDK use the data. Rejected responses must not change SDK state (session, user).

The public key only **verifies**. It's safe to ship in client binaries. The seller key must never be in client code.

## 5. Machine ID (HWID)

`hwid = lower-hex(SHA-256("warden:" + raw))`, where `raw` is:

| Platform | Source |
| --- | --- |
| Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view) |
| macOS | `IOPlatformUUID` from `ioreg -rd1 -c IOPlatformExpertDevice` |
| Linux / other | `/etc/machine-id`, else `/var/lib/dbus/machine-id` |
| Fallback | the host name |
| Browsers (JS) | a random ID kept in `localStorage` (so HWID locking is per browser profile) |
| Unity | `SystemInfo.deviceUniqueIdentifier` |

Every desktop SDK produces the same HWID on the same machine. SDKs must let callers override it before `init`.

## 6. Actions

`S` = needs a session from `init`; `A` = the session must be logged in (via `login`, `register` or `license`).

| `type` | Parameters | Needs | Success data |
| --- | --- | --- | --- |
| `init` | `ver`, `hash`?, `hwid`? | | `sessionid`, `appinfo` |
| `login` | `username`, `pass`, `hwid` | S | `info` |
| `register` | `username`, `pass`, `key`, `hwid`, `email`? | S | `info` |
| `license` | `key`, `hwid` | S | `info` |
| `upgrade` | `username`, `key`, `hwid`? | S | |
| `check` | | S | (success = session is logged in) |
| `checkblacklist` | `hwid`? | | (success = **is** blacklisted) |
| `var` | `varid` | S | `value` |
| `getvar` | `var` | A | `response` |
| `setvar` | `var`, `data` | A | |
| `file` | `fileid`, `meta`? | S | `name`, `size`, `sha256` (hex), `version` (ISO time of the last upload or rollback), `release` and `notes` (the release label and notes, or null), `cachekey`, and `contents` (base64) for files up to 10 MB, else `url` (signed, valid 60 s). With `meta=1`, no contents or url. |
| `ticket` | `fileid`? | A | `ticket` (one-time, 2 minutes, this machine), `expires` (unix seconds) |
| `redeem` | `ticket`, `hwid` | S | `info` (logs this session in as the ticket's user) |
| `webhook` | `webid`, `params`?, `body`?, `conttype`? | S | `response` (the target's body) |
| `log` | `message`, `pcuser`? | S | |
| `ban` | `reason`? | A | |
| `tamper` | `kind` (`debugger`, `tool`, `hook` or `modified`), `detail`?, `hwid`? | S | `action` (`continue`, `refuse` or `banned`) and `message` |
| `fetchonline` | | S | `users`: `[{credential}]` |
| `fetchstats` | | S | `appinfo` |
| `chatget` | `channel` | A | `messages`: `[{author, message, timestamp}]` (last 50, oldest first) |
| `chatsend` | `channel`, `message` | A | |
| `logout` | | S | |

`info` = `{username, ip, hwid, createdate, lastlogin|null, subscriptions: [{subscription, level, expiry, timeleft}]}`.
`appinfo` = `{numUsers, numOnlineUsers, numKeys, version}`. All times are Unix seconds.

`init` fails if the version doesn't match (`download` then holds the update URL), the hash check fails, the app is paused, or the IP/HWID is blacklisted. Failures are signed like any other error.

If Warden has suspended the application, every request (any `type`) gets a signed `success: false` response, `"This application has been suspended."`, with HTTP status 403.

## 7. SDK conventions

- **Method names** follow the language's style but map one-to-one to actions: `init`, `login`, `register` (`register_user` in C++, where `register` is reserved), `license`, `upgrade`, `check`, `check_blacklist`, `var`, `get_var`, `set_var`, `file`, `webhook`, `log`, `ban`, `tamper`, `fetch_online`, `fetch_stats`, `chat_get`, `chat_send`, `logout`. C# appends `Async`; JS/TS/Java/PHP use camelCase.
- `init` sends `hash` = SHA-256 (hex) of the running executable or entry script, when the SDK can find it.
- After `login`/`register`/`license`, keep the parsed `info` as the SDK's user; after `init`/`fetch_stats`, keep `appinfo`; `logout` clears the session and user.
- `check` and `check_blacklist` return booleans and never throw.
- Errors: throw/raise/return the language's idiomatic error carrying `message` (and the parsed response when available). Don't print or exit.
- A single file with no third-party dependencies wherever the language allows (Rust is the exception: it has no Ed25519 or HTTP in its standard library).
- Version: a constant in the SDK file that `scripts/build-packages.mjs` checks against `lib/sdk-versions.ts`. Bump the minor version when a change needs callers to change anything (dependencies included), the patch version otherwise.
