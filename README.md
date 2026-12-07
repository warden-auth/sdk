<p align="center">
  <a href="https://wardenauth.dev"><img src="https://wardenauth.dev/email/logo.png" width="72" alt="Warden"></a>
</p>

<h1 align="center">Warden SDKs</h1>

<p align="center">
  Official client libraries for <a href="https://wardenauth.dev">Warden</a>: license keys, HWID locking, subscriptions and signed responses for your software.
</p>

<p align="center">
  <a href="https://wardenauth.dev/docs">Docs</a> ·
  <a href="https://wardenauth.dev/docs/guides/moving-from-keyauth">Moving from KeyAuth</a> ·
  <a href="https://wardenauth.dev/register">Create a free account</a>
</p>

---

Every SDK speaks the same small protocol ([`PROTOCOL.md`](PROTOCOL.md)), is a single file wherever the language allows, and has no third-party dependencies. Each one checks every response before trusting it:

- **Signed.** The server signs each response with your application's own Ed25519 key; the SDK verifies it with the public key, which is safe to ship.
- **Fresh.** Responses are tied to a one-time nonce and must be signed within five minutes, so replays and stale copies are rejected.
- **Tested.** All of them pass the same [conformance suite](tests/sdk) (tampered, replayed and mis-signed responses) and a full end-to-end scenario, on every change.

## Languages

| Language | SDK | Example | Install |
| --- | --- | --- | --- |
| Python | [`sdk/python`](sdk/python) | [`examples/python`](examples/python) | [docs](https://wardenauth.dev/docs/sdks/python) |
| C# | [`sdk/csharp`](sdk/csharp) | [`examples/csharp`](examples/csharp) | [docs](https://wardenauth.dev/docs/sdks/csharp) |
| WPF | [`sdk/csharp`](sdk/csharp) | [`examples/wpf`](examples/wpf) | [docs](https://wardenauth.dev/docs/sdks/wpf) |
| VB.NET | [`sdk/csharp`](sdk/csharp) | [`examples/vbnet`](examples/vbnet) | [docs](https://wardenauth.dev/docs/sdks/vbnet) |
| Unity | [`sdk/csharp`](sdk/csharp) | [`examples/unity`](examples/unity) | [docs](https://wardenauth.dev/docs/sdks/unity) |
| C++ | [`sdk/cpp`](sdk/cpp) | [`examples/cpp`](examples/cpp) | [docs](https://wardenauth.dev/docs/sdks/cpp) |
| Java | [`sdk/java`](sdk/java) | [`examples/java`](examples/java) | [docs](https://wardenauth.dev/docs/sdks/java) |
| Go | [`sdk/go`](sdk/go) | [`examples/go`](examples/go) | [docs](https://wardenauth.dev/docs/sdks/go) |
| Rust | [`sdk/rust`](sdk/rust) | [`examples/rust`](examples/rust) | [docs](https://wardenauth.dev/docs/sdks/rust) |
| JavaScript | [`sdk/js`](sdk/js) | [`examples/javascript`](examples/javascript) | [docs](https://wardenauth.dev/docs/sdks/javascript) |
| TypeScript | [`sdk/js`](sdk/js) | [`examples/typescript`](examples/typescript) | [docs](https://wardenauth.dev/docs/sdks/typescript) |
| React | [`sdk/js`](sdk/js) | [`examples/react`](examples/react) | [docs](https://wardenauth.dev/docs/sdks/react) |
| Vue | [`sdk/js`](sdk/js) | [`examples/vue`](examples/vue) | [docs](https://wardenauth.dev/docs/sdks/vue) |
| PHP | [`sdk/php`](sdk/php) | [`examples/php`](examples/php) | [docs](https://wardenauth.dev/docs/sdks/php) |
| Ruby | [`sdk/ruby`](sdk/ruby) | [`examples/ruby`](examples/ruby) | [docs](https://wardenauth.dev/docs/sdks/ruby) |
| Perl | [`sdk/perl`](sdk/perl) | [`examples/perl`](examples/perl) | [docs](https://wardenauth.dev/docs/sdks/perl) |
| Lua | [`sdk/lua`](sdk/lua) | [`examples/lua`](examples/lua) | [docs](https://wardenauth.dev/docs/sdks/lua) |

Each example is a complete program with the SDK file already next to it: fill in your app's credentials and run it.

There's also a ready-made [Discord bot](examples/discord-bot) for managing keys from your server, built on the seller API.

## Quick start (Python)

```python
from warden_auth import Warden, WardenError

app = Warden(
    app_id="YOUR_APP_ID",
    public_key="YOUR_PUBLIC_KEY",
    version="1.0",
    api_url="https://wardenauth.dev/api/v1",
)

app.init()
try:
    user = app.license(input("License key: "))
    print(f"Welcome {user.username}!")
except WardenError as e:
    print(e)
```

Your app ID and public key are on your app's Overview in the [Warden dashboard](https://wardenauth.dev/dashboard), under **Credentials**. Never put your **seller key** in a program you ship: it's for your own bot or website.

## Running the tests

```bash
python tests/sdk/run_conformance.py          # every SDK whose toolchain you have installed
python tests/sdk/run_conformance.py go rust  # just these
```

The conformance suite needs no server. `tests/sdk/run_smoke.py` runs the end-to-end scenario against a real Warden server.

## Issues and contributions

Found a bug or want a language added? [Open an issue](../../issues). This repository is published from Warden's main codebase, so accepted changes are applied there and appear here with the next release.

For account or billing help, use [wardenauth.dev/contact](https://wardenauth.dev/contact). To report a security problem, see [wardenauth.dev/security](https://wardenauth.dev/security#report).

## License

[MIT](LICENSE)
