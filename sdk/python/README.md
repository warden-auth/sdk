# warden-auth (Python SDK)

Dependency-free Python client for Warden (Python 3.9+). Signatures are checked with a built-in Ed25519 verifier. If the `cryptography` package happens to be installed, it's used for faster checks.

## Install

Your Warden site serves the wheel. The exact command, with your site's URL, is on your app's Overview → *Add Warden to your project*:

```bash
pip install https://wardenauth.dev/packages/python/warden_auth-1.0.0-py3-none-any.whl
```

```python
from warden_auth import Warden, WardenError

app = Warden(app_id="YOUR_APP_ID", public_key="YOUR_PUBLIC_KEY", version="1.0",
             api_url="https://wardenauth.dev/api/v1")
app.init()
user = app.license(input("License key: "))
print(f"Welcome {user.username}!")
```

The import name is `warden_auth`. An unrelated `warden` package exists on PyPI, so this one never uses that name.

## Development

This folder is the source. `scripts/build-packages.mjs` builds the wheel from it on every `npm run dev` / `npm run build`. For local work you can `pip install -e sdk/python`. The package is a single module, `warden_auth/__init__.py`, which is also copied into the downloadable example as `warden_auth.py`.
