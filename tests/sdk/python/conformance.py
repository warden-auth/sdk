import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "sdk", "python"))
import warden_auth  # noqa: E402
from warden_auth import Warden, WardenError  # noqa: E402

# `conformance.py builtin` checks the pure-Python Ed25519 fallback instead of `cryptography`.
BUILTIN = sys.argv[1:] == ["builtin"]
PUBLIC = bytes.fromhex(os.environ["WARDEN_CONF_PUBLIC_KEY"])

env = os.environ
failures = []
for line in open(env["WARDEN_CONF_CASES"], encoding="utf-8"):
    if not line.strip() or line.startswith("#"):
        continue
    case, expect = line.split()
    app = Warden(app_id=case, public_key=env["WARDEN_CONF_PUBLIC_KEY"], version="1.0", api_url=env["WARDEN_CONF_URL"])
    if BUILTIN:
        app._verify = lambda sig, msg: warden_auth._ed25519_verify_builtin(PUBLIC, sig, msg)
    try:
        app.init()
        ok, message = True, ""
    except WardenError as e:
        ok, message = False, str(e)
    if expect == "ok":
        if not ok or app.session_id != "conformance-session":
            failures.append(f"{case}: expected success, got {message!r}")
    elif ok:
        failures.append(f"{case}: accepted, expected rejection ({expect})")
    elif expect != "error" and expect.lower() not in message.lower():
        failures.append(f"{case}: message {message!r} should mention {expect!r}")
    elif app.session_id:
        failures.append(f"{case}: rejected response still set a session")

print("\n".join(failures) if failures else "CONFORMANCE OK")
sys.exit(1 if failures else 0)
