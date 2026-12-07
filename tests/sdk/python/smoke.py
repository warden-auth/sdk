import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "sdk", "python"))
from warden_auth import Warden, WardenError  # noqa: E402

env = os.environ
cfg = dict(app_id=env["WARDEN_APP_ID"], version="1.0", api_url=env["WARDEN_API_URL"])
key = env["WARDEN_KEY"]


def step(n, ok, what):
    if not ok:
        print(f"step {n} failed: {what}")
        sys.exit(1)


try:
    Warden(public_key="11" * 32, **cfg).init()
    step(1, False, "wrong public key accepted")
except WardenError as e:
    step(1, "signature" in str(e).lower(), str(e))

app = Warden(public_key=env["WARDEN_PUBLIC_KEY"], **cfg)
app.hwid = "smoke-hwid-machine-a"
app.init()
step(2, app.session_id, "no session")
step(3, app.license(key).username == key, "username")
step(4, app.var("motd") == "hello world", "motd")
app.set_var("smoke", "42")
step(5, app.get_var("smoke") == "42", "getvar")
step(6, app.check(), "check")

step(9, app.file(env["WARDEN_FILE_ID"]).hex() == env["WARDEN_FILE_HEX"], "file contents")
step(10, "PackageBaseAddress" in app.webhook("site", "nuget/index.json"), "webhook")
tag = env["WARDEN_CHAT_TAG"]
app.chat_send("general", tag)
step(11, any(m["message"] == tag for m in app.chat_get("general")), "chat")
app.log(f"smoke log {tag}")
step(12, True, "log")
step(13, key in app.fetch_online(), "fetch_online")
step(14, app.fetch_stats()["numKeys"] >= 1, "fetch_stats")
step(15, app.check_blacklist() is False, "check_blacklist")
step(16, app.tamper("hook", "smoke")[0] == "continue", "tamper")

other = Warden(public_key=env["WARDEN_PUBLIC_KEY"], **cfg)
other.hwid = "smoke-hwid-machine-b"
other.init()
try:
    other.license(key)
    step(7, False, "second machine accepted")
except WardenError as e:
    step(7, "another machine" in str(e) or "mismatch" in str(e).lower(), str(e))

app.logout()
step(8, app.session_id is None, "logout")
print("SMOKE OK")
