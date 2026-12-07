"""
Warden Python example.

1. Fill in the block below from the Warden dashboard
   (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
2. Run:  python main.py

No packages to install: warden_auth.py (next to this file) only uses the standard library.
For your own projects you can instead `pip install` the SDK. See "Add Warden to your project"
on your app's Overview.
"""

import getpass
import sys
from datetime import datetime

from warden_auth import Warden, WardenError

# ---- Application credentials (replace with the values from your dashboard) ----
app_id = "YOUR_APP_ID"
public_key = "YOUR_PUBLIC_KEY"
version = "1.0"
api_url = "https://wardenauth.dev/api/v1"
# -------------------------------------------------------------------------------


def fmt(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "never"


def main():
    app = Warden(app_id=app_id, public_key=public_key, version=version, api_url=api_url)

    print("Connecting...")
    app.init()
    info = app.app_info
    print(f"Connected. Users: {info.get('numUsers', 0)}  Online: {info.get('numOnlineUsers', 0)}  Version: {info.get('version')}\n")

    print("[1] Login")
    print("[2] Register")
    print("[3] Upgrade (add a key to an account)")
    print("[4] License key only")
    choice = input("\nChoose an option: ").strip()

    if choice == "1":
        app.login(input("Username: "), getpass.getpass("Password: "))
    elif choice == "2":
        app.register(input("Username: "), getpass.getpass("Password: "), input("License key: "))
    elif choice == "3":
        app.upgrade(input("Username: "), input("License key: "))
        print("Upgraded. Log in to use the new subscription.")
        return
    elif choice == "4":
        app.license(input("License key: "))
    else:
        print("Unknown option.")
        return

    user = app.user
    print(f"\nLogged in as {user.username}")
    print(f"  IP address:   {user.ip}")
    print(f"  Created:      {fmt(user.createdate)}")
    print(f"  Last login:   {fmt(user.lastlogin)}")
    print("  Subscriptions:")
    for sub in user.subscriptions:
        print(f"    - {sub.name} (level {sub.level}), expires {fmt(sub.expiry)}")

    # Your application code goes here. For example, read a server-side variable:
    #   motd = app.var("motd")

    print(f"\nSession valid: {app.check()}")
    input("\nPress Enter to exit...")


if __name__ == "__main__":
    try:
        main()
    except WardenError as e:
        print(f"\nError: {e}")
        input("Press Enter to exit...")
        sys.exit(1)
