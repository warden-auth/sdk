"""
Cross-language SDK smoke test. Every SDK must pass the same scenario against a real server:

   1. a wrong public key is rejected (signature check)     9. file(WARDEN_FILE_ID) returns the seeded bytes
   2. init() succeeds                                      10. webhook("site", "nuget/index.json") proxies
   3. license(key) logs in; username == key                    the site's own NuGet index
   4. var("motd") returns the seeded value                 11. chat_send then chat_get sees the message
   5. setvar / getvar round-trips                          12. log() succeeds
   6. check() is true                                      13. fetch_online() lists this user
   7. same key on another HWID is refused                  14. fetch_stats() counts at least one key
   8. logout() ends the session                            15. check_blacklist() is false
                                                           16. tamper("hook") answers "continue"

Steps 9-16 run between 6 and 7. Each language has a program in tests/sdk/<lang>/ that reads its
inputs from the environment (WARDEN_APP_ID, WARDEN_PUBLIC_KEY, WARDEN_API_URL, WARDEN_KEY,
WARDEN_FILE_ID, WARDEN_FILE_HEX, WARDEN_CHAT_TAG) and prints "SMOKE OK" when all steps pass. A fresh application is created per language (so per-IP rate limits never overlap)
and deleted afterwards.

    python tests/sdk/run_smoke.py                 # all languages whose toolchain is installed
    python tests/sdk/run_smoke.py python js       # just these
    python tests/sdk/run_smoke.py --strict        # CI: a missing toolchain is a failure, not a skip
"""

from __future__ import annotations

import base64
import os
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
_requested = [a for a in sys.argv[1:] if not a.startswith("--")]
STRICT = "--strict" in sys.argv
# warden_e2e parses sys.argv on import; hand it only the options it knows (e.g. --url=…).
sys.argv = [sys.argv[0], *[a for a in sys.argv[1:] if a.startswith(("--url", "--allow-remote-db"))]]
sys.path.insert(0, str(ROOT / "tests" / "e2e"))
sys.path.insert(0, str(HERE))
import warden_e2e as e2e  # noqa: E402  (reuses its Supabase helpers + config)
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from toolchains import (  # noqa: E402
    CARGO, CPP_EXE, CPP_FLAGS, CPP_LIBS, GO, GXX, LUA, PERL, PHP, PHP_FLAGS, RUBY, available, is_build_step,
)

requested = _requested or [a for a in os.environ.get("SMOKE_LANGS", "").split(",") if a] or None


# name -> (required executable, commands (each run must print "SMOKE OK"; build steps must just succeed), working dir, extra key suffixes)
# Extra suffixes create additional keys "<key>-<suffix>" for SDKs that run the scenario more than once.
LANGS: dict[str, tuple[str, list[list[str]], Path, list[str]]] = {
    "python": ("python", [[sys.executable, "smoke.py"]], HERE / "python", []),
    "js": ("node", [["node", "smoke.mjs"]], HERE / "js", []),
    "csharp": (
        "dotnet",
        # .NET Framework 4.7.2 only runs on Windows.
        [["dotnet", "run", "-f", "net8.0"], *([["dotnet", "run", "-f", "net472"]] if os.name == "nt" else [])],
        HERE / "csharp",
        ["net8", "net472"],
    ),
    "java": (
        "javac",
        [
            ["javac", "--release", "17", "-d", "out", "Smoke.java", str(ROOT / "sdk" / "java" / "warden" / "Warden.java")],
            ["java", "-cp", "out", "Smoke"],
        ],
        HERE / "java",
        [],
    ),
    "go": (GO, [[GO, "run", "."]], HERE / "go", []),
    "rust": (CARGO, [[CARGO, "run", "-q"]], HERE / "rust", []),
    # Each signature backend in turn: the pure-PHP bcmath and GMP verifiers, then ext-sodium.
    "php": (
        PHP,
        [[PHP, *PHP_FLAGS, "smoke.php", backend] for backend in ("bcmath", "gmp", "sodium")],
        HERE / "php",
        ["bcmath", "gmp", "sodium"],
    ),
    "ruby": (RUBY, [[RUBY, "smoke.rb"]], HERE / "ruby", []),
    "perl": (PERL, [[PERL, "smoke.pl"]], HERE / "perl", []),
    "lua": (LUA, [[LUA, "smoke.lua"]], HERE / "lua", []),
    # Crypto self-test against Python-generated vectors, then the server scenario.
    "cpp": (
        GXX,
        [
            [sys.executable, "gen_vectors.py", "vectors.txt"],
            [GXX, *CPP_FLAGS, "-o", f"crypto_test{CPP_EXE}", "crypto_test.cpp", *CPP_LIBS],
            [str(HERE / "cpp" / f"crypto_test{CPP_EXE}"), "vectors.txt"],
            [GXX, *CPP_FLAGS, "-o", f"smoke{CPP_EXE}", "smoke.cpp", *CPP_LIBS],
            [str(HERE / "cpp" / f"smoke{CPP_EXE}")],
        ],
        HERE / "cpp",
        [],
    ),
}


def create_app(tag: str, suffixes: list[str] | None = None) -> dict:
    owner = e2e.rest("GET", "profiles", {"select": "id", "order": "created_at", "limit": "1"})[0]["id"]
    e2e.use_seller_plan(owner)
    priv = Ed25519PrivateKey.generate()
    public_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    seller_key = secrets.token_hex(32)
    app = e2e.rest("POST", "applications", body={
        "owner_id": owner, "name": f"E2E test smoke-{tag}-{e2e.RUN}", "public_key": public_hex,
        "seller_key": seller_key, "version": "1.0",
    })[0]
    e2e.rest("POST", "application_keys", body={"app_id": app["id"], "private_key": e2e.encrypt(base64.b64encode(der).decode())})
    e2e.rest("POST", "subscriptions", body={"app_id": app["id"], "name": "default", "level": 1})
    e2e.rest("POST", "variables", body={"app_id": app["id"], "name": "motd", "value": "hello world", "auth_required": False})
    e2e.rest("POST", "chat_channels", body={"app_id": app["id"], "name": "general", "delay_seconds": 1})
    # Points back at this Warden site, so it works locally, in CI and against production.
    e2e.rest("POST", "webhooks", body={
        "app_id": app["id"], "name": "site", "url": f"{e2e.BASE}/packages/", "user_agent": "Warden-smoke", "auth_required": True,
    })
    # Random bytes (not text) so each SDK's base64 and binary handling is exercised.
    file_bytes = secrets.token_bytes(48)
    file_path = f"{app['id']}/smoke.bin"
    up = e2e.requests.post(
        f"{e2e.SUPA}/storage/v1/object/app-files/{file_path}",
        data=file_bytes,
        headers={"apikey": e2e.SERVICE, "Authorization": f"Bearer {e2e.SERVICE}", "content-type": "application/octet-stream", "x-upsert": "true"},
        timeout=30,
    )
    if up.status_code >= 400:
        raise RuntimeError(f"Storage upload failed: {up.text}")
    file_id = e2e.rest("POST", "files", body={
        "app_id": app["id"], "name": "smoke.bin", "storage_path": file_path, "size": len(file_bytes), "auth_required": True,
    })[0]["id"]
    key = f"SMOKE-{tag.upper()}-{secrets.token_hex(6).upper()}"
    for k in [key, *[f"{key}-{s}" for s in suffixes or []]]:
        e2e.rest("POST", "licenses", body={"app_id": app["id"], "key": k, "level": 1, "duration_seconds": 86400})
    return {"id": app["id"], "public_key": public_hex, "key": key, "file_id": file_id, "file_hex": file_bytes.hex(), "file_path": file_path, "seller_key": seller_key}


def delete_app(app_id: str) -> None:
    e2e.requests.delete(
        f"{e2e.SUPA}/storage/v1/object/app-files",
        json={"prefixes": [f"{app_id}/smoke.bin"]},
        headers={"apikey": e2e.SERVICE, "Authorization": f"Bearer {e2e.SERVICE}"},
        timeout=20,
    )
    e2e.rest("DELETE", "applications", {"id": f"eq.{app_id}", "name": "like.E2E test*"}, prefer="return=minimal")
    e2e.rest("DELETE", "rate_limits", {"key": f"like.*{app_id}*"}, prefer="return=minimal")


def run_lang(lang: str) -> str:
    exe, cmds, cwd, suffixes = LANGS[lang]
    if not available(exe):
        return "SKIPPED (toolchain not installed)"
    app = create_app(lang, suffixes)
    env = {
        **os.environ,
        "WARDEN_APP_ID": app["id"],
        "WARDEN_PUBLIC_KEY": app["public_key"],
        "WARDEN_API_URL": f"{e2e.BASE}/api/v1",
        "WARDEN_KEY": app["key"],
        "WARDEN_FILE_ID": app["file_id"],
        "WARDEN_FILE_HEX": app["file_hex"],
        "WARDEN_CHAT_TAG": f"smoke-{lang}-{secrets.token_hex(4)}",
        "PYTHONIOENCODING": "utf-8",
    }
    try:
        for cmd in cmds:
            proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=900)
            out = (proc.stdout + proc.stderr).strip()
            # Build steps just need to succeed; the program itself must print "SMOKE OK".
            is_build = is_build_step(cmd)
            passed = "SMOKE OK" in out or "CRYPTO OK" in out
            if proc.returncode != 0 or (not is_build and not passed):
                detail = out[-1500:].replace("\n", "\n      ")
                return f"FAIL: {' '.join(cmd)} (exit {proc.returncode})\n      {detail}"
        return "PASS"
    except subprocess.TimeoutExpired:
        return "FAIL (timed out)"
    finally:
        delete_app(app["id"])


def main() -> int:
    langs = requested or list(LANGS)
    unknown = [lang for lang in langs if lang not in LANGS]
    if unknown:
        print(f"Unknown language(s): {', '.join(unknown)}. Known: {', '.join(LANGS)}")
        return 2

    try:
        results = {lang: run_lang(lang) for lang in langs}
    finally:
        e2e.restore_plans()
    width = max(map(len, results))
    for lang, result in results.items():
        colour = e2e.GREEN if result == "PASS" else (e2e.DIM if result.startswith("SKIPPED") else e2e.RED)
        print(f"  {lang:<{width}}  {colour}{result}{e2e.RESET}")
    bad = ("FAIL", "SKIPPED") if STRICT else ("FAIL",)
    return 1 if any(r.startswith(bad) for r in results.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
