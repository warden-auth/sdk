"""
SDK conformance suite (sdk/PROTOCOL.md §3-4). No Warden server or database needed.

A local mock server answers `init` according to the case name the SDK sends as app_id (see
tests/sdk/conformance.txt): valid responses, tampered bodies, wrong keys, malformed signatures,
non-canonical signatures, stale/future timestamps, wrong/missing nonces, unsigned and signed
errors, and non-JSON bodies. Each SDK's program in tests/sdk/<lang>/ must accept or reject every
case exactly as expected and print "CONFORMANCE OK".

    python tests/sdk/run_conformance.py              # every SDK whose toolchain is installed
    python tests/sdk/run_conformance.py go rust      # just these
    python tests/sdk/run_conformance.py --strict     # CI: a missing toolchain fails instead of skipping
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from toolchains import (  # noqa: E402
    CARGO, CPP_EXE, CPP_FLAGS, CPP_LIBS, GO, GXX, LUA, PERL, PHP, PHP_FLAGS, RUBY, available, is_build_step,
)

STRICT = "--strict" in sys.argv
requested = [a for a in sys.argv[1:] if not a.startswith("--")] or None

KEY = Ed25519PrivateKey.generate()
OTHER_KEY = Ed25519PrivateKey.generate()
PUBLIC_HEX = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
L = 2**252 + 27742317777372353535851937790883648493
SESSION = "conformance-session"


def sign(key: Ed25519PrivateKey, timestamp: str, body: bytes) -> str:
    return key.sign(timestamp.encode() + b"." + body).hex()


def respond(case: str, nonce: str | None) -> tuple[int, dict[str, str], bytes]:
    """(status, headers, body) for a conformance case."""
    now = str(int(time.time()))
    ok = {"success": True, "message": "Initialized.", "sessionid": SESSION,
          "appinfo": {"numUsers": 1, "numOnlineUsers": 0, "numKeys": 2, "version": "1.0"}, "nonce": nonce}

    def signed(body: bytes, status: int = 200, ts: str = now, key: Ed25519PrivateKey = KEY) -> tuple[int, dict[str, str], bytes]:
        return status, {"x-warden-timestamp": ts, "x-warden-signature": sign(key, ts, body)}, body

    body = json.dumps(ok, separators=(",", ":")).encode()
    if case == "ok":
        return signed(body)
    if case == "ok-unicode":
        # Raw non-ASCII UTF-8, a JSON escape and odd whitespace: SDKs must verify the exact bytes.
        text = ('{\n  "success" : true,\n  "message": "Initialized ✓ café \\u2028 日本",\n  "sessionid": "%s",\n'
                '  "appinfo": {"numUsers": 1, "numOnlineUsers": 0, "numKeys": 2, "version": "1.0"},\n  "nonce": %s\n}') % (
            SESSION, json.dumps(nonce))
        return signed(text.encode("utf-8"))
    if case == "tampered-body":
        status, headers, _ = signed(body)
        return status, headers, body.replace(b"Initialized.", b"Initialised.")
    if case == "wrong-key":
        return signed(body, key=OTHER_KEY)
    if case == "signature-not-hex":
        return 200, {"x-warden-timestamp": now, "x-warden-signature": "zz" * 64}, body
    if case == "signature-too-short":
        return 200, {"x-warden-timestamp": now, "x-warden-signature": sign(KEY, now, body)[:64]}, body
    if case == "signature-s-not-reduced":
        # Same signature with S + L: the group equation still holds, but RFC 8032 requires S < L.
        sig = bytes.fromhex(sign(KEY, now, body))
        s = int.from_bytes(sig[32:], "little") + L
        if s >= 2**256:
            return respond(case, nonce)  # vanishingly rare; retry with a fresh timestamp/signature
        return 200, {"x-warden-timestamp": now, "x-warden-signature": (sig[:32] + s.to_bytes(32, "little")).hex()}, body
    if case == "missing-timestamp":
        return 200, {"x-warden-signature": sign(KEY, now, body)}, body
    if case == "missing-signature":
        return 200, {"x-warden-timestamp": now}, body
    if case == "stale-timestamp":
        return signed(body, ts=str(int(now) - 400))
    if case == "future-timestamp":
        return signed(body, ts=str(int(now) + 400))
    if case == "nonce-mismatch":
        return signed(json.dumps({**ok, "nonce": "0" * 32}).encode())
    if case == "nonce-missing":
        return signed(json.dumps({**ok, "nonce": None}).encode())
    if case == "unsigned-error":
        return 404, {}, json.dumps({"success": False, "message": "Application not found."}).encode()
    if case == "signed-failure":
        return signed(json.dumps({"success": False, "message": "You are blacklisted from this application.", "nonce": nonce}).encode(), 403)
    if case == "signed-500":
        return signed(json.dumps({"success": False, "message": "Internal server error.", "nonce": nonce}).encode(), 500)
    if case == "signed-not-json":
        return signed(b"<html>not json</html>")
    if case == "success-not-boolean":
        return signed(json.dumps({**ok, "success": "true"}).encode())
    return 400, {}, json.dumps({"success": False, "message": f"unknown conformance case {case!r}"}).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):  # noqa: N802
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        status, headers, body = respond(str(req.get("app_id")), req.get("nonce"))
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep test output clean
        pass


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # clients closing keep-alive connections on exit
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


JAVA_SDK = str(ROOT / "sdk" / "java" / "warden" / "Warden.java")
# name -> (required executable, commands, working dir). Build steps just need to succeed.
LANGS: dict[str, tuple[str, list[list[str]], Path]] = {
    "python": ("python", [[sys.executable, "conformance.py"], [sys.executable, "conformance.py", "builtin"]], HERE / "python"),
    "js": ("node", [["node", "conformance.mjs"], ["node", "conformance.mjs", "fallback"]], HERE / "js"),
    "csharp": ("dotnet", [["dotnet", "run", "-f", "net8.0", "--", "conformance"],
                          *([["dotnet", "run", "-f", "net472", "--", "conformance"]] if os.name == "nt" else [])], HERE / "csharp"),
    "java": ("javac", [["javac", "--release", "17", "-d", "out", "Conformance.java", JAVA_SDK], ["java", "-cp", "out", "Conformance"]], HERE / "java"),
    "go": (GO, [[GO, "run", "./conformance"]], HERE / "go"),
    "rust": (CARGO, [[CARGO, "run", "-q", "--bin", "conformance"]], HERE / "rust"),
    "php": (PHP, [[PHP, *PHP_FLAGS, "conformance.php", backend] for backend in ("bcmath", "gmp", "sodium")], HERE / "php"),
    "ruby": (RUBY, [[RUBY, "conformance.rb"]], HERE / "ruby"),
    "perl": (PERL, [[PERL, "conformance.pl"]], HERE / "perl"),
    "lua": (LUA, [[LUA, "conformance.lua"]], HERE / "lua"),
    "cpp": (GXX, [[GXX, *CPP_FLAGS, "-o", f"conformance{CPP_EXE}", "conformance.cpp", *CPP_LIBS],
                  [str(HERE / "cpp" / f"conformance{CPP_EXE}")]], HERE / "cpp"),
}


def run_lang(lang: str, env: dict[str, str]) -> str:
    exe, cmds, cwd = LANGS[lang]
    if not available(exe):
        return "SKIPPED (toolchain not installed)"
    for cmd in cmds:
        try:
            proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
        except subprocess.TimeoutExpired:
            return f"FAIL: {' '.join(cmd)} (timed out)"
        out = (proc.stdout + proc.stderr).strip()
        if proc.returncode != 0 or (not is_build_step(cmd) and "CONFORMANCE OK" not in out):
            detail = out[-1500:].replace("\n", "\n      ")
            return f"FAIL: {' '.join(cmd)} (exit {proc.returncode})\n      {detail}"
    return "PASS"


def main() -> int:
    langs = requested or list(LANGS)
    unknown = [lang for lang in langs if lang not in LANGS]
    if unknown:
        print(f"Unknown language(s): {', '.join(unknown)}. Known: {', '.join(LANGS)}")
        return 2

    server = QuietServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {
        **os.environ,
        "WARDEN_CONF_URL": f"http://127.0.0.1:{server.server_address[1]}/api/v1",
        "WARDEN_CONF_PUBLIC_KEY": PUBLIC_HEX,
        "WARDEN_CONF_CASES": str(HERE / "conformance.txt"),
        "PYTHONIOENCODING": "utf-8",
    }
    results = {lang: run_lang(lang, env) for lang in langs}
    server.shutdown()

    width = max(map(len, results))
    for lang, result in results.items():
        colour = "\033[32m" if result == "PASS" else ("\033[2m" if result.startswith("SKIPPED") else "\033[31m")
        print(f"  {lang:<{width}}  {colour}{result}\033[0m")
    bad = ("FAIL", "SKIPPED") if STRICT else ("FAIL",)
    return 1 if any(r.startswith(bad) for r in results.values()) else 0


if __name__ == "__main__":
    if os.name == "nt":
        os.system("")  # ANSI colours
    sys.exit(main())
