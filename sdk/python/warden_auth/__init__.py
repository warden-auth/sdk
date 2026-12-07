"""
Warden Python SDK. A single file with no dependencies beyond the Python standard library.

Drop this file next to your script and:

    from warden_auth import Warden
    app = Warden(app_id="...", public_key="...", version="1.0", api_url="https://wardenauth.dev/api/v1")
    app.init()
    app.license("WARDEN-XXXXX-XXXXX-XXXXX")
    print(app.user.username)

Every response is verified against your application's Ed25519 public key, and the
nonce and timestamp are checked, so a fake or tampered auth server is rejected.
If the `cryptography` package happens to be installed it is used for verification;
otherwise a built-in RFC 8032 implementation is used.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional

__all__ = ["Warden", "WardenError", "User", "Subscription"]

MAX_CLOCK_SKEW = 300  # seconds


class WardenError(Exception):
    """Raised when the server rejects a request or a response fails verification."""

    def __init__(self, message: str, response: Optional[dict] = None):
        super().__init__(message)
        self.response = response or {}


# ---------------------------------------------------------------------------
# Ed25519 signature verification (RFC 8032, section 5.1.7)
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _point_add(a: tuple, b: tuple) -> tuple:
    # Extended twisted-Edwards coordinates (X, Y, Z, T).
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % _P
    B = (y1 + x1) * (y2 + x2) % _P
    C = 2 * t1 * t2 * _D % _P
    D = 2 * z1 * z2 % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _scalar_mult(s: int, point: tuple) -> tuple:
    result = (0, 1, 1, 0)  # neutral element
    while s:
        if s & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        s >>= 1
    return result


def _point_equal(a: tuple, b: tuple) -> bool:
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _decode_point(data: bytes) -> Optional[tuple]:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        if sign:
            return None
        x = 0
    else:
        x = pow(x2, (_P + 3) // 8, _P)
        if (x * x - x2) % _P != 0:
            x = x * _SQRT_M1 % _P
        if (x * x - x2) % _P != 0:
            return None
        if (x & 1) != sign:
            x = _P - x
    return (x, y, 1, x * y % _P)


_BASE = _decode_point(
    (4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little")
)


def _ed25519_verify_builtin(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(signature) != 64:
        return False
    A = _decode_point(public_key)
    R = _decode_point(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if A is None or R is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    return _point_equal(_scalar_mult(s, _BASE), _point_add(R, _scalar_mult(h, A)))


def _make_verifier(public_key: bytes):
    """Returns verify(signature, message) -> bool, preferring `cryptography` when installed."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key = Ed25519PublicKey.from_public_bytes(public_key)

        def verify(signature: bytes, message: bytes) -> bool:
            try:
                key.verify(signature, message)
                return True
            except InvalidSignature:
                return False

        return verify
    except ImportError:
        return lambda signature, message: _ed25519_verify_builtin(public_key, signature, message)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


@dataclass
class Subscription:
    name: str
    level: int
    expiry: int
    timeleft: int


@dataclass
class User:
    username: str
    ip: Optional[str]
    hwid: Optional[str]
    createdate: int
    lastlogin: Optional[int]
    subscriptions: list[Subscription] = field(default_factory=list)

    @classmethod
    def from_info(cls, info: dict) -> "User":
        return cls(
            username=info["username"],
            ip=info.get("ip"),
            hwid=info.get("hwid"),
            createdate=info.get("createdate", 0),
            lastlogin=info.get("lastlogin"),
            subscriptions=[
                Subscription(s["subscription"], s["level"], s["expiry"], s["timeleft"]) for s in info.get("subscriptions", [])
            ],
        )


def get_hwid() -> str:
    """A stable, hashed machine identifier."""
    raw = ""
    try:
        if sys.platform == "win32":
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                raw = winreg.QueryValueEx(key, "MachineGuid")[0]
        elif sys.platform == "darwin":
            out = subprocess.check_output(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], text=True)
            raw = next(line.split('"')[-2] for line in out.splitlines() if "IOPlatformUUID" in line)
        else:
            for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                if os.path.exists(path):
                    raw = open(path).read().strip()
                    break
    except Exception:
        raw = ""
    raw = raw or platform.node()
    return hashlib.sha256(f"warden:{raw}".encode()).hexdigest()


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class Warden:
    def __init__(
        self,
        app_id: str,
        public_key: str,
        version: str = "1.0",
        api_url: str = "https://wardenauth.dev/api/v1",
        timeout: float = 15.0,
    ):
        self.app_id = app_id
        self.version = version
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        try:
            self._verify = _make_verifier(bytes.fromhex(public_key))
        except ValueError:
            raise WardenError("Invalid public key. Copy it from the Warden dashboard.")
        self.headers: dict[str, str] = {}  # extra HTTP headers sent with every request
        self.session_id: Optional[str] = None
        self.user: Optional[User] = None
        self.app_info: dict[str, Any] = {}
        self.hwid = get_hwid()

    # -- transport -----------------------------------------------------------

    def _post(self, payload: dict) -> tuple[int, dict, bytes]:
        req = urllib.request.Request(
            self.api_url,
            data=json.dumps(payload).encode(),
            headers={"content-type": "application/json", "user-agent": "warden-python", **self.headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                return res.status, {k.lower(): v for k, v in res.headers.items()}, res.read()
        except urllib.error.HTTPError as e:  # 4xx/5xx still carry a (signed) JSON body
            return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise WardenError(f"Could not reach the Warden server: {getattr(e, 'reason', e)}")

    def _request(self, type_: str, **params: Any) -> dict:
        nonce = secrets.token_hex(16)
        payload = {"type": type_, "app_id": self.app_id, "nonce": nonce, **{k: v for k, v in params.items() if v is not None}}
        if self.session_id and type_ != "init":
            payload["sessionid"] = self.session_id

        status, headers, raw = self._post(payload)
        signature = headers.get("x-warden-signature")
        timestamp = headers.get("x-warden-timestamp")
        if not signature or not timestamp:
            try:
                unsigned = json.loads(raw)
                message = unsigned.get("message") if isinstance(unsigned, dict) else None
            except ValueError:
                message = None
            raise WardenError(message if isinstance(message, str) else f"Unexpected response (HTTP {status})")

        # Verify the exact bytes received (never a re-encoded copy), before trusting anything in them.
        try:
            valid = self._verify(bytes.fromhex(signature), timestamp.encode() + b"." + raw)
        except ValueError:
            valid = False
        if not valid:
            raise WardenError("Response signature is invalid. The server may be spoofed.")
        try:
            skew = abs(time.time() - int(timestamp))
        except ValueError:
            skew = float("inf")
        if skew > MAX_CLOCK_SKEW:
            raise WardenError("Response timestamp is outside the allowed window. Check your system clock.")

        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise WardenError("Malformed response.")
        if data.get("nonce") != nonce:
            raise WardenError("Response nonce mismatch (possible replay).")
        if data.get("success") is not True:
            message = data.get("message")
            raise WardenError(message if isinstance(message, str) else "Request failed", data)
        return data

    def _logged_in(self, data: dict) -> User:
        self.user = User.from_info(data["info"])
        return self.user

    # -- API -----------------------------------------------------------------

    def init(self, file_hash: Optional[str] = None) -> dict:
        data = self._request("init", ver=self.version, hash=file_hash or self.file_hash(), hwid=self.hwid)
        self.session_id = data["sessionid"]
        self.app_info = data.get("appinfo", {})
        return data

    def login(self, username: str, password: str) -> User:
        return self._logged_in(self._request("login", username=username, **{"pass": password}, hwid=self.hwid))

    def register(self, username: str, password: str, key: str, email: Optional[str] = None) -> User:
        return self._logged_in(self._request("register", username=username, **{"pass": password}, key=key, email=email, hwid=self.hwid))

    def license(self, key: str) -> User:
        return self._logged_in(self._request("license", key=key, hwid=self.hwid))

    def upgrade(self, username: str, key: str) -> None:
        self._request("upgrade", username=username, key=key, hwid=self.hwid)

    def check(self) -> bool:
        try:
            self._request("check")
            return True
        except WardenError:
            return False

    def check_blacklist(self) -> bool:
        try:
            self._request("checkblacklist", hwid=self.hwid)
            return True
        except WardenError:
            return False

    def var(self, name: str) -> str:
        return self._request("var", varid=name)["value"]

    def get_var(self, name: str) -> str:
        return self._request("getvar", var=name)["response"]

    def set_var(self, name: str, value: str) -> None:
        self._request("setvar", var=name, data=value)

    def file(self, file_id: str) -> bytes:
        data = self._request("file", fileid=file_id)
        if "contents" in data:
            return base64.b64decode(data["contents"])
        with urllib.request.urlopen(data["url"], timeout=120) as res:  # large files: short-lived signed URL
            return res.read()

    def file_info(self, file_id: str) -> dict:
        """A file's details without downloading it: name, size, sha256, version, and release and
        notes (the release label and notes from the dashboard, or None)."""
        data = self._request("file", fileid=file_id, meta="1")
        return {k: data.get(k) for k in ("name", "size", "sha256", "version", "release", "notes")}

    def webhook(self, web_id: str, params: str = "", body: str = "", content_type: str = "application/json") -> str:
        return self._request("webhook", webid=web_id, params=params, body=body or None, conttype=content_type)["response"]

    def log(self, message: str) -> None:
        self._request("log", message=message, pcuser=os.getenv("USERNAME") or os.getenv("USER"))

    def ban(self, reason: str = "") -> None:
        self._request("ban", reason=reason)

    def tamper(self, kind: str, detail: str = "") -> tuple[str, str]:
        """Report tampering your program detected. kind is "debugger", "tool", "hook" or "modified";
        detail names what was found (e.g. "x64dbg.exe"). Returns (action, message): "continue",
        "refuse" (stop, and show message) or "banned", following the app's tamper setting."""
        data = self._request("tamper", kind=kind, detail=detail, hwid=self.hwid)
        return data.get("action") or "continue", data.get("message") or ""

    def fetch_online(self) -> list[str]:
        return [u["credential"] for u in self._request("fetchonline")["users"]]

    def fetch_stats(self) -> dict:
        self.app_info = self._request("fetchstats")["appinfo"]
        return self.app_info

    def chat_get(self, channel: str) -> list[dict]:
        return self._request("chatget", channel=channel)["messages"]

    def chat_send(self, channel: str, message: str) -> None:
        self._request("chatsend", channel=channel, message=message)

    def logout(self) -> None:
        self._request("logout")
        self.session_id = None
        self.user = None

    @staticmethod
    def file_hash() -> str:
        """SHA-256 of the running script/executable, for the dashboard's hash check."""
        path = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return ""
