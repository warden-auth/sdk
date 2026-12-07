"""Writes vectors.txt for crypto_test.cpp: SHA-2 across block boundaries, Ed25519 signatures
(random keys plus RFC 8032 test 1). `python gen_vectors.py [out]`."""

import hashlib
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "vectors.txt")
hx = lambda b: b.hex() or "-"  # noqa: E731
lines = []
for n in [0, 1, 55, 56, 63, 64, 111, 112, 127, 128, 129, 300, 1000]:
    m = os.urandom(n)
    lines.append(f"hash {hx(m)} {hashlib.sha256(m).hexdigest()} {hashlib.sha512(m).hexdigest()}")
for i in range(8):
    key = Ed25519PrivateKey.generate()
    m = os.urandom(i * 53)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    lines.append(f"sig {pub.hex()} {key.sign(m).hex()} {hx(m)}")
lines.append(
    "sig d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a "
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b -"
)
with open(out, "w") as f:
    f.write("\n".join(lines) + "\n")
