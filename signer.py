"""Request signing for the Polymarket US API.

Scheme (from the unofficial polymarket-us SDKs; verify against the first live call):
  message   = <timestamp_ms><METHOD uppercased><path without query string>
  signature = base64( Ed25519(seed).sign(message) )
  headers   = X-PM-Access-Key (key id), X-PM-Timestamp, X-PM-Signature
The secret is base64 that decodes to 32 bytes (seed) or 64 bytes (keypair; first 32 are the seed).
"""

import base64
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load_private_key(secret_b64: str) -> Ed25519PrivateKey:
    raw = base64.b64decode(secret_b64.strip())
    if len(raw) == 64:
        seed = raw[:32]
    elif len(raw) == 32:
        seed = raw
    else:
        # Length only; never include any part of the secret in an error.
        raise ValueError(f"secret decodes to {len(raw)} bytes; expected 32 or 64")
    return Ed25519PrivateKey.from_private_bytes(seed)


def sign_headers(key_id, key, method, path, now_ms=None):
    ts = str(now_ms if now_ms is not None else int(time.time() * 1000))
    message = f"{ts}{method.upper()}{path}".encode("utf-8")
    signature = base64.b64encode(key.sign(message)).decode("ascii")
    return {
        "X-PM-Access-Key": key_id,
        "X-PM-Timestamp": ts,
        "X-PM-Signature": signature,
    }
