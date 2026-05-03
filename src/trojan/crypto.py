"""
crypto.py — Symmetric encryption for payload data.

Uses Fernet (AES-128-CBC + HMAC-SHA256) from the `cryptography` library.
A freshly generated key is embedded in the trojan at build time; the same
key is configured on the receiver so it can decrypt arriving beacons.

All functions are pure — no side effects, fully testable.
"""

from __future__ import annotations

import base64
import json
from cryptography.fernet import Fernet, InvalidToken


def generate_key() -> bytes:
    """Return a fresh Fernet key (URL-safe base64, 32 random bytes)."""
    return Fernet.generate_key()


def encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypt *data* with *key*.  Returns Fernet token bytes."""
    return Fernet(key).encrypt(data)


def decrypt(data: bytes, key: bytes) -> bytes:
    """Decrypt a Fernet token.  Raises ``InvalidToken`` on bad key/tampered data."""
    return Fernet(key).decrypt(data)


def encrypt_dict(payload: dict, key: bytes) -> str:
    """JSON-encode *payload*, encrypt, and return as a base64 string."""
    raw = json.dumps(payload, default=str).encode()
    token = encrypt(raw, key)
    return base64.b64encode(token).decode()


def decrypt_dict(encoded: str, key: bytes) -> dict:
    """Reverse of :func:`encrypt_dict`."""
    token = base64.b64decode(encoded.encode())
    raw = decrypt(token, key)
    return json.loads(raw.decode())
