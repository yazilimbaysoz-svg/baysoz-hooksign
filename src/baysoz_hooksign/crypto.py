"""Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Literal

HashName = Literal["sha1", "sha256", "sha512"]


def _hashlib_name(name: HashName) -> str:
    if name not in ("sha1", "sha256", "sha512"):
        raise ValueError(f"unsupported hash: {name}")
    return name


def hmac_hex(secret: str | bytes, message: bytes, hash_name: HashName = "sha256") -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest = hmac.new(key, message, _hashlib_name(hash_name))
    return digest.hexdigest()


def hmac_b64(secret: str | bytes, message: bytes, hash_name: HashName = "sha256") -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest = hmac.new(key, message, _hashlib_name(hash_name)).digest()
    return base64.b64encode(digest).decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    # Compare as UTF-8 bytes; callers should normalize case/encoding before.
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def normalize_hex(value: str) -> str:
    v = value.strip()
    # Accept common prefixes like sha256=...
    if "=" in v:
        v = v.split("=", 1)[1]
    return v.lower()


def is_hex(value: str) -> bool:
    v = normalize_hex(value)
    if len(v) == 0 or len(v) % 2 != 0:
        return False
    try:
        int(v, 16)
    except ValueError:
        return False
    return True
