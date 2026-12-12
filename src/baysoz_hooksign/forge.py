"""Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from .crypto import hmac_b64, hmac_hex
from .profiles import SUPPORTED_PROFILES


@dataclass(frozen=True, slots=True)
class ForgedSignature:
    profile: str
    signature: str
    timestamp: int | None
    signed_payload: bytes
    note: str

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "signature": self.signature,
            "timestamp": self.timestamp,
            "signed_payload_utf8": self.signed_payload.decode("utf-8", errors="replace"),
            "note": self.note,
        }


def forge(
    profile: str,
    *,
    secret: str,
    body: bytes,
    timestamp: int | None = None,
) -> ForgedSignature:
    """Generate a valid signature for a given profile.

    This is an authorized red-team helper: it demonstrates what an attacker with a
    leaked secret, or a defender building a test harness, can produce. It does not
    guess or brute-force secrets.
    """
    if profile not in SUPPORTED_PROFILES:
        raise ValueError(f"unsupported profile: {profile}")
    if not secret:
        raise ValueError("secret must not be empty")

    if profile == "github-sha256":
        sig = "sha256=" + hmac_hex(secret, body, "sha256")
        return ForgedSignature(profile, sig, None, body, "Sign raw body; header uses sha256= prefix.")

    if profile == "stripe-v1":
        if timestamp is None:
            raise ValueError("stripe-v1 requires timestamp")
        payload = f"{timestamp}.".encode("utf-8") + body
        sig = f"t={timestamp},v1={hmac_hex(secret, payload, 'sha256')}"
        return ForgedSignature(profile, sig, timestamp, payload, "Sign '{t}.{body}' and emit t=,v1= header.")

    if profile == "slack-v0":
        if timestamp is None:
            raise ValueError("slack-v0 requires timestamp")
        payload = f"v0:{timestamp}:".encode("utf-8") + body
        sig = "v0=" + hmac_hex(secret, payload, "sha256")
        return ForgedSignature(profile, sig, timestamp, payload, "Sign 'v0:{ts}:{body}' and emit v0= header.")

    if profile == "generic-hmac-sha256-hex":
        sig = hmac_hex(secret, body, "sha256")
        return ForgedSignature(profile, sig, None, body, "Raw-body HMAC-SHA256, hex encoded.")

    if profile == "generic-hmac-sha256-base64":
        sig = hmac_b64(secret, body, "sha256")
        # ensure canonical base64
        base64.b64decode(sig.encode("ascii"), validate=True)
        return ForgedSignature(profile, sig, None, body, "Raw-body HMAC-SHA256, base64 encoded.")

    raise ValueError(f"unhandled profile: {profile}")
