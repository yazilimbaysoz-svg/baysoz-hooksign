"""Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass

from .crypto import constant_time_equal, hmac_b64, hmac_hex, normalize_hex
from .models import VerificationResult

# Profiles model real-world webhook verification schemes.
# The goal is defensive red-team auditing: detect weak/forgable verification logic.

SUPPORTED_PROFILES = (
    "github-sha256",
    "stripe-v1",
    "slack-v0",
    "generic-hmac-sha256-hex",
    "generic-hmac-sha256-base64",
)


@dataclass(frozen=True, slots=True)
class ProfileSpec:
    name: str
    description: str
    signature_header: str | None
    timestamp_header: str | None
    signing_format: str


PROFILE_SPECS: dict[str, ProfileSpec] = {
    "github-sha256": ProfileSpec(
        name="github-sha256",
        description="GitHub-style HMAC-SHA256 over raw body with 'sha256=<hex>' header.",
        signature_header="X-Hub-Signature-256",
        timestamp_header=None,
        signing_format="hex(hmac_sha256(secret, body)) prefixed sha256=",
    ),
    "stripe-v1": ProfileSpec(
        name="stripe-v1",
        description="Stripe-style v1: HMAC-SHA256 over '<timestamp>.<body>' with t=,v1= header.",
        signature_header="Stripe-Signature",
        timestamp_header=None,
        signing_format="hex(hmac_sha256(secret, '{t}.{body}')) with timestamp tolerance",
    ),
    "slack-v0": ProfileSpec(
        name="slack-v0",
        description="Slack-style v0: HMAC-SHA256 over 'v0:<ts>:<body>' with v0=<hex> header.",
        signature_header="X-Slack-Signature",
        timestamp_header="X-Slack-Request-Timestamp",
        signing_format="hex(hmac_sha256(secret, 'v0:{ts}:{body}')) with timestamp tolerance",
    ),
    "generic-hmac-sha256-hex": ProfileSpec(
        name="generic-hmac-sha256-hex",
        description="Generic HMAC-SHA256 over raw body, hex signature.",
        signature_header="X-Signature",
        timestamp_header=None,
        signing_format="hex(hmac_sha256(secret, body))",
    ),
    "generic-hmac-sha256-base64": ProfileSpec(
        name="generic-hmac-sha256-base64",
        description="Generic HMAC-SHA256 over raw body, base64 signature.",
        signature_header="X-Signature",
        timestamp_header=None,
        signing_format="base64(hmac_sha256(secret, body))",
    ),
}


def list_profiles() -> list[ProfileSpec]:
    return [PROFILE_SPECS[p] for p in SUPPORTED_PROFILES]


def _parse_kv_header(value: str) -> dict[str, list[str]]:
    # Parses "t=123,v1=abc,v1=def" into { 't': ['123'], 'v1': ['abc','def'] }
    out: dict[str, list[str]] = {}
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            # ignore malformed segment but keep scanning
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not k:
            continue
        out.setdefault(k, []).append(v)
    return out


def _require_timestamp(ts: int | None, now: int | None, tolerance: int, profile: str) -> VerificationResult | None:
    if ts is None:
        return VerificationResult(False, profile, "missing timestamp")
    if now is None:
        return VerificationResult(False, profile, "missing current time for replay check")
    if tolerance < 0:
        return VerificationResult(False, profile, "negative tolerance")
    # Reject wildly future timestamps too (common bypass / clock confusion)
    delta = now - ts
    if delta > tolerance:
        return VerificationResult(
            False,
            profile,
            "timestamp outside tolerance (too old)",
            timestamp=ts,
            now=now,
            tolerance_seconds=tolerance,
        )
    if delta < -tolerance:
        return VerificationResult(
            False,
            profile,
            "timestamp outside tolerance (from future)",
            timestamp=ts,
            now=now,
            tolerance_seconds=tolerance,
        )
    return None


def verify_github_sha256(secret: str, body: bytes, signature_header: str | None) -> VerificationResult:
    profile = "github-sha256"
    if signature_header is None:
        return VerificationResult(False, profile, "missing signature header")
    provided = signature_header.strip()
    if not provided.lower().startswith("sha256="):
        return VerificationResult(False, profile, "signature header must use sha256= prefix")
    expected = hmac_hex(secret, body, "sha256")
    provided_norm = normalize_hex(provided)
    ok = constant_time_equal(provided_norm, expected)
    return VerificationResult(
        ok,
        profile,
        "ok" if ok else "signature mismatch",
        computed_signature=f"sha256={expected}",
        expected_signature=f"sha256={provided_norm}",
    )


def verify_stripe_v1(
    secret: str,
    body: bytes,
    signature_header: str | None,
    *,
    timestamp: int | None,
    now: int | None,
    tolerance_seconds: int,
) -> VerificationResult:
    profile = "stripe-v1"
    if signature_header is None:
        return VerificationResult(False, profile, "missing signature header")
    parsed = _parse_kv_header(signature_header)
    t_values = parsed.get("t", [])
    v1_values = parsed.get("v1", [])
    if not t_values:
        return VerificationResult(False, profile, "missing t= timestamp in signature header")
    if len(t_values) != 1:
        return VerificationResult(False, profile, "ambiguous multiple t= timestamps")
    try:
        ts = int(t_values[0])
    except ValueError:
        return VerificationResult(False, profile, "timestamp is not an integer")
    # Prefer explicit timestamp arg if caller passed one, but it must match header.
    if timestamp is not None and timestamp != ts:
        return VerificationResult(False, profile, "timestamp argument does not match header t=")
    ts_check = _require_timestamp(ts, now, tolerance_seconds, profile)
    if ts_check is not None:
        return ts_check
    if not v1_values:
        return VerificationResult(False, profile, "missing v1= signature")
    signed_payload = f"{ts}.".encode("utf-8") + body
    expected = hmac_hex(secret, signed_payload, "sha256")
    # Accept any matching v1 (Stripe may include multiple during rotation) but flag none-match.
    matched = any(constant_time_equal(normalize_hex(v), expected) for v in v1_values)
    return VerificationResult(
        matched,
        profile,
        "ok" if matched else "signature mismatch",
        computed_signature=expected,
        expected_signature=",".join(v1_values),
        timestamp=ts,
        now=now,
        tolerance_seconds=tolerance_seconds,
    )


def verify_slack_v0(
    secret: str,
    body: bytes,
    signature_header: str | None,
    *,
    timestamp: int | None,
    now: int | None,
    tolerance_seconds: int,
) -> VerificationResult:
    profile = "slack-v0"
    if signature_header is None:
        return VerificationResult(False, profile, "missing signature header")
    if timestamp is None:
        return VerificationResult(False, profile, "missing timestamp")
    ts_check = _require_timestamp(timestamp, now, tolerance_seconds, profile)
    if ts_check is not None:
        return ts_check
    provided = signature_header.strip()
    if not provided.lower().startswith("v0="):
        return VerificationResult(False, profile, "signature header must use v0= prefix")
    base = f"v0:{timestamp}:".encode("utf-8") + body
    expected = hmac_hex(secret, base, "sha256")
    provided_norm = normalize_hex(provided)
    ok = constant_time_equal(provided_norm, expected)
    return VerificationResult(
        ok,
        profile,
        "ok" if ok else "signature mismatch",
        computed_signature=f"v0={expected}",
        expected_signature=f"v0={provided_norm}",
        timestamp=timestamp,
        now=now,
        tolerance_seconds=tolerance_seconds,
    )


def verify_generic_hex(secret: str, body: bytes, signature_header: str | None) -> VerificationResult:
    profile = "generic-hmac-sha256-hex"
    if signature_header is None:
        return VerificationResult(False, profile, "missing signature header")
    expected = hmac_hex(secret, body, "sha256")
    provided_norm = normalize_hex(signature_header)
    ok = constant_time_equal(provided_norm, expected)
    return VerificationResult(
        ok,
        profile,
        "ok" if ok else "signature mismatch",
        computed_signature=expected,
        expected_signature=provided_norm,
    )


def verify_generic_base64(secret: str, body: bytes, signature_header: str | None) -> VerificationResult:
    profile = "generic-hmac-sha256-base64"
    if signature_header is None:
        return VerificationResult(False, profile, "missing signature header")
    expected = hmac_b64(secret, body, "sha256")
    provided = signature_header.strip()
    # Validate base64 shape to avoid confusing errors
    try:
        base64.b64decode(provided.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return VerificationResult(False, profile, "signature is not valid base64")
    ok = constant_time_equal(provided, expected)
    return VerificationResult(
        ok,
        profile,
        "ok" if ok else "signature mismatch",
        computed_signature=expected,
        expected_signature=provided,
    )


def verify(
    profile: str,
    *,
    secret: str,
    body: bytes,
    signature: str | None,
    timestamp: int | None = None,
    now: int | None = None,
    tolerance_seconds: int = 300,
) -> VerificationResult:
    if profile not in PROFILE_SPECS:
        return VerificationResult(False, profile, f"unsupported profile: {profile}")
    if not secret:
        return VerificationResult(False, profile, "secret must not be empty")
    if profile == "github-sha256":
        return verify_github_sha256(secret, body, signature)
    if profile == "stripe-v1":
        return verify_stripe_v1(
            secret, body, signature, timestamp=timestamp, now=now, tolerance_seconds=tolerance_seconds
        )
    if profile == "slack-v0":
        return verify_slack_v0(
            secret, body, signature, timestamp=timestamp, now=now, tolerance_seconds=tolerance_seconds
        )
    if profile == "generic-hmac-sha256-hex":
        return verify_generic_hex(secret, body, signature)
    if profile == "generic-hmac-sha256-base64":
        return verify_generic_base64(secret, body, signature)
    return VerificationResult(False, profile, f"unhandled profile: {profile}")
