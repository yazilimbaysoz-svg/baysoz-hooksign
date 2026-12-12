"""Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from .models import Case, VerificationResult
from .profiles import PROFILE_SPECS, verify


def _signature_for_case(case: Case) -> str | None:
    if case.signature is not None:
        return case.signature
    spec = PROFILE_SPECS.get(case.profile)
    if spec and spec.signature_header:
        return case.header(spec.signature_header)
    # common fallbacks
    for name in ("X-Hub-Signature-256", "Stripe-Signature", "X-Slack-Signature", "X-Signature"):
        v = case.header(name)
        if v is not None:
            return v
    return None


def _timestamp_for_case(case: Case) -> int | None:
    if case.timestamp is not None:
        return case.timestamp
    if case.profile == "slack-v0":
        raw = case.header("X-Slack-Request-Timestamp")
        if raw is None:
            return None
        try:
            return int(raw.strip())
        except ValueError:
            return None
    return None


def verify_case(case: Case) -> VerificationResult:
    sig = _signature_for_case(case)
    ts = _timestamp_for_case(case)
    return verify(
        case.profile,
        secret=case.secret,
        body=case.body,
        signature=sig,
        timestamp=ts,
        now=case.now,
        tolerance_seconds=case.tolerance_seconds,
    )
