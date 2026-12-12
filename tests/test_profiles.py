"""Tests for baysoz-hooksign profiles — Baysöz Labs <baysozlabs@proton.me>."""

from baysoz_hooksign.crypto import hmac_hex
from baysoz_hooksign.profiles import verify


SECRET = "whsec_test_1234567890"
BODY = b'{"id":"evt_1","type":"invoice.paid"}'
TS = 1700000000
NOW = 1700000100


def test_github_valid():
    sig = "sha256=" + hmac_hex(SECRET, BODY, "sha256")
    r = verify("github-sha256", secret=SECRET, body=BODY, signature=sig)
    assert r.valid is True
    assert r.reason == "ok"


def test_github_invalid_signature():
    sig = "sha256=" + ("00" * 32)
    r = verify("github-sha256", secret=SECRET, body=BODY, signature=sig)
    assert r.valid is False
    assert r.reason == "signature mismatch"


def test_github_missing_prefix():
    sig = hmac_hex(SECRET, BODY, "sha256")
    r = verify("github-sha256", secret=SECRET, body=BODY, signature=sig)
    assert r.valid is False
    assert "sha256=" in r.reason


def test_github_missing_header():
    r = verify("github-sha256", secret=SECRET, body=BODY, signature=None)
    assert r.valid is False


def test_github_tampered_body():
    sig = "sha256=" + hmac_hex(SECRET, BODY, "sha256")
    r = verify("github-sha256", secret=SECRET, body=BODY + b" ", signature=sig)
    assert r.valid is False


def test_stripe_valid():
    payload = f"{TS}.".encode() + BODY
    sig = f"t={TS},v1={hmac_hex(SECRET, payload, 'sha256')}"
    r = verify("stripe-v1", secret=SECRET, body=BODY, signature=sig, timestamp=TS, now=NOW, tolerance_seconds=300)
    assert r.valid is True


def test_stripe_replay_too_old():
    payload = f"{TS}.".encode() + BODY
    sig = f"t={TS},v1={hmac_hex(SECRET, payload, 'sha256')}"
    r = verify(
        "stripe-v1", secret=SECRET, body=BODY, signature=sig, timestamp=TS, now=TS + 301, tolerance_seconds=300
    )
    assert r.valid is False
    assert "too old" in r.reason


def test_stripe_future_timestamp():
    payload = f"{TS}.".encode() + BODY
    sig = f"t={TS},v1={hmac_hex(SECRET, payload, 'sha256')}"
    r = verify(
        "stripe-v1", secret=SECRET, body=BODY, signature=sig, timestamp=TS, now=TS - 301, tolerance_seconds=300
    )
    assert r.valid is False
    assert "future" in r.reason


def test_stripe_missing_v1():
    r = verify(
        "stripe-v1", secret=SECRET, body=BODY, signature=f"t={TS}", timestamp=TS, now=NOW, tolerance_seconds=300
    )
    assert r.valid is False
    assert "v1" in r.reason


def test_stripe_missing_t():
    r = verify(
        "stripe-v1", secret=SECRET, body=BODY, signature="v1=abc", timestamp=None, now=NOW, tolerance_seconds=300
    )
    assert r.valid is False
    assert "t=" in r.reason


def test_stripe_ambiguous_timestamp():
    payload = f"{TS}.".encode() + BODY
    v1 = hmac_hex(SECRET, payload, "sha256")
    sig = f"t={TS},t={TS+1},v1={v1}"
    r = verify("stripe-v1", secret=SECRET, body=BODY, signature=sig, now=NOW, tolerance_seconds=500)
    assert r.valid is False
    assert "ambiguous" in r.reason


def test_stripe_timestamp_arg_mismatch():
    payload = f"{TS}.".encode() + BODY
    sig = f"t={TS},v1={hmac_hex(SECRET, payload, 'sha256')}"
    r = verify(
        "stripe-v1", secret=SECRET, body=BODY, signature=sig, timestamp=TS + 1, now=NOW, tolerance_seconds=300
    )
    assert r.valid is False
    assert "does not match" in r.reason


def test_slack_valid():
    base = f"v0:{TS}:".encode() + BODY
    sig = "v0=" + hmac_hex(SECRET, base, "sha256")
    r = verify(
        "slack-v0", secret=SECRET, body=BODY, signature=sig, timestamp=TS, now=NOW, tolerance_seconds=300
    )
    assert r.valid is True


def test_slack_missing_prefix():
    base = f"v0:{TS}:".encode() + BODY
    sig = hmac_hex(SECRET, base, "sha256")
    r = verify(
        "slack-v0", secret=SECRET, body=BODY, signature=sig, timestamp=TS, now=NOW, tolerance_seconds=300
    )
    assert r.valid is False


def test_slack_missing_timestamp():
    base = f"v0:{TS}:".encode() + BODY
    sig = "v0=" + hmac_hex(SECRET, base, "sha256")
    r = verify(
        "slack-v0", secret=SECRET, body=BODY, signature=sig, timestamp=None, now=NOW, tolerance_seconds=300
    )
    assert r.valid is False
    assert "missing timestamp" in r.reason


def test_slack_replay():
    base = f"v0:{TS}:".encode() + BODY
    sig = "v0=" + hmac_hex(SECRET, base, "sha256")
    r = verify(
        "slack-v0", secret=SECRET, body=BODY, signature=sig, timestamp=TS, now=TS + 9999, tolerance_seconds=300
    )
    assert r.valid is False


def test_generic_hex_valid():
    sig = hmac_hex(SECRET, BODY, "sha256")
    r = verify("generic-hmac-sha256-hex", secret=SECRET, body=BODY, signature=sig)
    assert r.valid is True


def test_generic_hex_invalid():
    r = verify("generic-hmac-sha256-hex", secret=SECRET, body=BODY, signature="00")
    assert r.valid is False


def test_generic_base64_valid():
    from baysoz_hooksign.crypto import hmac_b64
    sig = hmac_b64(SECRET, BODY, "sha256")
    r = verify("generic-hmac-sha256-base64", secret=SECRET, body=BODY, signature=sig)
    assert r.valid is True


def test_generic_base64_invalid_shape():
    r = verify("generic-hmac-sha256-base64", secret=SECRET, body=BODY, signature="not@@base64")
    assert r.valid is False
    assert "base64" in r.reason


def test_unsupported_profile():
    r = verify("nope", secret=SECRET, body=BODY, signature="x")
    assert r.valid is False
    assert "unsupported" in r.reason


def test_empty_secret_rejected():
    r = verify("github-sha256", secret="", body=BODY, signature="sha256=abc")
    assert r.valid is False
    assert "secret" in r.reason
