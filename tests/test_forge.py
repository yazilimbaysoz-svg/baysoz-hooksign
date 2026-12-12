"""Tests for baysoz-hooksign forge — Baysöz Labs <baysozlabs@proton.me>."""

import pytest

from baysoz_hooksign.forge import forge
from baysoz_hooksign.profiles import verify

SECRET = "whsec_test_1234567890"
BODY = b'{"id":"evt_1","type":"invoice.paid"}'
TS = 1700000000
NOW = 1700000100


def test_forge_github_roundtrip():
    forged = forge("github-sha256", secret=SECRET, body=BODY)
    r = verify("github-sha256", secret=SECRET, body=BODY, signature=forged.signature)
    assert r.valid is True
    assert forged.signature.startswith("sha256=")


def test_forge_stripe_roundtrip():
    forged = forge("stripe-v1", secret=SECRET, body=BODY, timestamp=TS)
    r = verify(
        "stripe-v1",
        secret=SECRET,
        body=BODY,
        signature=forged.signature,
        timestamp=TS,
        now=NOW,
        tolerance_seconds=300,
    )
    assert r.valid is True
    assert f"t={TS}" in forged.signature
    assert "v1=" in forged.signature


def test_forge_slack_roundtrip():
    forged = forge("slack-v0", secret=SECRET, body=BODY, timestamp=TS)
    r = verify(
        "slack-v0",
        secret=SECRET,
        body=BODY,
        signature=forged.signature,
        timestamp=TS,
        now=NOW,
        tolerance_seconds=300,
    )
    assert r.valid is True
    assert forged.signature.startswith("v0=")


def test_forge_generic_hex_roundtrip():
    forged = forge("generic-hmac-sha256-hex", secret=SECRET, body=BODY)
    r = verify("generic-hmac-sha256-hex", secret=SECRET, body=BODY, signature=forged.signature)
    assert r.valid is True


def test_forge_generic_base64_roundtrip():
    forged = forge("generic-hmac-sha256-base64", secret=SECRET, body=BODY)
    r = verify("generic-hmac-sha256-base64", secret=SECRET, body=BODY, signature=forged.signature)
    assert r.valid is True


def test_forge_rejects_unknown_profile():
    with pytest.raises(ValueError):
        forge("nope", secret=SECRET, body=BODY)


def test_forge_rejects_empty_secret():
    with pytest.raises(ValueError):
        forge("github-sha256", secret="", body=BODY)


def test_forge_stripe_requires_timestamp():
    with pytest.raises(ValueError):
        forge("stripe-v1", secret=SECRET, body=BODY)


def test_forge_slack_requires_timestamp():
    with pytest.raises(ValueError):
        forge("slack-v0", secret=SECRET, body=BODY)


def test_forge_deterministic():
    a = forge("github-sha256", secret=SECRET, body=BODY)
    b = forge("github-sha256", secret=SECRET, body=BODY)
    assert a.signature == b.signature
