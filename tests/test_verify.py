"""Tests for baysoz-hooksign verify — Baysöz Labs <baysozlabs@proton.me>."""


from baysoz_hooksign.crypto import hmac_hex
from baysoz_hooksign.models import Case
from baysoz_hooksign.verify import verify_case


def test_verify_case_github_from_headers():
    secret = "whsec_test_1234567890"
    body = b"{}"
    sig = "sha256=" + hmac_hex(secret, body, "sha256")
    case = Case(
        profile="github-sha256",
        secret=secret,
        body=body,
        headers={"X-Hub-Signature-256": sig},
    )
    res = verify_case(case)
    assert res.valid is True


def test_verify_case_slack_timestamp_from_header():
    secret = "whsec_test_1234567890"
    body = b"{}"
    ts = 1700000000
    sig = "v0=" + hmac_hex(secret, f"v0:{ts}:".encode() + body, "sha256")
    case = Case(
        profile="slack-v0",
        secret=secret,
        body=body,
        headers={"X-Slack-Signature": sig, "X-Slack-Request-Timestamp": str(ts)},
        now=1700000001,
        tolerance_seconds=300,
    )
    res = verify_case(case)
    assert res.valid is True


def test_case_from_dict_body_bytes_b64():
    raw = {"profile": "github-sha256", "secret": "whsec_test_1234567890", "body_bytes_b64": "aGVsbG8="}
    case = Case.from_dict(raw)
    assert case.body == b"hello"


def test_case_from_dict_rejects_bad_shape():
    bads = [
        "not-a-dict",
        {"profile": "", "secret": "x", "body": "y"},
        {"profile": "github-sha256", "secret": "", "body": "y"},
        {"profile": "github-sha256", "secret": "x"},
        {"profile": "github-sha256", "secret": "x", "body": 1},
        {"profile": "github-sha256", "secret": "x", "body": "y", "headers": []},
        {"profile": "github-sha256", "secret": "x", "body": "y", "tolerance_seconds": -1},
        {"profile": "github-sha256", "secret": "x", "body_bytes_b64": "!!!"},
    ]
    for bad in bads:
        try:
            Case.from_dict(bad)  # type: ignore[arg-type]
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad!r}")


def test_case_header_case_insensitive():
    case = Case(profile="github-sha256", secret="whsec_test_1234567890", body=b"x", headers={"X-Test": "1"})
    assert case.header("x-test") == "1"
    assert case.header("X-TEST") == "1"
    assert case.header("missing") is None
