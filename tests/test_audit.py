"""Tests for baysoz-hooksign audit — Baysöz Labs <baysozlabs@proton.me>."""

from baysoz_hooksign.audit import audit_case
from baysoz_hooksign.models import Case, Severity


def _ids(report):
    return {f.rule_id for f in report.findings}


def test_audit_good_github_case():
    case = Case(
        profile="github-sha256",
        secret="whsec_test_1234567890",
        body=b'{"ok":true}',
        headers={"X-Hub-Signature-256": "sha256=" + "a" * 64},
        signature="sha256=" + "a" * 64,
        name="good",
    )
    report = audit_case(case)
    # Non-timestamped profiles emit an INFO note about replay (HS014) but no high-risk issues.
    assert "HS014" in _ids(report)
    assert "HS002" not in _ids(report)
    assert report.ok is True


def test_audit_flags_weak_secret():
    case = Case(profile="github-sha256", secret="short", body=b"x", signature="sha256=" + "a" * 64)
    report = audit_case(case)
    assert "HS002" in _ids(report)


def test_audit_flags_default_secret():
    case = Case(profile="github-sha256", secret="changeme", body=b"x", signature="sha256=" + "a" * 64)
    report = audit_case(case)
    assert "HS004" in _ids(report)
    assert any(f.severity == Severity.CRITICAL for f in report.findings)


def test_audit_flags_missing_signature():
    case = Case(profile="github-sha256", secret="whsec_test_1234567890", body=b"x")
    report = audit_case(case)
    assert "HS020" in _ids(report)


def test_audit_flags_missing_sha256_prefix():
    case = Case(profile="github-sha256", secret="whsec_test_1234567890", body=b"x", signature="abcd")
    report = audit_case(case)
    assert "HS022" in _ids(report)


def test_audit_flags_stripe_missing_parts():
    case = Case(profile="stripe-v1", secret="whsec_test_1234567890", body=b"x", signature="nope", timestamp=1, now=2)
    report = audit_case(case)
    ids = _ids(report)
    assert "HS024" in ids
    assert "HS025" in ids


def test_audit_flags_large_replay_window():
    case = Case(
        profile="stripe-v1",
        secret="whsec_test_1234567890",
        body=b"x",
        signature="t=1,v1=" + "a" * 64,
        timestamp=1,
        now=2,
        tolerance_seconds=3600,
    )
    report = audit_case(case)
    assert "HS011" in _ids(report)


def test_audit_flags_missing_now_for_replay_profile():
    case = Case(
        profile="stripe-v1",
        secret="whsec_test_1234567890",
        body=b"x",
        signature="t=1,v1=" + "a" * 64,
        timestamp=1,
        now=None,
        tolerance_seconds=300,
    )
    report = audit_case(case)
    assert "HS013" in _ids(report)


def test_audit_slack_missing_timestamp_header():
    case = Case(
        profile="slack-v0",
        secret="whsec_test_1234567890",
        body=b"x",
        signature="v0=" + "a" * 64,
        timestamp=None,
        now=10,
    )
    report = audit_case(case)
    assert "HS041" in _ids(report)


def test_audit_unknown_profile():
    case = Case(profile="mystery", secret="whsec_test_1234567890", body=b"x", signature="x")
    report = audit_case(case)
    assert "HS001" in _ids(report)


def test_audit_flags_non_timestamp_profile_info():
    case = Case(profile="generic-hmac-sha256-hex", secret="whsec_test_1234567890", body=b"x", signature="a" * 64)
    report = audit_case(case)
    assert "HS014" in _ids(report)
