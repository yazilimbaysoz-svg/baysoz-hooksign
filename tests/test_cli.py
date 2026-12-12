import json
import subprocess
import sys
from pathlib import Path

from baysoz_hooksign.crypto import hmac_hex


def run_cli(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - test harness invokes local interpreter
        [sys.executable, "-m", "baysoz_hooksign", *args],
        text=True,
        capture_output=True,
        cwd=cwd,
        check=False,
    )


def test_version():
    r = run_cli("--version")
    assert r.returncode == 0
    assert "baysoz-hooksign" in r.stdout
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_help_mentions_baysoz():
    r = run_cli("--help")
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_profiles_json():
    r = run_cli("profiles", "--json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    names = {p["name"] for p in data}
    assert "github-sha256" in names
    assert "stripe-v1" in names


def test_selftest():
    r = run_cli("selftest")
    assert r.returncode == 0
    assert "5/5 passed" in r.stdout
    assert "Baysöz Labs" in r.stdout


def test_verify_valid_case(tmp_path: Path):
    secret = "whsec_test_1234567890"
    body = '{"id":"evt_1"}'
    sig = "sha256=" + hmac_hex(secret, body.encode(), "sha256")
    case = {
        "name": "gh-ok",
        "profile": "github-sha256",
        "secret": secret,
        "body": body,
        "signature": sig,
    }
    p = tmp_path / "case.json"
    p.write_text(json.dumps(case), encoding="utf-8")
    r = run_cli("verify", str(p), "--json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["valid"] is True


def test_verify_invalid_case(tmp_path: Path):
    case = {
        "name": "gh-bad",
        "profile": "github-sha256",
        "secret": "whsec_test_1234567890",
        "body": '{"id":"evt_1"}',
        "signature": "sha256=" + "00" * 32,
    }
    p = tmp_path / "case.json"
    p.write_text(json.dumps(case), encoding="utf-8")
    r = run_cli("verify", str(p), "--json")
    assert r.returncode == 1
    data = json.loads(r.stdout)
    assert data["valid"] is False


def test_forge_json():
    r = run_cli(
        "forge",
        "--profile", "github-sha256",
        "--secret", "whsec_test_1234567890",
        "--body", '{"id":"evt_1"}',
        "--json",
    )
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["profile"] == "github-sha256"
    assert data["signature"].startswith("sha256=")


def test_audit_sarif_output(tmp_path: Path):
    case = {
        "name": "weak",
        "profile": "github-sha256",
        "secret": "short",
        "body": "x",
        "signature": "sha256=" + "11" * 32,
    }
    p = tmp_path / "case.json"
    p.write_text(json.dumps(case), encoding="utf-8")
    out = tmp_path / "out.sarif"
    r = run_cli("audit", str(p), "--format", "sarif", "--output", str(out), "--fail-on", "none")
    assert r.returncode == 0
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "baysoz-hooksign"
    assert sarif["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"


def test_audit_fail_on_high(tmp_path: Path):
    case = {
        "name": "weak",
        "profile": "github-sha256",
        "secret": "short",
        "body": "x",
        "signature": "sha256=" + "11" * 32,
    }
    p = tmp_path / "case.json"
    p.write_text(json.dumps(case), encoding="utf-8")
    r = run_cli("audit", str(p), "--fail-on", "high")
    assert r.returncode == 1
    assert "HS002" in r.stdout
