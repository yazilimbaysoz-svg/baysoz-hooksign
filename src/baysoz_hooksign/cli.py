from __future__ import annotations

# Built by Baysöz Labs <baysozlabs@proton.me>

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __author__, __email__, __version__
from .audit import audit_case
from .forge import forge
from .models import Case, Severity
from .profiles import SUPPORTED_PROFILES, list_profiles
from .sarif import to_sarif
from .verify import verify_case

BANNER = f"baysoz-hooksign {__version__} — by {__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hooksign",
        description=(
            "Offline webhook signature verification, forgery, and adversarial replay oracle. "
            f"Built by {__author__} <{__email__}>."
        ),
        epilog=f"Built by {__author__} <{__email__}>. https://github.com/yazilimbaysoz-svg/baysoz-hooksign",
    )
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    vp = sub.add_parser("verify", help="Verify a webhook signature from a JSON case file")
    vp.add_argument("case", help="Path to JSON case file")
    vp.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    fp = sub.add_parser("forge", help="Forge a valid signature for a case (authorized red-team/test use)")
    fp.add_argument("--profile", required=True, choices=SUPPORTED_PROFILES, help="Signature profile")
    fp.add_argument("--secret", required=True, help="Shared secret")
    fp.add_argument("--body", required=True, help="Body string to sign")
    fp.add_argument("--body-file", help="Read body bytes from file (overrides --body)")
    fp.add_argument("--timestamp", type=int, help="Timestamp for profiles that require it")
    fp.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    ap = sub.add_parser("audit", help="Audit a case JSON for replay/signature misconfiguration risks")
    ap.add_argument("case", help="Path to JSON case file")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="Output format")
    ap.add_argument("--output", help="Write output to file instead of stdout")
    ap.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="high",
        help="Exit non-zero when findings at or above this severity exist",
    )

    pp = sub.add_parser("profiles", help="List supported webhook signature profiles")
    pp.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    st = sub.add_parser("selftest", help="Run a built-in deterministic self-test")
    st.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    return p


def _load_case(path: str) -> Case:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return Case.from_dict(data)


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _severity_rank(sev: Severity) -> int:
    return {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }[sev]


def _should_fail(findings: list, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = {
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }[fail_on]
    return any(_severity_rank(f.severity) >= _severity_rank(threshold) for f in findings)


def cmd_verify(args: argparse.Namespace) -> int:
    case = _load_case(args.case)
    result = verify_case(case)
    if args.json:
        _emit(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), None)
    else:
        status = "VALID" if result.valid else "INVALID"
        print(f"{status} profile={result.profile} reason={result.reason}")
        if result.computed_signature:
            print(f"  computed: {result.computed_signature}")
        if result.expected_signature:
            print(f"  provided: {result.expected_signature}")
        if result.timestamp is not None:
            print(f"  timestamp={result.timestamp} now={result.now} tolerance={result.tolerance_seconds}s")
    return 0 if result.valid else 1


def cmd_forge(args: argparse.Namespace) -> int:
    body = Path(args.body_file).read_bytes() if args.body_file else args.body.encode("utf-8")
    forged = forge(args.profile, secret=args.secret, body=body, timestamp=args.timestamp)
    if args.json:
        _emit(json.dumps(forged.to_dict(), indent=2, ensure_ascii=False), None)
    else:
        print(f"profile: {forged.profile}")
        print(f"signature: {forged.signature}")
        if forged.timestamp is not None:
            print(f"timestamp: {forged.timestamp}")
        print(f"note: {forged.note}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    case = _load_case(args.case)
    report = audit_case(case)
    if args.format == "json":
        out = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    elif args.format == "sarif":
        out = json.dumps(to_sarif(report.findings, source_name=args.case), indent=2, ensure_ascii=False)
    else:
        lines = [f"Audit: {case.name} profile={case.profile} findings={len(report.findings)} ok={report.ok}"]
        for f in report.findings:
            lines.append(f"- [{f.severity.value.upper()}] {f.rule_id} {f.title}: {f.message}")
        out = "\n".join(lines)
    _emit(out, args.output)
    return 1 if _should_fail(report.findings, args.fail_on) else 0


def cmd_profiles(args: argparse.Namespace) -> int:
    specs = list_profiles()
    if args.json:
        payload = [
            {
                "name": s.name,
                "description": s.description,
                "signature_header": s.signature_header,
                "timestamp_header": s.timestamp_header,
                "signing_format": s.signing_format,
            }
            for s in specs
        ]
        _emit(json.dumps(payload, indent=2, ensure_ascii=False), None)
    else:
        for s in specs:
            print(f"{s.name}")
            print(f"  header: {s.signature_header or '-'}")
            print(f"  timestamp: {s.timestamp_header or '-'}")
            print(f"  format: {s.signing_format}")
            print(f"  {s.description}")
    return 0


def _selftest_payload() -> dict[str, Any]:
    # Deterministic built-in vectors. No network, no randomness.
    body = b'{"id":"evt_123","type":"payment.failed"}'
    secret = "whsec_test_1234567890"  # noqa: S105 - deterministic public test vector
    ts = 1700000000
    now = 1700000100
    vectors = []
    # github
    from .crypto import hmac_hex

    gh_sig = "sha256=" + hmac_hex(secret, body, "sha256")
    vectors.append(("github-sha256", secret, body, gh_sig, None, None, 300, True))
    # stripe
    stripe_payload = f"{ts}.".encode() + body
    stripe_sig = f"t={ts},v1={hmac_hex(secret, stripe_payload, 'sha256')}"
    vectors.append(("stripe-v1", secret, body, stripe_sig, ts, now, 300, True))
    # slack
    slack_payload = f"v0:{ts}:".encode() + body
    slack_sig = "v0=" + hmac_hex(secret, slack_payload, "sha256")
    vectors.append(("slack-v0", secret, body, slack_sig, ts, now, 300, True))
    # tampered
    vectors.append(("github-sha256", secret, body + b"!", gh_sig, None, None, 300, False))
    # replay
    vectors.append(("stripe-v1", secret, body, stripe_sig, ts, ts + 3600, 300, False))

    results = []
    passed = 0
    for profile, sec, b, sig, t, n, tol, expected in vectors:
        res = verify_case(
            Case(
                profile=profile,
                secret=sec,
                body=b,
                signature=sig,
                timestamp=t,
                now=n,
                tolerance_seconds=tol,
            )
        )
        ok = res.valid == expected
        results.append(
            {
                "profile": profile,
                "expected_valid": expected,
                "actual_valid": res.valid,
                "ok": ok,
                "reason": res.reason,
            }
        )
        if ok:
            passed += 1
    return {
        "tool": "baysoz-hooksign",
        "version": __version__,
        "author": __author__,
        "email": __email__,
        "passed": passed,
        "total": len(results),
        "ok": passed == len(results),
        "results": results,
    }


def cmd_selftest(args: argparse.Namespace) -> int:
    payload = _selftest_payload()
    if args.json:
        _emit(json.dumps(payload, indent=2, ensure_ascii=False), None)
    else:
        print(f"{BANNER}")
        for r in payload["results"]:
            mark = "PASS" if r["ok"] else "FAIL"
            print(
                f"[{mark}] {r['profile']} expected={r['expected_valid']} "
                f"actual={r['actual_valid']} reason={r['reason']}"
            )
        print(f"{payload['passed']}/{payload['total']} passed")
    return 0 if payload["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "forge":
            return cmd_forge(args)
        if args.command == "audit":
            return cmd_audit(args)
        if args.command == "profiles":
            return cmd_profiles(args)
        if args.command == "selftest":
            return cmd_selftest(args)
        parser.error(f"unknown command: {args.command}")
        return 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
