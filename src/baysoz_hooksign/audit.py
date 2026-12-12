"""Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Case, Finding, Severity
from .profiles import PROFILE_SPECS


@dataclass(frozen=True, slots=True)
class AuditReport:
    findings: list[Finding]

    @property
    def ok(self) -> bool:
        return not any(
            f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM) for f in self.findings
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _add(
    findings: list[Finding],
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    **evidence: object,
) -> None:
    findings.append(Finding(rule_id, severity, title, message, dict(evidence)))


def audit_case(case: Case) -> AuditReport:
    """Static red-team audit of a webhook verification case.

    Flags configurations that are known to cause signature-bypass or replay exposure
    when implemented naively in receivers.
    """
    findings: list[Finding] = []
    profile = case.profile

    if profile not in PROFILE_SPECS:
        _add(
            findings,
            "HS001",
            Severity.HIGH,
            "Unknown signature profile",
            "The profile is not recognized; verification may be custom and error-prone.",
            profile=profile,
        )
        return AuditReport(findings)

    # Secret quality
    if len(case.secret) < 16:
        _add(
            findings,
            "HS002",
            Severity.HIGH,
            "Weak shared secret",
            "Webhook secrets shorter than 16 characters are susceptible to brute force and guessing.",
            secret_length=len(case.secret),
        )
    if case.secret.strip() != case.secret:
        _add(
            findings,
            "HS003",
            Severity.MEDIUM,
            "Secret has surrounding whitespace",
            "Leading/trailing whitespace in secrets causes cross-implementation verification mismatches.",
            secret_length=len(case.secret),
        )
    if case.secret.lower() in {"secret", "changeme", "password", "test", "default"}:
        _add(
            findings,
            "HS004",
            Severity.CRITICAL,
            "Default/placeholder secret",
            "A known placeholder secret allows trivial forgery of webhook signatures.",
        )

    # Timestamp / replay
    if profile in ("stripe-v1", "slack-v0"):
        ts_header = case.header(PROFILE_SPECS[profile].timestamp_header or "")
        if case.timestamp is None and ts_header is None and profile == "slack-v0":
            _add(
                findings,
                "HS010",
                Severity.HIGH,
                "Missing timestamp for replay-protected profile",
                "Profile requires a timestamp; missing timestamp disables replay protection.",
                profile=profile,
            )
        if case.tolerance_seconds > 600:
            _add(
                findings,
                "HS011",
                Severity.MEDIUM,
                "Replay tolerance too large",
                "Tolerance above 600 seconds widens replay window and increases incident impact.",
                tolerance_seconds=case.tolerance_seconds,
            )
        if case.tolerance_seconds == 0:
            _add(
                findings,
                "HS012",
                Severity.LOW,
                "Zero replay tolerance",
                "Zero tolerance can cause false rejects under benign clock skew; confirm this is intentional.",
                tolerance_seconds=case.tolerance_seconds,
            )
        if case.now is None:
            _add(
                findings,
                "HS013",
                Severity.MEDIUM,
                "No verification time provided",
                "Without a trusted 'now' reference, replay protection cannot be evaluated.",
            )
    else:
        _add(
            findings,
            "HS014",
            Severity.INFO,
            "No built-in replay protection",
            "This profile signs only the body; receivers must add idempotency/replay defenses separately.",
            profile=profile,
        )

    # Signature presence / shape
    sig = case.signature
    if sig is None:
        # maybe in headers
        spec = PROFILE_SPECS[profile]
        if spec.signature_header:
            sig = case.header(spec.signature_header)
    if sig is None:
        _add(
            findings,
            "HS020",
            Severity.HIGH,
            "Missing signature value",
            "No signature was supplied; a receiver that fails open would accept unauthenticated webhooks.",
        )
    else:
        if sig != sig.strip():
            _add(
                findings,
                "HS021",
                Severity.MEDIUM,
                "Signature has surrounding whitespace",
                "Whitespace can indicate parsing/copy-paste issues and fragile comparison logic.",
            )
        # prefix checks
        if profile == "github-sha256" and not sig.strip().lower().startswith("sha256="):
            _add(
                findings,
                "HS022",
                Severity.HIGH,
                "GitHub signature missing sha256= prefix",
                "Receivers may accidentally compare against wrong format or accept malformed values.",
            )
        if profile == "slack-v0" and not sig.strip().lower().startswith("v0="):
            _add(
                findings,
                "HS023",
                Severity.HIGH,
                "Slack signature missing v0= prefix",
                "Missing version prefix breaks strict verification and can indicate downgrade confusion.",
            )
        if profile == "stripe-v1":
            if "v1=" not in sig:
                _add(
                    findings,
                    "HS024",
                    Severity.HIGH,
                    "Stripe signature missing v1= component",
                    "Without v1= the receiver cannot verify the payload against the current scheme.",
                )
            if "t=" not in sig:
                _add(
                    findings,
                    "HS025",
                    Severity.HIGH,
                    "Stripe signature missing t= component",
                    "Missing timestamp component disables replay protection.",
                )

    # Body sanity
    if len(case.body) == 0:
        _add(
            findings,
            "HS030",
            Severity.LOW,
            "Empty body",
            "Empty bodies are unusual for signed webhooks; confirm the endpoint expects them.",
        )
    if len(case.body) > 5 * 1024 * 1024:
        _add(
            findings,
            "HS031",
            Severity.MEDIUM,
            "Very large body",
            "Large webhook bodies increase verification cost and can be abused for resource exhaustion.",
            body_size=len(case.body),
        )

    # Dangerous header duplicates (heuristic: look for comma-joined duplicates in values)
    for name, value in case.headers.items():
        if "," in value and name.lower() in {"x-hub-signature-256", "x-slack-signature"}:
            _add(
                findings,
                "HS040",
                Severity.MEDIUM,
                "Signature header contains comma",
                "Comma-separated signature headers can trigger ambiguous parser behavior.",
                header=name,
            )

    # Slack requires timestamp header
    if profile == "slack-v0":
        ts_header = case.header("X-Slack-Request-Timestamp")
        if ts_header is None and case.timestamp is None:
            _add(
                findings,
                "HS041",
                Severity.HIGH,
                "Slack timestamp missing",
                "Slack v0 verification requires X-Slack-Request-Timestamp; missing value blocks replay checks.",
            )
        if ts_header is not None:
            try:
                int(ts_header.strip())
            except ValueError:
                _add(
                    findings,
                    "HS042",
                    Severity.HIGH,
                    "Slack timestamp header is not an integer",
                    "Non-integer timestamps can cause permissive parsing or verification bypasses.",
                    value=ts_header,
                )

    if not findings:
        _add(findings, "HS000", Severity.INFO, "No issues detected", "Static audit found no obvious misconfiguration.")
    return AuditReport(findings)
