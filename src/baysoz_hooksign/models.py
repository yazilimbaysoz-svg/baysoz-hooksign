"""Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(str, Enum):
    PASS = "pass"  # noqa: S105 - enum value, not a password
    FAIL = "fail"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass(frozen=True, slots=True)
class VerificationResult:
    valid: bool
    profile: str
    reason: str
    computed_signature: str | None = None
    expected_signature: str | None = None
    timestamp: int | None = None
    now: int | None = None
    tolerance_seconds: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "profile": self.profile,
            "reason": self.reason,
            "computed_signature": self.computed_signature,
            "expected_signature": self.expected_signature,
            "timestamp": self.timestamp,
            "now": self.now,
            "tolerance_seconds": self.tolerance_seconds,
        }


@dataclass(slots=True)
class Case:
    profile: str
    secret: str
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)
    timestamp: int | None = None
    now: int | None = None
    tolerance_seconds: int = 300
    signature: str | None = None
    name: str = "case"

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Case":
        if not isinstance(data, dict):
            raise ValueError("case must be a JSON object")
        profile = data.get("profile")
        secret = data.get("secret")
        if not isinstance(profile, str) or not profile:
            raise ValueError("case.profile must be a non-empty string")
        if not isinstance(secret, str) or not secret:
            raise ValueError("case.secret must be a non-empty string")
        body: bytes
        if "body_bytes_b64" in data:
            import base64

            raw = data["body_bytes_b64"]
            if not isinstance(raw, str):
                raise ValueError("case.body_bytes_b64 must be a string")
            try:
                body = base64.b64decode(raw, validate=True)
            except Exception as exc:  # noqa: BLE001
                raise ValueError(f"case.body_bytes_b64 is invalid base64: {exc}") from exc
        elif "body" in data:
            raw = data["body"]
            if not isinstance(raw, str):
                raise ValueError("case.body must be a string")
            body = raw.encode("utf-8")
        else:
            raise ValueError("case must include 'body' or 'body_bytes_b64'")

        headers_raw = data.get("headers", {})
        if not isinstance(headers_raw, dict):
            raise ValueError("case.headers must be an object")
        headers: dict[str, str] = {}
        for k, v in headers_raw.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError("case.headers keys and values must be strings")
            headers[k] = v

        def _opt_int(name: str) -> int | None:
            val = data.get(name)
            if val is None:
                return None
            if not isinstance(val, int) or isinstance(val, bool):
                raise ValueError(f"case.{name} must be an integer")
            return val

        timestamp = _opt_int("timestamp")
        now = _opt_int("now")
        tolerance = data.get("tolerance_seconds", 300)
        if not isinstance(tolerance, int) or isinstance(tolerance, bool) or tolerance < 0:
            raise ValueError("case.tolerance_seconds must be a non-negative integer")
        signature = data.get("signature")
        if signature is not None and not isinstance(signature, str):
            raise ValueError("case.signature must be a string")
        name = data.get("name", "case")
        if not isinstance(name, str) or not name:
            raise ValueError("case.name must be a non-empty string")
        return Case(
            profile=profile,
            secret=secret,
            body=body,
            headers=headers,
            timestamp=timestamp,
            now=now,
            tolerance_seconds=tolerance,
            signature=signature,
            name=name,
        )

    def header(self, name: str) -> str | None:
        lower = name.lower()
        for k, v in self.headers.items():
            if k.lower() == lower:
                return v
        return None
