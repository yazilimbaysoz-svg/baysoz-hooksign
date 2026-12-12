from __future__ import annotations

from typing import Any

from . import __version__
from .models import Finding, Severity

_SEVERITY_TO_SARIF = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_TO_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


def to_sarif(findings: list[Finding], *, source_name: str = "hooksign-case") -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.title},
                "defaultConfiguration": {"level": _SEVERITY_TO_SARIF[f.severity]},
                "properties": {
                    "security-severity": _SEVERITY_TO_SCORE[f.severity],
                    "tags": ["security", "webhook", "signature", "appsec-redteam"],
                },
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SEVERITY_TO_SARIF[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": source_name},
                        }
                    }
                ],
                "properties": {"evidence": f.evidence},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-hooksign",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-hooksign",
                        "organization": "Baysöz Labs",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
