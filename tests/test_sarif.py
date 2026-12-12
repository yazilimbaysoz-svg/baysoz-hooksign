from baysoz_hooksign.models import Finding, Severity
from baysoz_hooksign.sarif import to_sarif


def test_sarif_shape():
    findings = [
        Finding("HS002", Severity.HIGH, "Weak secret", "too short", {"secret_length": 3}),
        Finding("HS000", Severity.INFO, "OK", "none", {}),
    ]
    sarif = to_sarif(findings, source_name="case.json")
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-hooksign"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 2
    results = run["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "HS002"
    assert results[0]["level"] == "error"
    assert results[1]["level"] == "note"
