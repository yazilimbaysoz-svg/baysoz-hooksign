# Security Policy — baysoz-hooksign

**Baysöz Labs** <baysozlabs@proton.me>

## Reporting

Report vulnerabilities privately to **baysozlabs@proton.me**. Include:
- affected version/commit
- reproduction steps
- impact assessment
- suggested fix (if available)

We will acknowledge reports and coordinate a fix before public disclosure when possible.

## Scope

This tool is a defensive/offensive security oracle for **authorized** red-team and engineering use.

In scope:
- parsing bugs leading to incorrect verification results
- signature comparison bypasses
- path/file handling issues in CLI
- SARIF/JSON injection via crafted inputs
- dependency/supply-chain risks

Out of scope:
- social engineering
- issues requiring physical access
- vulnerabilities in third-party systems users test with this tool

## Secure Design Notes

- No network access.
- No `eval`/`exec`/shell interpolation of untrusted input.
- Constant-time HMAC comparison via `hmac.compare_digest`.
- Strict JSON schema validation for case inputs.
- Secrets are not written to disk by the tool; users control CLI arguments.
- Deterministic behavior: no randomness, no implicit clock.

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

---
*Baysöz Labs <baysozlabs@proton.me>*
