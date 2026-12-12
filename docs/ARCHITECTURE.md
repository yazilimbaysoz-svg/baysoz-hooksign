# Architecture — baysoz-hooksign

**Baysöz Labs** <baysozlabs@proton.me>

## Overview

`baysoz-hooksign` is a small, deterministic offline oracle for webhook signature verification. It is structured as a pure-Python library with a thin CLI.

```
+-------------------+      +--------------------+
|      CLI          | ---> |   verify / forge   |
|  (argparse)       |      |   audit / sarif    |
+-------------------+      +--------------------+
          |                         |
          v                         v
+-------------------+      +--------------------+
|   Case loader     |      |   Profiles         |
| (JSON -> Case)    |      | github/stripe/slack|
+-------------------+      | generic-hmac       |
          |                +--------------------+
          v                         |
+-------------------+               v
|   Models          |      +--------------------+
| Case/Finding/     |      |   Crypto           |
| VerificationResult|      | hmac/sha256/       |
+-------------------+      | const-compare      |
                           +--------------------+
```

## Modules

- `models.py` — Typed data models: `Case`, `Finding`, `VerificationResult`, `Severity`, `Verdict`. Includes strict JSON parsing/validation.
- `crypto.py` — Primitive operations: HMAC-SHA256 hex/base64, SHA-256 hex, constant-time comparison, hex normalization. No external crypto deps.
- `profiles.py` — Profile registry and verifiers. Each profile defines canonical signing string construction and header parsing.
- `verify.py` — Case-to-profile adapter. Extracts signature/timestamp from case fields or headers and delegates to profile verifier.
- `forge.py` — Authorized signature generator for known-secret test cases. Uses same signing primitives as verifier (round-trip property).
- `audit.py` — Static rule engine over `Case`. Emits `Finding` records (HSxxx rules) for weak secrets, replay gaps, malformed signatures, risky tolerance.
- `sarif.py` — SARIF 2.1.0 emitter mapping findings to rules/results.
- `cli.py` — Argparse CLI with `verify`, `forge`, `audit`, `profiles`, `selftest`.

## Data Flow

### Verify
1. CLI loads JSON case -> `Case.from_dict` validates types/shape.
2. `verify_case` resolves signature/timestamp from explicit field or profile header.
3. Profile verifier reconstructs the signed payload and computes expected HMAC.
4. Constant-time compare yields `VerificationResult`.

### Forge
1. CLI takes profile/secret/body/timestamp.
2. `forge` constructs canonical signed payload per profile.
3. Returns signature string in provider-native format.

### Audit
1. `audit_case` evaluates rule set against the case.
2. Rules return `Finding` objects with severity and evidence.
3. CLI renders text/JSON/SARIF and applies `--fail-on` threshold.

## Trust / Security Boundaries

- **Untrusted input**: case JSON, header values, signature strings, body bytes. All parsed with explicit type checks; invalid base64/hex/timestamps are rejected.
- **Secret handling**: secrets are only used in-memory for HMAC computation; never logged. CLI accepts secret as argument for local authorized use (documented).
- **No network / no filesystem side effects** except explicit user-requested read/write.
- **No dynamic code execution**: no `eval`, no `exec`, no deserialization beyond JSON.

## Determinism

- No randomness, no clocks (caller supplies `now`).
- JSON output uses stable structure; SARIF includes stable rule IDs.
- Same input => same output.

## Extension Points

New profiles can be added by:
1. Adding a `ProfileSpec` in `profiles.py`.
2. Implementing a `verify_<name>` function.
3. Adding a forge branch in `forge.py`.
4. Adding tests/vectors.

## Quality Gates

- `pytest` for behavior and regressions.
- `ruff` (E,F,W,S,B) for lint/style/bugbear/security rules.
- `semgrep --config p/default --error` for static security patterns.

---
*Baysöz Labs <baysozlabs@proton.me>*
