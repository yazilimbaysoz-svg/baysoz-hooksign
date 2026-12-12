# baysoz-hooksign

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-hooksign/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-hooksign/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a66c2)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Baysöz Labs](https://img.shields.io/badge/made%20by-Bays%C3%B6z%20Labs-111111)](https://github.com/yazilimbaysoz-svg)

**Offline webhook signature verification, forgery, and adversarial replay oracle for red teams.**

`baysoz-hooksign` is a deterministic, zero-network CLI/library by **Baysöz Labs** (`baysozlabs@proton.me`) that helps AppSec and red-team engineers verify webhook signature implementations, generate authorized known-secret test signatures, audit dangerous misconfigurations, and emit SARIF 2.1.0 gates for CI.

It targets a real production gap: webhook receivers often fail open on missing prefixes, wrong body encoding, non-constant-time comparisons, or missing replay windows. `hooksign` makes those failure modes testable offline.

## Why

- Webhooks are unauthenticated HTTP until signatures are verified correctly.
- Provider SDKs verify inside app runtimes; they don't give you an offline red-team oracle or CI audit gate.
- Teams need deterministic fixtures for "valid", "tampered", and "replayed" cases.
- Security reviews need machine-readable evidence (SARIF) for signature/replay controls.

See [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md) for ecosystem analysis.

## Features

- **Verify** signatures for real-world profiles:
  - `github-sha256` (`X-Hub-Signature-256: sha256=<hex>`)
  - `stripe-v1` (`Stripe-Signature: t=<ts>,v1=<hex>` with replay tolerance)
  - `slack-v0` (`X-Slack-Signature: v0=<hex>` over `v0:<ts>:<body>`)
  - `generic-hmac-sha256-hex`
  - `generic-hmac-sha256-base64`
- **Forge** valid signatures for known-secret authorized testing (no secret cracking).
- **Audit** cases for risky configs (weak/default secrets, missing replay checks, malformed headers, oversized tolerance).
- **SARIF 2.1.0** output for CI/code-scanning gates.
- **Self-test** with deterministic built-in vectors.
- **Zero network, zero heavy services, zero external APIs.**

## Install

```bash
uv venv
uv pip install -e .
```

Or run without installing from source:

```bash
uv run hooksign --help
```

## Quick Start

Create a case file (`case.json`):

```json
{
  "name": "github-payment-webhook",
  "profile": "github-sha256",
  "secret": "whsec_test_1234567890",
  "body": "{\"id\":\"evt_1\",\"type\":\"invoice.paid\"}",
  "headers": {
    "X-Hub-Signature-256": "sha256=<put-signature-here>"
  }
}
```

Forge a valid signature for an authorized local test:

```bash
hooksign forge --profile github-sha256 --secret "whsec_test_1234567890" --body '{"id":"evt_1","type":"invoice.paid"}'
```

Verify a case:

```bash
hooksign verify case.json
```

Audit for misconfiguration risk:

```bash
hooksign audit case.json --format text
```

Emit SARIF for CI:

```bash
hooksign audit case.json --format sarif --output hooksign.sarif --fail-on high
```

## Real CLI Output

```text
$ hooksign --version
baysoz-hooksign 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>
```

```text
$ hooksign --help
usage: hooksign [-h] [--version] {verify,forge,audit,profiles,selftest} ...

Offline webhook signature verification, forgery, and adversarial replay oracle. Built by Baysöz Labs <baysozlabs@proton.me>.

positional arguments:
  {verify,forge,audit,profiles,selftest}
    verify              Verify a webhook signature from a JSON case file
    forge               Forge a valid signature for a case (authorized red-team/test use)
    audit               Audit a case JSON for replay/signature misconfiguration risks
    profiles            List supported webhook signature profiles
    selftest            Run a built-in deterministic self-test

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

Built by Baysöz Labs <baysozlabs@proton.me>. https://github.com/yazilimbaysoz-svg/baysoz-hooksign
```

```text
$ hooksign profiles
github-sha256
  header: X-Hub-Signature-256
  timestamp: -
  format: hex(hmac_sha256(secret, body)) prefixed sha256=
  GitHub-style HMAC-SHA256 over raw body with 'sha256=<hex>' header.
stripe-v1
  header: Stripe-Signature
  timestamp: -
  format: hex(hmac_sha256(secret, '{t}.{body}')) with timestamp tolerance
  Stripe-style v1: HMAC-SHA256 over '<timestamp>.<body>' with t=,v1= header.
slack-v0
  header: X-Slack-Signature
  timestamp: X-Slack-Request-Timestamp
  format: hex(hmac_sha256(secret, 'v0:{ts}:{body}')) with timestamp tolerance
  Slack-style v0: HMAC-SHA256 over 'v0:<ts>:<body>' with v0=<hex> header.
generic-hmac-sha256-hex
  header: X-Signature
  timestamp: -
  format: hex(hmac_sha256(secret, body))
  Generic HMAC-SHA256 over raw body, hex signature.
generic-hmac-sha256-base64
  header: X-Signature
  timestamp: -
  format: base64(hmac_sha256(secret, body))
  Generic HMAC-SHA256 over raw body, base64 signature.
```

```text
$ hooksign forge --profile stripe-v1 --secret "whsec_test_1234567890" --body '{"id":"evt_1","type":"invoice.paid"}' --timestamp 1700000000
profile: stripe-v1
signature: t=1700000000,v1=<hex>
timestamp: 1700000000
note: Sign '{t}.{body}' and emit t=,v1= header.
```

```text
$ hooksign selftest
baysoz-hooksign 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>
[PASS] github-sha256 expected=True actual=True reason=ok
[PASS] stripe-v1 expected=True actual=True reason=ok
[PASS] slack-v0 expected=True actual=True reason=ok
[PASS] github-sha256 expected=False actual=False reason=signature mismatch
[PASS] stripe-v1 expected=False actual=False reason=timestamp outside tolerance (too old)
5/5 passed
```

```text
$ hooksign audit bad-case.json --format text --fail-on high
Audit: weak profile=github-sha256 findings=3 ok=False
- [HIGH] HS002 Weak shared secret: Webhook secrets shorter than 16 characters are susceptible to brute force and guessing.
- [LOW] HS014 No built-in replay protection: This profile signs only the body; receivers must add idempotency/replay defenses separately.
- [HIGH] HS020 Missing signature value: No signature was supplied; a receiver that fails open would accept unauthenticated webhooks.
```

## Case Format

```json
{
  "name": "case-name",
  "profile": "stripe-v1",
  "secret": "whsec_...",
  "body": "{\"raw\":\"json\"}",
  "headers": {
    "Stripe-Signature": "t=1700000000,v1=..."
  },
  "timestamp": 1700000000,
  "now": 1700000100,
  "tolerance_seconds": 300,
  "signature": "t=1700000000,v1=..."
}
```

Notes:
- Use `body` for UTF-8 text payloads, or `body_bytes_b64` for exact bytes.
- `signature` can be provided explicitly or read from profile headers.
- `now` is required to evaluate replay tolerance for timestamped profiles.

## Architecture

```mermaid
flowchart TD
    A[Case JSON] --> B[Case Parser / Validator]
    B --> C{Command}
    C -->|verify| D[Profile Verifier]
    C -->|forge| E[Signature Forger]
    C -->|audit| F[Rule Engine HS000-HS042]
    D --> G[Crypto Primitives]
    E --> G
    G --> H[HMAC-SHA256 / constant-time compare]
    F --> I[Findings]
    D --> J[VerificationResult]
    I --> K[Text / JSON / SARIF 2.1.0]
    J --> L[Text / JSON]
```

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security

- Constant-time signature comparison (`hmac.compare_digest`).
- No network calls. No shelling out to untrusted input.
- Strict input validation for case JSON.
- Designed for authorized red-team and defensive testing.

See [SECURITY.md](SECURITY.md).

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uvx semgrep --config p/default --error .
```

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).

## Attribution

Built by **Baysöz Labs**.  
Contact: `baysozlabs@proton.me`  
GitHub: https://github.com/yazilimbaysoz-svg
