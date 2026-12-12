# Market Research — baysoz-hooksign

**Author:** Baysöz Labs <baysozlabs@proton.me>  
**Date:** 2026-12-12  
**Domain:** AppSec / Red Team / Webhook Trust Boundary Verification

## Problem

Webhooks are the highest-volume machine-to-machine trust boundary on the modern internet: payment processors (Stripe), source control (GitHub), chatops (Slack), CI/CD systems, and SaaS platforms all push unauthenticated-looking HTTP POSTs into production handlers. The only thing preventing forgery is correct HMAC verification — and real-world implementations routinely get it wrong.

Common failure classes observed in bug bounty reports and incident postmortems:

- **Missing verification**: handler accepts any POST (fail-open).
- **Wrong comparison**: non-constant-time compare leaks timing or accepts partial matches in some languages.
- **Body re-encoding**: JSON re-serialization breaks byte-exact signatures (GitHub/Stripe class).
- **Replay acceptance**: valid signatures are replayed indefinitely because timestamp tolerance is missing or too wide.
- **Prefix/confusion bugs**: accepting `sha1=` where `sha256=` is required, or ignoring the `v0=`/`v1=` scheme prefix.
- **Secret hygiene**: default/short secrets committed in env templates.
- **Parser ambiguity**: duplicated `t=` timestamps or malformed signature headers handled permissively.

These are not theoretical. Stripe, GitHub, Slack, Shopify, Twilio, and Dropbox all publish signature schemes precisely because naive verification fails. Yet most teams have no offline, deterministic way to red-team their verification logic before deployment.

## Ecosystem Gap (2026)

| Existing tool | What it does | Gap |
|---|---|---|
| Provider SDKs (stripe-node, etc.) | Verify inside the app runtime | Not an offline oracle; can't audit configs or generate adversarial cases; language-locked |
| `gh webhook` / Stripe CLI | Send test events | Requires accounts/network; not a verification oracle or CI gate |
| Generic HMAC calculators | Compute a hash | No profile awareness, no replay checks, no audit rules, no SARIF |
| Burp/ZAP plugins | Intercept/modify traffic | Heavy, interactive, not CI-friendly, no deterministic case format |
| Prompt-injection scanners (trending) | LLM input security | Different threat class; no webhook crypto verification |

There is no small, offline, deterministic CLI that:
1. Verifies webhook signatures across real provider profiles.
2. Forges valid signatures for authorized red-team test harnesses (given a known secret).
3. Audits a case for replay/misconfiguration risk.
4. Emits SARIF for CI gating.
5. Runs with zero network, zero heavy services, zero API keys.

## Why This Is Needed Now

- **Webhook attack surface growth**: AI agents, GitOps, and event-driven architectures multiply webhook endpoints.
- **Supply-chain incidents**: forged CI/CD webhooks (GitHub Actions, artifact registries) are a concrete lateral-movement path.
- **Compliance pressure**: SOC2/ISO evidence increasingly asks for proof of webhook authenticity controls.
- **Red-team repeatability**: teams need deterministic fixtures that prove a receiver rejects tampered/replayed payloads.

## Product Decision

`baysoz-hooksign` is a Python 3.13+ offline CLI/library that provides:

- **Verify**: profile-aware signature verification (GitHub SHA-256, Stripe v1, Slack v0, generic HMAC-SHA256 hex/base64).
- **Forge**: generate valid signatures for known-secret test cases (authorized defensive use).
- **Audit**: static rules for weak secrets, missing replay protection, malformed headers, and risky tolerance.
- **SARIF**: CI gate output (SARIF 2.1.0).
- **Selftest**: built-in deterministic vectors for trust bootstrapping.

## Non-Goals

- No network calls, no webhook delivery.
- No secret brute forcing or cracking.
- No provider account integration.
- No heavy dependencies.

## Target Users

- AppSec engineers validating webhook handlers before release.
- Red teams building reproducible forgery/replay proofs-of-concept against authorized targets.
- Platform teams gating CI on webhook verification hygiene.
- SDK/ middleware authors testing cross-language parity.

## Success Criteria

- Deterministic outputs for identical inputs.
- Zero false "valid" on tampered/replayed vectors in test suite.
- Runs offline in <1s on CI.
- Clear SARIF for code-scanning ingestion.
- Actionable audit findings mapped to concrete misconfigurations.

---
*Baysöz Labs <baysozlabs@proton.me>*
