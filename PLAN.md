# Plan — baysoz-hooksign

**Baysöz Labs** <baysozlabs@proton.me>

## Goal
Deliver an offline, deterministic webhook signature verification/red-team oracle with CI-grade outputs.

## Scope (v0.1.0)
- [x] Profile verifiers: GitHub SHA-256, Stripe v1, Slack v0, generic HMAC-SHA256 hex/base64
- [x] Case JSON loader with strict validation
- [x] Signature forge for known-secret authorized testing
- [x] Static audit rules (HS000-HS042) for replay/misconfig risks
- [x] SARIF 2.1.0 output
- [x] CLI: verify/forge/audit/profiles/selftest
- [x] Pytest coverage for crypto, profiles, forge, audit, CLI, SARIF, case parsing
- [x] Ruff + Semgrep clean
- [x] Docs: market research, architecture, security, changelog, README

## Non-goals
- No network delivery
- No secret cracking
- No provider API integrations

## Future (post-v0.1.0)
- Add Shopify, Twilio, Dropbox, Intercom profiles
- Add JSON schema export for case format
- Add `adversarial` command to mutate cases (replay, truncation, prefix confusion)
- Add GitHub Action reusable workflow

---
*Baysöz Labs <baysozlabs@proton.me>*
