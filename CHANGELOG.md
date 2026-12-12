# Changelog — baysoz-hooksign

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-12

### Added
- Initial release by Baysöz Labs <baysozlabs@proton.me>.
- Webhook signature verification profiles: `github-sha256`, `stripe-v1`, `slack-v0`, `generic-hmac-sha256-hex`, `generic-hmac-sha256-base64`.
- Authorized signature forge command for known-secret test vectors.
- Static audit rules (HS000-HS042) for weak secrets, replay gaps, and malformed signature headers.
- SARIF 2.1.0 output for CI code-scanning gates.
- JSON case format with strict validation.
- Built-in deterministic self-test.
- CI workflow, tests, and security/lint gates.

---
*Baysöz Labs <baysozlabs@proton.me>*
