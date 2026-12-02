# SentryCode Slice 2 — Kingfisher TypeScript replacement (uncommitted candidate)

Replaces *only* the uncommitted Gitleaks Slice 2 additions; existing built-in SecretsScanner is preserved.

- Kingfisher CLI source project: Apache-2.0 (does NOT clear binary image dependencies).
- No Rust compiler or Go toolchain required on customer or SentryCode developer laptop.
- Precompiled Kingfisher v2.12.0 is expected **only** inside a separately approved immutable managed-worker image at `/usr/local/bin/kingfisher`; no binary or image is bundled in this package.
- TypeScript bridge invokes `kingfisher --version` and `kingfisher scan /input --no-validate --no-update-check --git-history none --format sarif --output ...`.
- Bridge discards native SARIF messages (may contain credentials), and emits allowlisted metadata only; no raw secrets cross the managed-worker boundary.
- Exit codes: 0 clean, 200 secrets, all others are failures. 205 is forbidden in the offline non-validating profile.
- Git-history coverage is **NOT** proven or implemented through the current file-snapshot runner. This remains a hard acceptance gate.
- Actual Kingfisher SARIF format has not been validated against a real approved binary here. Tests use schema-representative synthetic SARIF only; real positive/negative/history fixtures remain required.
- License gate tests passing means that the gate works; Kingfisher redistribution is **NOT** licensed/approved until exact versions, transitive assets, notices, SBOM and attestations are verified.
- Distribution image creation, offline package propagation, real managed-runner acceptance, and Git-history acceptance are **NOT COMPLETE**. Do not commit this incomplete slice.

Do not auto-enable Kingfisher until all release/acceptance gates pass. Never weaken required coverage to pass tests.
