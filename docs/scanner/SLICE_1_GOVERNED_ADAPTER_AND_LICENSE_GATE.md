# SentryCode — Slice 1: governed analyzer foundation and licensing gate

**Scope:** additive foundation for QUILONS SentryCode remediation v1.0 (6 October 2026).
**Source baseline:** `7f08da80d3c8055c2444c7b0868b583a5334d8c6`; the two later documentation-only commits are not required for this source patch.
**Source changes:** no existing SentryCode file changed. Files added only. No scanner tool binaries, rules, databases, or dependencies are adopted or redistributed by this slice.

## Architecture and non-regression

- Existing `ScannerPlugin`, `ScannerResult`, policies, standalone operation, CRA/Cyber consumers, Syft/Grype managed executor and generic customer SARIF importer are untouched.
- New `GovernedAnalyzerScanner` uses the existing `RunnerClient`, which obtains an immutable, revision-bound repository snapshot. `DockerWorkerExecutor` provides a non-root, read-only input, no-network, pinned-image, bounded worker.
- No scanner is automatically registered, enabled, or required by Slice 1. Subsequent tool slices must provide a legally cleared exact image digest, a versioned runner profile, scanner-specific exit codes, a controlled output postprocessor, and real positive/negative security fixtures. This does **not** change old scan results.
- The owned SARIF postprocessor must write `run.properties.sentrycodeRunId`, `commitSha`, `coverageState`, `analyzedFiles`, `analyzedProjects`, `excludedFiles`; the adapter rejects wrong/stale bindings, unexpected tools, missing/unknown native severity, zero analyzed inputs, partial coverage, unpinned images, wrong tenant/project, unauthorized engine exits, missing outputs, artifact hash mismatches and missing cleanup confirmation.
- The native severity metadata is retained; findings count and coverage are distinct. Actual language/weakness coverage remains specific to later slices.
- The original optional generic SARIF importer is unchanged; it must not be treated as validated mandatory scanner coverage. Its legacy generic exit-code/freshness behavior remains a separate remediation requirement and must be addressed without breaking existing import semantics.

## Licensing gate: technical validation, not legal advice

`node scanner-runtime/release/verify-managed-scanner-license.mjs <scanner-distribution-directory>`

The scanner distribution directory must contain:

- `SCANNER_RELEASE_MANIFEST.json`: immutable scanner image identity and documented human review.
- `THIRD_PARTY_COMPONENTS.json`: exact components with versions, upstream URLs, original license expressions, chosen license option, hash-bound full-text license paths, notice blocks, binary artifact paths/hashes and copyright.
- `DISTRIBUTION_SBOM.json`: exact component IDs and artifact paths.
- `THIRD_PARTY_NOTICES.txt`: local readable applicable notices.
- `LICENSES/`: full texts, with declared digests; no symlinks or traversal.

The gate accepts only explicitly selected MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, or ISC licenses. A dual-license OR choice among these requires a recorded choice. It rejects GPL/LGPL/AGPL, restricted licenses, unknown licenses, special exceptions (including LLVM exceptions), complex AND expressions, unverified texts or digests, missing inventory entries, and undeclared files. **This gate does not prove completeness of an upstream SBOM nor certify legal clearance.** Exact upstream scanner and transitive binary/rule/database terms still require independent review before a release is adopted; Clang's LLVM exception and PMD's special acknowledgement cannot be auto-approved by this gate.

The gate is not wired into any existing release workflow yet: doing so before a scanner distribution and reviewed inventory exist would block unrelated releases. Integrate it at the appropriate tool-release gate in Slice 9.

## Validation

Run on a source checkout with the repository's exact Node dependencies installed:

```text
npm run check
npm test
npm run build
node --test scanner-runtime/release/test/managed-license-gate.test.mjs
```

Focused behavioral tests reside in `test/governed-analyzer-foundation.test.ts` and execute under the standard `npm test` command. The independent license fixture is explicitly synthetic and does not establish redistribution clearance for any third-party scanner.

## Remains for later slices

- Actual Gitleaks, Trivy, Bandit, gosec, Clang, ESLint security, PMD, .NET analyzers, and Clippy images/profiles, exact license reviews, isolated real executions and vulnerability fixtures.
- Product/language discovery, complete security check matrix, actual scanner coverage evidence and declared limitations.
- Revision-fresh generic customer SARIF import hardening where necessary, without removing existing support.
- Installer offline packs and per-artifact distribution/notice gates, rollback/readback, full released-runtime acceptance.

**No commit/push, no source deletion, no test changes to force a pass.**
