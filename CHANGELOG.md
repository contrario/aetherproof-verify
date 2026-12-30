# Changelog

All notable changes to `aetherproof-verify` are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-30

### Security
- Requires `cryptography` 50.0.0 or later. 0.1.0 required a version below 47, and all of those have known flaws
  (46.0.7, the best of them: CVE-2026-69247, CVE-2026-69248, CVE-2026-69249).

### Fixed
- Broken input no longer ends in a Python traceback: a file that is not UTF-8 or not a JSON object gives exit code 3,
  a signature that is not base64 gives exit code 1.

### Documentation
- The README says which answers have a manifest and what a signature does not show. Claims without a check behind them
  are gone.

### Added
- `tools/smoke_ingest.py` - end-to-end signing-chain integrity smoke test.
  Synthetic POST /ingest -> GET /manifests -> offline CLI verify. Codifies
  the Day 9 Phase-3 dep-upgrade procedure as a reusable tool (closes TD8-beta).
  stdlib only; asserts `public_key_fpr` byte-wise against on-disk fingerprint.

### Changed
- Replaced `test_schema_parity_fingerprint_locked` with
  `test_canonical_bytes_fixture_roundtrip`. The new test asserts byte-identity
  of the canonical-bytes fixture after a Pydantic parse / dump / jcs round-trip,
  instead of hashing `model_json_schema()` output. Closes TD6-mu1; defends
  against H25 (Pydantic minor-version fragility of schema-hash pins).

## [0.1.0] - 2026-04-21

### Added
- Initial public release of the offline verifier.
- CLI `aetherproof-verify check <manifest> <key>` with structured exit codes.
- Mirror `AetherProofManifest` schema (Pydantic v2, `extra="forbid"`).
- `tools/check_schema_parity.py` (mu1): server<->mirror canonical-bytes parity.
- `tools/check_canonicalizer_differential.py` (mu2): jcs vs rfc8785 differential.
- PEP 740 attestations via GitHub trusted publishing.
