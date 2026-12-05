# Changelog

## [Unreleased]

- Add PASERK key IDs, PIE and password wrapping for local and signing keys,
  and ML-KEM-1024 sealing for local keys.

## [0.1.0-rc.2](https://github.com/conradludgate/paseto-rs/compare/paseto-v5-aws-lc-v0.1.0-rc.1...paseto-v5-aws-lc-v0.1.0-rc.2) - 2026-12-05

### Other

- show PASERK key operations for each backend
- show both token purposes in every backend
- add package guides and correct key imports

## [0.1.0-rc.1](https://github.com/conradludgate/paseto-rs/releases/tag/paseto-v5-aws-lc-v0.1.0-rc.1) - 2026-12-05

### Added

- Initial release candidate for PASETO v5 public and local tokens.
- Existing plaintext key encodings and raw key import/export through `KeyText`.
- Key IDs, wrapping and sealing are not implemented by this backend.
