# Changelog

## [Unreleased]

## [0.1.0-rc.3](https://github.com/conradludgate/paseto-rs/compare/paseto-v6-v0.1.0-rc.2...paseto-v6-v0.1.0-rc.3) - 2026-12-06

### Other

- clarify token validation and PIE wrapping keys
- update PASERK terminology and release coverage
- reference the merged PASERK specification

## [0.1.0-rc.2](https://github.com/conradludgate/paseto-rs/compare/paseto-v6-v0.1.0-rc.1...paseto-v6-v0.1.0-rc.2) - 2026-12-05

### Other

- show PASERK key operations for each backend
- show both token purposes in every backend
- add package guides and correct key imports

## [0.1.0-rc.1](https://github.com/conradludgate/paseto-rs/releases/tag/paseto-v6-v0.1.0-rc.1) - 2026-12-05

### Added

- Initial release candidate for PASETO v6 public and local tokens, using ML-DSA-44 signatures.
- PASERK plaintext keys, key IDs, password/symmetric wrapping and sealing, aligned
  with PASERK specification revision `bef4d29`.
- Validate password-wrapped payload lengths before deriving keys.
- Round Argon2 memory bytes down to KiB while authenticating the original byte count.
