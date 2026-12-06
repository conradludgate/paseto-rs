# Changelog

## [Unreleased]

## [0.1.0-rc.3](https://github.com/conradludgate/paseto-rs/compare/paseto-v5-v0.1.0-rc.2...paseto-v5-v0.1.0-rc.3) - 2026-12-06

### Fixed

- carry across the full local token AES counter
- use the full PASERK v5 PIE authentication key

### Other

- clarify token validation and PIE wrapping keys
- update PASERK terminology and release coverage
- reference the merged PASERK specification

### Fixed

- Use the full HMAC-SHA384 authentication key for PASERK v5 PIE wrapping.

## [0.1.0-rc.2](https://github.com/conradludgate/paseto-rs/compare/paseto-v5-v0.1.0-rc.1...paseto-v5-v0.1.0-rc.2) - 2026-12-05

### Other

- show PASERK key operations for each backend
- show both token purposes in every backend
- add package guides and correct key imports

## [0.1.0-rc.1](https://github.com/conradludgate/paseto-rs/releases/tag/paseto-v5-v0.1.0-rc.1) - 2026-12-05

### Added

- Initial release candidate for PASETO v5 public and local tokens.
- PASERK plaintext keys, key IDs, password/symmetric wrapping and sealing, aligned
  with PASERK specification revision `bef4d29`.
- Validate password-wrapped payload lengths before deriving keys.
- Verification-only builds do not require an OS RNG, including on bare-metal targets.
- With `zeroize`, clear the cached signing seed and enable ML-DSA secret-key cleanup.
- Use the full 128-bit AES counter for sealing keys.
