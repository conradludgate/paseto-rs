# Changelog

## [Unreleased]

### Added

- Initial release candidate for PASETO v6 public and local tokens.
- PASERK plaintext keys, key IDs, password/symmetric wrapping and sealing, aligned
  with post-quantum draft `bef4d29`.
- Validate password-wrapped payload lengths before deriving keys.
- Round Argon2 memory bytes down to KiB while authenticating the original byte count.
