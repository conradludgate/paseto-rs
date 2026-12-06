# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-rc.13](https://github.com/conradludgate/paseto-rs/compare/paseto-v3-aws-lc-v0.1.0-rc.12...paseto-v3-aws-lc-v0.1.0-rc.13) - 2026-12-06

### Other

- clarify token validation and PIE wrapping keys

## [0.1.0-rc.12](https://github.com/conradludgate/paseto-rs/compare/paseto-v3-aws-lc-v0.1.0-rc.11...paseto-v3-aws-lc-v0.1.0-rc.12) - 2026-12-05

### Other

- show PASERK key operations for each backend
- show both token purposes in every backend
- add package guides and correct key imports

## [0.1.0-rc.11](https://github.com/conradludgate/paseto-rs/compare/paseto-v3-aws-lc-v0.1.0-rc.10...paseto-v3-aws-lc-v0.1.0-rc.11) - 2026-12-05

### Changed

- Update aws-lc-rs to 1.19, including AWS-LC FIPS module 4.

### Fixed

- Use an approved HKDF salt without changing token bytes.

## [0.1.0-rc.10](https://github.com/conradludgate/paseto-rs/compare/paseto-v3-aws-lc-v0.1.0-rc.9...paseto-v3-aws-lc-v0.1.0-rc.10) - 2026-07-25

### Other

- update deps
- final encryption intermediate values
- zeroize intermediate ek and ak keys
- zeroize intermediate secret values during encryption
- improve pke copy hygiene
- cleanup the borrows to avoid clone in seal_key operation
- implement Zeroize and ZeroizeOnDrop traits from zeroize crate
- independent PKE key generation via PkeUnsealingVersion
- type nonce and tag sizes on the version trait

## [0.1.0-rc.9](https://github.com/conradludgate/paseto-rs/compare/paseto-v3-aws-lc-v0.1.0-rc.8...paseto-v3-aws-lc-v0.1.0-rc.9) - 2026-05-17

### Other

- Merge pull request #1 from deadbaed/fix-typo-decryption
- cleanup aws-lc-rs impl
