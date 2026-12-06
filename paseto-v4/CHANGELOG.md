# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-rc.13](https://github.com/conradludgate/paseto-rs/compare/paseto-v4-v0.1.0-rc.12...paseto-v4-v0.1.0-rc.13) - 2026-12-06

### Other

- clarify token validation and PIE wrapping keys

## [0.1.0-rc.12](https://github.com/conradludgate/paseto-rs/compare/paseto-v4-v0.1.0-rc.11...paseto-v4-v0.1.0-rc.12) - 2026-12-05

### Other

- show PASERK key operations for each backend
- show both token purposes in every backend
- add package guides and correct key imports

## [0.1.0-rc.11](https://github.com/conradludgate/paseto-rs/compare/paseto-v4-v0.1.0-rc.10...paseto-v4-v0.1.0-rc.11) - 2026-12-05

### Other

- updated the following local packages: paseto-json

## [0.1.0-rc.10](https://github.com/conradludgate/paseto-rs/compare/paseto-v4-v0.1.0-rc.9...paseto-v4-v0.1.0-rc.10) - 2026-07-25

### Other

- update deps
- final encryption intermediate values
- zeroize intermediate ek and ak keys
- zeroize intermediate secret values during encryption
- improve pke copy hygiene
- implement Zeroize and ZeroizeOnDrop traits from zeroize crate
- independent PKE key generation via PkeUnsealingVersion
- update crypto crates
- type nonce and tag sizes on the version trait

## [0.1.0-rc.9](https://github.com/conradludgate/paseto-rs/compare/paseto-v4-v0.1.0-rc.8...paseto-v4-v0.1.0-rc.9) - 2026-05-17

### Fixed

- fix xchacha feature

### Other

- try and make release-plz happy
- release v0.1.0-rc.9
- Merge pull request #1 from deadbaed/fix-typo-decryption
- update rustcrypto and rand
