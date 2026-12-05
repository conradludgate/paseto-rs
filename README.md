# paseto-rs

[![crates.io version](https://img.shields.io/crates/v/paseto-core)](https://crates.io/crates/paseto-core)
[![docs.rs](https://img.shields.io/docsrs/paseto-core)](https://docs.rs/paseto-core)

## Crates

* [`paseto-core`](https://docs.rs/paseto-core), contains core types and traits common to all versions of PASETO
* [`paseto-json`](paseto-json/README.md), a serde-json based companion, since all current versions of PASETO require JSON.
* [`paseto-v1`](paseto-v1/README.md) and [`paseto-v2`](paseto-v2/README.md), RustCrypto implementations for applications that use v1 or v2 tokens
* [`paseto-v3`](paseto-v3/README.md), a RustCrypto based implementation of PASETO v3
* [`paseto-v3-aws-lc`](paseto-v3-aws-lc/README.md), an aws-lc-rs based implementation of PASETO v3
* [`paseto-v4`](paseto-v4/README.md), a RustCrypto based implementation of PASETO v4
* [`paseto-v4-sodium`](paseto-v4-sodium/README.md), a libsodium based implementation of PASETO v4
* [`paseto-v5`](paseto-v5/README.md), a RustCrypto based implementation of post-quantum PASETO v5 (ML-DSA-87)
* [`paseto-v5-aws-lc`](paseto-v5-aws-lc/README.md), an AWS-LC based implementation of PASETO v5, with optional FIPS support
* [`paseto-v6`](paseto-v6/README.md), a RustCrypto based implementation of post-quantum PASETO v6 (ML-DSA-44)

All backends support plaintext PASERK key encodings, key IDs, password and symmetric key wrapping, and sealing a local key for a recipient.

The v5/v6 PASERK APIs follow the [PASERK specification](https://github.com/paseto-standard/paserk/tree/a2ecad241aebc4b2e861a4f37c0a165d0c0d4f4a).

These are release candidates. All three v5/v6 backends are tested against the
[official k5/k6 PASERK vectors](https://github.com/paseto-standard/test-vectors/tree/4170fae676d9769b72957fa0231a3c6d865e6dad/PASERK).
V5/v6 public-token tests also cross-check signatures with AWS-LC. This validation is not an independent security audit.

If you use rc.1 or rc.2, the AWS-LC v5 release supports plaintext PASERK keys only.

## Examples

Choose the crate for the version your application accepts. A `public` token carries
readable claims signed by a secret key. Give verifiers the corresponding public
key. A `local` token encrypts and authenticates the claims with a shared key.
Anyone who can decrypt a local token can also issue one.

The example below uses the default features of these two crates.

```toml
[dependencies]
paseto-v4 = "0.1.0-rc.12"
paseto-json = "0.1.0-rc.12"
```

```rust
use paseto_v4::UnsignedToken;
use paseto_v4::SecretKey;
use paseto_json::RegisteredClaims;
use std::time::Duration;

// create a new keypair
let secret_key = SecretKey::random().unwrap();
let public_key = secret_key.public_key();

// create a set of token claims
let claims = RegisteredClaims::now(Duration::from_secs(3600))
    .from_issuer("https://paseto.conrad.cafe/".to_string())
    .for_subject("conradludgate".to_string());

// create and sign a new token
let signed_token = UnsignedToken::new(claims).sign(&secret_key).unwrap();

// serialize the token.
let token = signed_token.to_string();
// "v4.public.eyJpc3MiOiJodHRwczovL3Bhc2V0by5jb25yYWQuY2FmZS8iLCJzdWIiOiJjb25yYWRsdWRnYXRlIiwiYXVkIjpudWxsLCJleHAiOiIyMDI1LTA5LTIwVDEyOjAxOjEzLjcyMjQ3OVoiLCJuYmYiOiIyMDI1LTA5LTIwVDExOjAxOjEzLjcyMjQ3OVoiLCJpYXQiOiIyMDI1LTA5LTIwVDExOjAxOjEzLjcyMjQ3OVoiLCJqdGkiOm51bGx9N7O1CAXQpQ3rpxhq6xFZt32z27VSL8suiek38-5W4LRGr1tDmKcP0_xrlp5-kdE6o7B_K8KU-6Fwmu0hzrkiDQ"

// serialize the public key.
let key = public_key.to_string();
// "k4.public.xRPdFzRvXY-H-6L3S2I3_TmdMKu6XwLKLSR10lZ-yfk"
```

```rust
use paseto_v4::SignedToken;
use paseto_v4::PublicKey;
use paseto_json::{RegisteredClaims, Time, HasExpiry, FromIssuer, ForSubject, Validate};

// parse the token
let signed_token: SignedToken<RegisteredClaims> = token.parse().unwrap();

// parse the key
let public_key: PublicKey = key.parse().unwrap();

// verify the token signature and validate the claims.
let validation = Time::valid_now()
    .and_then(HasExpiry)
    .and_then(FromIssuer("https://paseto.conrad.cafe/"))
    .and_then(ForSubject("conradludgate"));
let verified_token = signed_token.verify(&public_key, &validation).unwrap();
```
