# paseto-v6

PASETO v6 (RustCrypto), post-quantum.

Implements [PASETO v6](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version6.md).
Its PASERK APIs implement the
[post-quantum draft](https://github.com/paseto-standard/paserk/pull/22)
and may change as the specification is finalized.

v6.local uses BLAKE2b / XChaCha20, as in v4.local.
v6.public uses ML-DSA-44 (FIPS 204) with 32-byte secret seeds.
Draft v6 PKE uses X-Wing (X25519 + ML-KEM-768).

The default features support issuing and consuming both token purposes. For a
consumer, disable default features and select `verifying` for public tokens or
`decrypting` for local tokens. Enable `paserk` for key IDs, password and symmetric
key wrapping, and public-key sealing.

## Encrypt and decrypt a local token

```toml
[dependencies]
paseto-v6 = "0.1.0-rc.1"
paseto-json = "0.1.0-rc.11"
```

```rust
use paseto_v6::{LocalKey, EncryptedToken, UnencryptedToken};
use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

fn main() -> Result<(), paseto_v6::PasetoError> {
    let key = LocalKey::random()?;
    let claims = RegisteredClaims::now(Duration::from_secs(300)).for_audience("inbox".into());
    let token = UnencryptedToken::new(claims).encrypt(&key)?.to_string();

    let received: EncryptedToken<RegisteredClaims> = token.parse()?;
    let policy = Time::valid_now().and_then(HasExpiry).and_then(ForAudience("inbox"));
    let accepted = received.decrypt(&key, &policy)?;
    assert_eq!(accepted.claims.aud.as_deref(), Some("inbox"));
    Ok(())
}
```

## Sign and verify a public token

```rust
use paseto_v6::{SecretKey, SignedToken, UnsignedToken};
use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

fn main() -> Result<(), paseto_v6::PasetoError> {
    let key = SecretKey::random()?;
    let claims = RegisteredClaims::now(Duration::from_secs(300)).for_audience("inbox".into());
    let token = UnsignedToken::new(claims).sign(&key)?.to_string();

    let received: SignedToken<RegisteredClaims> = token.parse()?;
    let policy = Time::valid_now().and_then(HasExpiry).and_then(ForAudience("inbox"));
    let accepted = received.verify(&key.public_key(), &policy)?;
    assert_eq!(accepted.claims.aud.as_deref(), Some("inbox"));
    Ok(())
}
```
