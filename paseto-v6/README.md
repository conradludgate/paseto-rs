# paseto-v6

PASETO v6 (RustCrypto), post-quantum.

Implements [PASETO v6](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version6.md).
Its PASERK APIs implement the
[PASERK specification](https://github.com/paseto-standard/paserk/tree/a2ecad241aebc4b2e861a4f37c0a165d0c0d4f4a).

v6.local uses BLAKE2b / XChaCha20, as in v4.local.
v6.public uses ML-DSA-44 (FIPS 204) with 32-byte secret seeds.
PASERK v6 PKE uses X-Wing (X25519 + ML-KEM-768).

The default features support issuing and consuming both token purposes. For a
consumer, disable default features and select `verifying` for public tokens or
`decrypting` for local tokens. Enable `paserk` for key IDs, password and symmetric
key wrapping, and public-key sealing.

## Encrypt and decrypt a local token

```toml
[dependencies]
paseto-v6 = "0.1.0-rc.2"
paseto-json = "0.1.0-rc.12"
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

## PASERK keys

PASERK encodes keys as strings starting with `k6.`. A `k6.local.` or
`k6.secret.` string contains the secret key material in plaintext.

| Purpose | Write | Read or recover |
| --- | --- | --- |
| Export a public key | `public_key.to_string()` | `text.parse::<PublicKey>()?` |
| Export a local or signing key | `key.expose_key().to_string()` | Parse as `LocalKey` or `SecretKey` |
| Identify a key | `key.id().to_string()` | Match against the ID of a known key |
| Wrap a local or signing key with a separate local key | `key.wrap_pie(&wrapping_key)?` | `wrapped.unwrap(&wrapping_key)?` |
| Wrap a local or signing key with a password | `key.password_wrap(password)?` | `wrapped.unwrap(password)?` |
| Seal a local key for a recipient | `key.seal(&recipient_public_key)?` | `sealed.unseal(&recipient_secret_key)?` |

With default features these operations are available together. For a smaller build,
select `id`, `pie-wrap`, `pbkw`, or `pke` individually.

The X-Wing recipient public key is exchanged as bytes. Export it with
`recipient.public_key().expose_key()` and pass its `as_raw_bytes()` to the sender.

For example, send a sealed key as text and recover it with the recipient's private key.

```rust
use paseto_v6::{LocalKey, PkeSecretKey, SealedKey};

fn main() -> Result<(), paseto_v6::PasetoError> {
    let recipient = PkeSecretKey::random()?;
    let key = LocalKey::random()?;
    let id = key.id();
    let text = key.seal(&recipient.public_key())?.to_string();
    let recovered = text.parse::<SealedKey>()?.unseal(&recipient)?;
    assert_eq!(recovered.id().to_string(), id.to_string());
    Ok(())
}
```
