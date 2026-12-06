# paseto-v5-aws-lc

PASETO v5 using AWS-LC for ML-DSA-87 signatures and symmetric encryption.

Enable `fips` to use the AWS-LC FIPS module, or `non-fips` to require the
non-FIPS backend. These features are mutually exclusive. Without either,
AWS-LC uses its default backend. To select the FIPS module for this crate:

```toml
[dependencies]
paseto-v5-aws-lc = { version = "0.1.0-rc.2", features = ["fips"] }
paseto-json = "0.1.0-rc.12"
```

New signing keys are generated inside AWS-LC. Secret-key encodings contain
the 32-byte ML-DSA seed; importing a seed preserves its existing provenance.

## PASERK plaintext keys

PASERK operations follow the
[PASERK specification](https://github.com/paseto-standard/paserk/tree/a2ecad241aebc4b2e861a4f37c0a165d0c0d4f4a).

PASERK encodes keys as strings starting with `k5.`. A `k5.local.` or
`k5.secret.` string contains the secret key material in plaintext.
Serialize a public key with `public_key.to_string()`. For local and secret keys,
export explicitly with `expose_key()`. Parse the text back into the matching key type.

```rust
use paseto_v5_aws_lc::{KeyText, SecretKey};

fn main() -> Result<(), paseto_v5_aws_lc::PasetoError> {
    let key = SecretKey::random()?;
    let text = key.expose_key().to_string();
    let restored: SecretKey = text.parse()?;
    let encoded = restored.expose_key();
    let imported: SecretKey = KeyText::from_raw_bytes(encoded.as_raw_bytes()).try_into()?;
    assert_eq!(imported.public_key().to_string(), key.public_key().to_string());
    Ok(())
}
```

Use the `signing` or `verifying` feature for `v5.public` tokens and
`encrypting` or `decrypting` for `v5.local`. The default features enable all four operations.

## Sign and verify a public token

```rust
use paseto_v5_aws_lc::{SecretKey, SignedToken, UnsignedToken};
use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

fn main() -> Result<(), paseto_v5_aws_lc::PasetoError> {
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

## Encrypt and decrypt a local token

```rust
use paseto_v5_aws_lc::{EncryptedToken, LocalKey, UnencryptedToken};
use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

fn main() -> Result<(), paseto_v5_aws_lc::PasetoError> {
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

## Key IDs, wrapping and recipient sealing

The published rc.1 and rc.2 releases support the plaintext encodings above.
The following operations require a build that includes
[the AWS-LC PASERK implementation](https://github.com/conradludgate/paseto-rs/pull/22).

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

The ML-KEM-1024 recipient public key is exchanged as bytes. Export it with
`recipient.public_key().expose_key()` and pass its `as_raw_bytes()` to the sender.

For example, send a sealed key as text and recover it with the recipient's private key.

```rust
use paseto_v5_aws_lc::{LocalKey, PkeSecretKey, SealedKey};

fn main() -> Result<(), paseto_v5_aws_lc::PasetoError> {
    let recipient = PkeSecretKey::random()?;
    let key = LocalKey::random()?;
    let id = key.id();
    let text = key.seal(&recipient.public_key())?.to_string();
    let recovered = text.parse::<SealedKey>()?.unseal(&recipient)?;
    assert_eq!(recovered.id().to_string(), id.to_string());
    Ok(())
}
```

Exchange the 1568-byte ML-KEM-1024 public key with senders. AWS-LC stores
the recipient private key as a 3168-byte expanded key, while `paseto-v5` stores
a 64-byte seed. Use the originating backend to reload its private key.
