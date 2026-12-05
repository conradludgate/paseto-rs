# paseto-v4-sodium

libsodium based PASETO V4 implementation.

The examples use the default features of `paseto-v4-sodium` and `paseto-json`.

## Sign and verify a public token

```rust
use paseto_v4_sodium::{PublicKey, SecretKey, SignedToken, UnsignedToken};
use paseto_json::{ForSubject, FromIssuer, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

// init libsodium
paseto_v4_sodium::ensure_init().expect("libsodium should initialise successfully");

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

## Encrypt and decrypt a local token

```rust
use paseto_v4_sodium::{EncryptedToken, LocalKey, UnencryptedToken};
use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

fn main() -> Result<(), paseto_v4_sodium::PasetoError> {
    paseto_v4_sodium::ensure_init().expect("libsodium should initialise successfully");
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

## PASERK keys

PASERK encodes keys as strings starting with `k4.`. A `k4.local.` or
`k4.secret.` string contains the secret key material in plaintext.

| Purpose | Write | Read or recover |
| --- | --- | --- |
| Export a public key | `public_key.to_string()` | `text.parse::<PublicKey>()?` |
| Export a local or signing key | `key.expose_key().to_string()` | Parse as `LocalKey` or `SecretKey` |
| Identify a key | `key.id().to_string()` | Match against the ID of a known key |
| Wrap a local or signing key with a separate local key | `key.wrap_pie(&wrapping_key)?` | `wrapped.unwrap(&wrapping_key)?` |
| Wrap a local or signing key with a password | `key.password_wrap(password)?` | `wrapped.unwrap(password)?` |
| Seal a local key for a recipient | `key.seal(&recipient_public_key)?` | `sealed.unseal(&recipient_secret_key)?` |

For example, send a sealed key as text and recover it with the recipient's private key.

```rust
use paseto_v4_sodium::{LocalKey, PkeSecretKey, SealedKey};

fn main() -> Result<(), paseto_v4_sodium::PasetoError> {
    paseto_v4_sodium::ensure_init().expect("libsodium should initialise successfully");
    let recipient = PkeSecretKey::random()?;
    let key = LocalKey::random()?;
    let id = key.id();
    let text = key.seal(&recipient.public_key())?.to_string();
    let recovered = text.parse::<SealedKey>()?.unseal(&recipient)?;
    assert_eq!(recovered.id().to_string(), id.to_string());
    Ok(())
}
```
