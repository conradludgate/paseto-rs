//! PASETO v1 (RustCrypto)
//!
//! # Sign and verify a public token
//!
//! ```
//! # #[cfg(feature = "signing")] {
//! use paseto_v1::{SignedToken, UnsignedToken, SecretKey, PublicKey};
//! use paseto_json::{RegisteredClaims, Time, HasExpiry, FromIssuer, ForSubject, Validate};
//! use std::time::Duration;
//!
//! // create a new keypair
//! let secret_key = SecretKey::random().unwrap();
//! let public_key = secret_key.public_key();
//!
//! // create a set of token claims
//! let claims = RegisteredClaims::now(Duration::from_secs(3600))
//!     .from_issuer("https://paseto.conrad.cafe/".to_string())
//!     .for_subject("conradludgate".to_string());
//!
//! // create and sign a new token
//! let signed_token = UnsignedToken::new(claims).sign(&secret_key).unwrap();
//!
//! // serialize the token.
//! let token = signed_token.to_string();
//! // "v1.public..."
//!
//! // serialize the public key.
//! let key = public_key.to_string();
//! // "k1.public..."
//!
//! // ...
//!
//! // parse the token
//! let signed_token: SignedToken<RegisteredClaims> = token.parse().unwrap();
//!
//! // parse the key
//! let public_key: PublicKey = key.parse().unwrap();
//!
//! // verify the token signature and validate the claims.
//! let validation = Time::valid_now()
//!     .and_then(HasExpiry)
//!     .and_then(FromIssuer("https://paseto.conrad.cafe/"))
//!     .and_then(ForSubject("conradludgate"));
//! let verified_token = signed_token.verify(&public_key, &validation).unwrap();
//! # }
//! ```
//!
//! # Encrypt and decrypt a local token
//!
//! ```
//! # #[cfg(feature = "encrypting")] {
//! use paseto_v1::{EncryptedToken, LocalKey, UnencryptedToken};
//! use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
//! use std::time::Duration;
//!
//! let key = LocalKey::random()?;
//! let claims = RegisteredClaims::now(Duration::from_secs(300)).for_audience("inbox".into());
//! let token = UnencryptedToken::new(claims).encrypt(&key)?.to_string();
//!
//! let received: EncryptedToken<RegisteredClaims> = token.parse()?;
//! let policy = Time::valid_now().and_then(HasExpiry).and_then(ForAudience("inbox"));
//! let accepted = received.decrypt(&key, &policy)?;
//! assert_eq!(accepted.claims.aud.as_deref(), Some("inbox"));
//! # }
//! # Ok::<(), paseto_v1::PasetoError>(())
//! ```
//!
//! # PASERK keys
//!
//! Generate a key ID with `id()`. Public keys implement `Display`; for local or
//! signing keys, `expose_key().to_string()` explicitly exports the secret material.
//! Use password or PIE wrapping to protect either kind of secret key. Sealing
//! protects a local key for a recipient who holds the matching PKE private key.
//!
//! ```
//! # #[cfg(feature = "paserk")] {
//! use paseto_v1::{core::V1, LocalKey, PkeSecretKey, SealedKey};
//! use paseto_core::{paserk::{PasswordWrappedKey, PieWrappedKey}, version::Local};
//! type PasswordWrappedLocalKey = PasswordWrappedKey<V1, Local>;
//! type PieWrappedLocalKey = PieWrappedKey<V1, Local>;
//!
//! let key = LocalKey::random()?;
//! let id = key.id();
//! let text = key.expose_key().to_string();
//! let restored: LocalKey = text.parse()?;
//! assert_eq!(restored.id().as_bytes(), id.as_bytes());
//!
//! let wrapping_key = LocalKey::random()?;
//! let text = restored.wrap_pie(&wrapping_key)?.to_string();
//! let key = text.parse::<PieWrappedLocalKey>()?.unwrap(&wrapping_key)?;
//!
//! let password = b"example passphrase";
//! let text = key.password_wrap(password)?.to_string();
//! let key = text.parse::<PasswordWrappedLocalKey>()?.unwrap(password)?;
//!
//! let recipient = PkeSecretKey::random()?;
//! let text = key.seal(&recipient.public_key())?.to_string();
//! let key = text.parse::<SealedKey>()?.unseal(&recipient)?;
//! assert_eq!(key.id().as_bytes(), id.as_bytes());
//! # }
//! # Ok::<(), paseto_v1::PasetoError>(())
//! ```
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "zeroize")]
macro_rules! secret {
    ($value:expr) => {
        zeroize::Zeroizing::new($value)
    };
}
#[cfg(not(feature = "zeroize"))]
macro_rules! secret {
    ($value:expr) => {
        $value
    };
}

/// Low level implementation primitives.
pub mod core;

pub use paseto_core::PasetoError;

/// A signed token with publicly readable claims. Use [`SignedToken::verify`] to authenticate them.
pub type SignedToken<M, F = ()> = paseto_core::SignedToken<core::V1, M, F>;
/// A token with secret data
pub type EncryptedToken<M, F = ()> = paseto_core::EncryptedToken<core::V1, M, F>;
/// Claims to sign, or claims returned by [`SignedToken::verify`].
pub type UnsignedToken<M, F = ()> = paseto_core::UnsignedToken<core::V1, M, F>;
/// Claims to encrypt, or claims returned by [`EncryptedToken::decrypt`].
pub type UnencryptedToken<M, F = ()> = paseto_core::UnencryptedToken<core::V1, M, F>;

/// Private key used for [`encryption`](UnencryptedToken::encrypt) and [`decryption`](EncryptedToken::decrypt)
pub type LocalKey = paseto_core::LocalKey<core::V1>;
/// Public key used for signature [`verification`](SignedToken::verify)
pub type PublicKey = paseto_core::PublicKey<core::V1>;
/// Private key used for token [`signing`](UnsignedToken::sign)
pub type SecretKey = paseto_core::SecretKey<core::V1>;

/// Public key used for [`sealing`](LocalKey::seal) a [`LocalKey`] for a recipient.
pub type PkePublicKey = paseto_core::PkePublicKey<core::V1>;
/// Private key used for [`unsealing`](SealedKey::unseal) a sealed [`LocalKey`].
pub type PkeSecretKey = paseto_core::PkeSecretKey<core::V1>;

/// A short ID for a key.
pub type KeyId<K> = paseto_core::paserk::KeyId<core::V1, K>;
/// Exported key bytes. Local and signing keys also support PASERK text.
pub type KeyText<K> = paseto_core::paserk::KeyText<core::V1, K>;
/// An asymmetrically encrypted [`LocalKey`].
pub type SealedKey = paseto_core::paserk::SealedKey<core::V1>;
