//! PASETO v6 (RustCrypto), post-quantum.
//!
//! Implements [PASETO v6](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version6.md).
//! Its PASERK APIs implement the
//! [PASERK specification](https://github.com/paseto-standard/paserk/tree/a2ecad241aebc4b2e861a4f37c0a165d0c0d4f4a).
//!
//! v6.local uses BLAKE2b / XChaCha20, as in v4.local.
//! v6.public uses ML-DSA-44 (FIPS 204) with 32-byte secret seeds.
//! PASERK v6 PKE uses X-Wing (X25519 + ML-KEM-768).
//!
//! Enable `verifying` to consume public tokens or `decrypting` to consume
//! local tokens. Parsing checks the token format. To obtain the claims, call
//! [`verify`](paseto_core::SignedToken::verify) with the issuer's public key or
//! [`decrypt`](paseto_core::EncryptedToken::decrypt) with the shared local key.
//! Both operations apply the supplied claims validator before returning.
//!
//! # Sign and verify a public token
//!
//! ```
//! # #[cfg(feature = "signing")] {
//! use paseto_v6::{SecretKey, SignedToken, UnsignedToken};
//! use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
//! use std::time::Duration;
//!
//! let key = SecretKey::random()?;
//! let claims = RegisteredClaims::now(Duration::from_secs(300)).for_audience("inbox".into());
//! let token = UnsignedToken::new(claims).sign(&key)?.to_string();
//!
//! let received: SignedToken<RegisteredClaims> = token.parse()?;
//! let policy = Time::valid_now().and_then(HasExpiry).and_then(ForAudience("inbox"));
//! let accepted = received.verify(&key.public_key(), &policy)?;
//! assert_eq!(accepted.claims.aud.as_deref(), Some("inbox"));
//! # }
//! # Ok::<(), paseto_v6::PasetoError>(())
//! ```
//!
//! # Encrypt and decrypt a local token
//!
//! ```
//! # #[cfg(feature = "encrypting")] {
//! use paseto_v6::{EncryptedToken, LocalKey, UnencryptedToken};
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
//! # Ok::<(), paseto_v6::PasetoError>(())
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
//! use paseto_v6::{KeyText, LocalKey, PasswordWrappedLocalKey, PieWrappedLocalKey, PkePublicKey, PkeSecretKey, SealedKey};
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
//! let exported = recipient.public_key().expose_key();
//! let public: PkePublicKey = KeyText::from_raw_bytes(exported.as_raw_bytes()).try_into()?;
//! let text = key.seal(&public)?.to_string();
//! let key = text.parse::<SealedKey>()?.unseal(&recipient)?;
//! assert_eq!(key.id().as_bytes(), id.as_bytes());
//! # }
//! # Ok::<(), paseto_v6::PasetoError>(())
//! ```
#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

#[cfg(all(feature = "decrypting", feature = "zeroize"))]
macro_rules! secret {
    ($value:expr) => {
        zeroize::Zeroizing::new($value)
    };
}
#[cfg(all(feature = "decrypting", not(feature = "zeroize")))]
macro_rules! secret {
    ($value:expr) => {
        $value
    };
}

/// Low level implementation primitives.
pub mod core;

pub use paseto_core::PasetoError;

/// A signed token with publicly readable claims. Use [`SignedToken::verify`] to authenticate them.
#[cfg(feature = "verifying")]
pub type SignedToken<M, F = ()> = paseto_core::SignedToken<core::V6, M, F>;
/// A token with secret data
#[cfg(feature = "decrypting")]
pub type EncryptedToken<M, F = ()> = paseto_core::EncryptedToken<core::V6, M, F>;
/// Claims to sign, or claims returned by [`SignedToken::verify`].
#[cfg(feature = "verifying")]
pub type UnsignedToken<M, F = ()> = paseto_core::UnsignedToken<core::V6, M, F>;
/// Claims to encrypt, or claims returned by [`EncryptedToken::decrypt`].
#[cfg(feature = "decrypting")]
pub type UnencryptedToken<M, F = ()> = paseto_core::UnencryptedToken<core::V6, M, F>;

/// Private key used for [`encryption`](UnencryptedToken::encrypt) and [`decryption`](EncryptedToken::decrypt)
#[cfg(feature = "decrypting")]
pub type LocalKey = paseto_core::LocalKey<core::V6>;
/// Public key used for signature [`verification`](SignedToken::verify)
#[cfg(feature = "verifying")]
pub type PublicKey = paseto_core::PublicKey<core::V6>;
/// Private key used for token [`signing`](UnsignedToken::sign)
#[cfg(feature = "signing")]
pub type SecretKey = paseto_core::SecretKey<core::V6>;

/// Public key used for [`sealing`](LocalKey::seal) a [`LocalKey`] for a recipient.
///
/// Raw import and export use the 1216-byte X-Wing encapsulation key.
/// The specification's `.public` encoding is for ML-DSA keys.
#[cfg(feature = "pke")]
pub type PkePublicKey = paseto_core::PkePublicKey<core::V6>;
/// Private key used for [`unsealing`](SealedKey::unseal) a sealed [`LocalKey`].
///
/// Raw import and export use the 32-byte X-Wing seed.
/// The specification's `.secret` encoding is for ML-DSA seeds.
#[cfg(feature = "pke")]
pub type PkeSecretKey = paseto_core::PkeSecretKey<core::V6>;

/// A short ID for a key.
#[cfg(feature = "id")]
pub type KeyId<K> = paseto_core::paserk::KeyId<core::V6, K>;
/// Exported key bytes. Local and signing keys also support PASERK text.
pub type KeyText<K> = paseto_core::paserk::KeyText<core::V6, K>;
/// An asymmetrically encrypted [`LocalKey`].
#[cfg(feature = "pke")]
pub type SealedKey = paseto_core::paserk::SealedKey<core::V6>;

/// A password-encrypted [`LocalKey`].
#[cfg(feature = "pbkw")]
pub type PasswordWrappedLocalKey =
    paseto_core::paserk::PasswordWrappedKey<core::V6, paseto_core::version::Local>;

/// A password-encrypted [`SecretKey`].
#[cfg(all(feature = "pbkw", feature = "signing"))]
pub type PasswordWrappedSecretKey =
    paseto_core::paserk::PasswordWrappedKey<core::V6, paseto_core::version::Secret>;

/// A symmetrically wrapped [`LocalKey`].
#[cfg(feature = "pie-wrap")]
pub type PieWrappedLocalKey =
    paseto_core::paserk::PieWrappedKey<core::V6, paseto_core::version::Local>;

/// A symmetrically wrapped [`SecretKey`].
#[cfg(all(feature = "pie-wrap", feature = "signing"))]
pub type PieWrappedSecretKey =
    paseto_core::paserk::PieWrappedKey<core::V6, paseto_core::version::Secret>;
