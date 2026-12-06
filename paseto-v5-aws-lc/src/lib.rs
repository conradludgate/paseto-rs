//! PASETO v5 using AWS-LC for ML-DSA-87 signatures and symmetric encryption.
//!
//! Enable `fips` to use the AWS-LC FIPS module, or `non-fips` to require the
//! non-FIPS backend. These features are mutually exclusive. Without either,
//! AWS-LC uses its default backend.
//!
//! New signing keys are generated inside AWS-LC. Secret-key encodings contain
//! the 32-byte ML-DSA seed; importing a seed preserves its existing provenance.
//!
//! Key encodings, IDs, wrapping and recipient sealing follow the
//! [PASERK specification](https://github.com/paseto-standard/paserk/tree/a2ecad241aebc4b2e861a4f37c0a165d0c0d4f4a).
//!
//! # PASERK plaintext keys
//!
//! Format a public key with `to_string()`. For local and secret keys,
//! `expose_key().to_string()` exports the secret material in plaintext.
//! Parse that text into the corresponding key type. Use [`KeyText`] for raw bytes:
//!
//! ```
//! # #[cfg(feature = "signing")] {
//! use paseto_v5_aws_lc::{KeyText, SecretKey};
//! let seed = [7; 32];
//! let key: SecretKey = KeyText::from_raw_bytes(&seed).try_into()?;
//! let text = key.expose_key().to_string();
//! let restored: SecretKey = text.parse()?;
//! assert_eq!(restored.expose_key().as_raw_bytes(), &seed);
//! # }
//! # Ok::<(), paseto_v5_aws_lc::PasetoError>(())
//! ```
//!
//! # Sign and verify a public token
//!
//! ```
//! # #[cfg(feature = "signing")] {
//! use paseto_v5_aws_lc::{SecretKey, SignedToken, UnsignedToken};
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
//! # Ok::<(), paseto_v5_aws_lc::PasetoError>(())
//! ```
//!
//! # Encrypt and decrypt a local token
//!
//! ```
//! # #[cfg(feature = "encrypting")] {
//! use paseto_v5_aws_lc::{EncryptedToken, LocalKey, UnencryptedToken};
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
//! # Ok::<(), paseto_v5_aws_lc::PasetoError>(())
//! ```
//!
//! # Key IDs, wrapping and recipient sealing
//!
//! Generate a key ID with `id()`. Public keys implement `Display`; for local or
//! signing keys, `expose_key().to_string()` explicitly exports the secret material.
//! Use password or PIE wrapping to protect either kind of secret key. Sealing
//! protects a local key for a recipient who holds the matching PKE private key.
//!
//! ```
//! # #[cfg(feature = "paserk")] {
//! use paseto_v5_aws_lc::{LocalKey, PasswordWrappedLocalKey, PieWrappedLocalKey, PkeSecretKey, SealedKey};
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
//! # Ok::<(), paseto_v5_aws_lc::PasetoError>(())
//! ```
#![forbid(unsafe_code)]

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
pub type SignedToken<M, F = ()> = paseto_core::SignedToken<core::V5, M, F>;
/// A token with secret data.
#[cfg(feature = "decrypting")]
pub type EncryptedToken<M, F = ()> = paseto_core::EncryptedToken<core::V5, M, F>;
/// Claims to sign, or claims returned by [`SignedToken::verify`].
#[cfg(feature = "verifying")]
pub type UnsignedToken<M, F = ()> = paseto_core::UnsignedToken<core::V5, M, F>;
/// Claims to encrypt, or claims returned by [`EncryptedToken::decrypt`].
#[cfg(feature = "decrypting")]
pub type UnencryptedToken<M, F = ()> = paseto_core::UnencryptedToken<core::V5, M, F>;

/// Private key used for token encryption and decryption.
#[cfg(feature = "decrypting")]
pub type LocalKey = paseto_core::LocalKey<core::V5>;
/// Public key used for signature verification.
#[cfg(feature = "verifying")]
pub type PublicKey = paseto_core::PublicKey<core::V5>;
/// Private key used for token signing.
#[cfg(feature = "signing")]
pub type SecretKey = paseto_core::SecretKey<core::V5>;

/// Public key used for [`sealing`](LocalKey::seal) a [`LocalKey`] for a recipient.
///
/// Raw import and export use the 1568-byte ML-KEM-1024 encapsulation key.
/// The specification's `.public` encoding is for ML-DSA keys.
#[cfg(feature = "pke")]
pub type PkePublicKey = paseto_core::PkePublicKey<core::V5>;
/// Private key used for [`unsealing`](SealedKey::unseal) a sealed [`LocalKey`].
///
/// AWS-LC exports the expanded 3168-byte ML-KEM-1024 decapsulation key.
/// PHP and RustCrypto use the original 64-byte ML-KEM seed. AWS-LC cannot recover
/// that seed from an expanded key.
#[cfg(feature = "pke")]
pub type PkeSecretKey = paseto_core::PkeSecretKey<core::V5>;

/// A short ID for a key.
#[cfg(feature = "id")]
pub type KeyId<K> = paseto_core::paserk::KeyId<core::V5, K>;
/// Exported key bytes. Local and signing keys also support PASERK text.
pub type KeyText<K> = paseto_core::paserk::KeyText<core::V5, K>;
/// An asymmetrically encrypted [`LocalKey`].
#[cfg(feature = "pke")]
pub type SealedKey = paseto_core::paserk::SealedKey<core::V5>;

/// A password-encrypted [`LocalKey`].
#[cfg(feature = "pbkw")]
pub type PasswordWrappedLocalKey =
    paseto_core::paserk::PasswordWrappedKey<core::V5, paseto_core::version::Local>;

/// A password-encrypted [`SecretKey`].
#[cfg(all(feature = "pbkw", feature = "signing"))]
pub type PasswordWrappedSecretKey =
    paseto_core::paserk::PasswordWrappedKey<core::V5, paseto_core::version::Secret>;

/// A symmetrically wrapped [`LocalKey`].
#[cfg(feature = "pie-wrap")]
pub type PieWrappedLocalKey =
    paseto_core::paserk::PieWrappedKey<core::V5, paseto_core::version::Local>;

/// A symmetrically wrapped [`SecretKey`].
#[cfg(all(feature = "pie-wrap", feature = "signing"))]
pub type PieWrappedSecretKey =
    paseto_core::paserk::PieWrappedKey<core::V5, paseto_core::version::Secret>;

#[cfg(all(test, feature = "fips"))]
#[test]
fn fips_backend_is_enabled() {
    aws_lc_rs::try_fips_mode().expect("the fips feature must select the FIPS module");
}

#[cfg(all(test, feature = "non-fips"))]
#[test]
fn non_fips_backend_is_enabled() {
    assert!(aws_lc_rs::try_fips_mode().is_err());
}
