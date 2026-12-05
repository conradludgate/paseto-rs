//! PASETO v5 using AWS-LC for ML-DSA-87 signatures and symmetric encryption.
//!
//! Enable `fips` to use the AWS-LC FIPS module, or `non-fips` to require the
//! non-FIPS backend. These features are mutually exclusive. Without either,
//! AWS-LC uses its default backend.
//!
//! New signing keys are generated inside AWS-LC. Secret-key encodings contain
//! the 32-byte ML-DSA seed; importing a seed preserves its existing provenance.
//!
//! Plaintext key encodings follow the
//! [post-quantum PASERK draft](https://github.com/paseto-standard/paserk/pull/22).
//! Key IDs, wrapping and sealing are not implemented by this backend.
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

/// A token with publicly readable data, but not yet verified.
#[cfg(feature = "verifying")]
pub type SignedToken<M, F = ()> = paseto_core::SignedToken<core::V5, M, F>;
/// A token with secret data.
#[cfg(feature = "decrypting")]
pub type EncryptedToken<M, F = ()> = paseto_core::EncryptedToken<core::V5, M, F>;
/// A [`SignedToken`] that has been verified.
#[cfg(feature = "verifying")]
pub type UnsignedToken<M, F = ()> = paseto_core::UnsignedToken<core::V5, M, F>;
/// An [`EncryptedToken`] that has been decrypted.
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

/// A plaintext encoding of a key.
pub type KeyText<K> = paseto_core::paserk::KeyText<core::V5, K>;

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
