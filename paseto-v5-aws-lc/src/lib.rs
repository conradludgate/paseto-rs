//! PASETO v5 using AWS-LC for ML-DSA-87 signatures and symmetric encryption.
//!
//! Enable `fips` to use the AWS-LC FIPS module, or `non-fips` to require the
//! non-FIPS backend. These features are mutually exclusive. Without either,
//! AWS-LC uses its default backend.
//!
//! New signing keys are generated inside AWS-LC. Secret-key encodings contain
//! the 32-byte ML-DSA seed; importing a seed preserves its existing provenance.
//!
//! This crate is unpublished. Plaintext key encodings follow the
//! [post-quantum PASERK draft](https://github.com/paseto-standard/paserk/pull/22).
//! Key wrapping and sealing are not implemented.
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
