//! PASETO core traits and types.
//!
//! This library is mainly offered for crypto developers to write PASETO
//! libraries easily.
//!
//! See:
//! * <https://crates.io/crates/paseto-v3>
//! * <https://crates.io/crates/paseto-v3-aws-lc>
//! * <https://crates.io/crates/paseto-v4>
//! * <https://crates.io/crates/paseto-v4-sodium>

#![no_std]
#![deny(unsafe_code)]

#[macro_use]
extern crate alloc;

#[cfg(test)]
extern crate std;

#[macro_use]
pub mod encodings;

mod base64;
pub mod key;
pub mod pae;
pub mod paserk;
pub mod tokens;
pub mod validation;
pub mod version;

use alloc::boxed::Box;
use core::error::Error;

/// Private key used for [`encryption`](crate::UnencryptedToken::encrypt) and [`decryption`](crate::EncryptedToken::decrypt)
pub type LocalKey<V> = key::Key<V, version::Local>;
/// Public key used for signature [`verification`](crate::SignedToken::verify)
pub type PublicKey<V> = key::Key<V, version::Public>;
/// Private key used for token [`signing`](crate::UnsignedToken::sign)
pub type SecretKey<V> = key::Key<V, version::Secret>;
/// Public key used for [`sealing`](crate::LocalKey::seal) a [`LocalKey`] for a recipient.
///
/// Exchange its public bytes with `key.expose_key().as_raw_bytes()` and import them
/// with [`KeyText::from_raw_bytes`](paserk::KeyText::from_raw_bytes) followed by `try_into()`.
pub type PkePublicKey<V> = key::Key<V, version::PkePublic>;
/// Private key used for [`unsealing`](crate::paserk::SealedKey::unseal) a sealed [`LocalKey`]
pub type PkeSecretKey<V> = key::Key<V, version::PkeSecret>;

/// A signed token with publicly readable claims. Use [`SignedToken::verify`] to authenticate them.
pub type SignedToken<V, M, F = ()> = tokens::SealedToken<V, version::Public, M, F>;
/// A token with secret data
pub type EncryptedToken<V, M, F = ()> = tokens::SealedToken<V, version::Local, M, F>;
/// Claims to sign, or claims returned by [`SignedToken::verify`].
pub type UnsignedToken<V, M, F = ()> = tokens::UnsealedToken<V, version::Public, M, F>;
/// Claims to encrypt, or claims returned by [`EncryptedToken::decrypt`].
pub type UnencryptedToken<V, M, F = ()> = tokens::UnsealedToken<V, version::Local, M, F>;

mod sealed {
    pub trait Sealed {}
}

#[derive(Debug)]
#[non_exhaustive]
/// Error returned for all PASETO and PASERK operations that can fail
pub enum PasetoError {
    /// The token was not Base64 URL encoded correctly.
    Base64DecodeError,
    /// Could not decode the provided key string
    InvalidKey,
    /// The PASETO or PASERK was not of a valid form
    InvalidToken,
    /// Could not verify/decrypt the PASETO/PASERK.
    CryptoError,
    /// PASETO claims failed validation.
    ClaimsError,
    /// There was an error with payload processing
    PayloadError(Box<dyn Error + Send + Sync>),
}

impl Error for PasetoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            PasetoError::PayloadError(x) => Some(&**x),
            _ => None,
        }
    }
}

impl core::fmt::Display for PasetoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PasetoError::Base64DecodeError => f.write_str("The token could not be base64 decoded"),
            PasetoError::InvalidKey => f.write_str("Could not parse the key"),
            PasetoError::InvalidToken => f.write_str("Could not parse the token"),
            PasetoError::CryptoError => f.write_str("Token signature could not be validated"),
            PasetoError::ClaimsError => f.write_str("Token claims could not be validated"),
            PasetoError::PayloadError(x) => {
                write!(f, "there was an error with the payload encoding: {x}")
            }
        }
    }
}
