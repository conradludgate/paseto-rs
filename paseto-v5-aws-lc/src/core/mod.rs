#[cfg(feature = "decrypting")]
mod local;
#[cfg(feature = "pie-wrap")]
mod pie_wrap;
#[cfg(feature = "pke")]
mod pke;
#[cfg(feature = "verifying")]
mod public;
#[cfg(feature = "pbkw")]
mod pw_wrap;

pub struct V5;

impl paseto_core::version::Version for V5 {
    const HEADER: &'static str = "v5";
    const PASERK_HEADER: &'static str = "k5";
}

#[cfg(feature = "decrypting")]
#[derive(Clone)]
#[cfg_attr(feature = "zeroize", derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop))]
pub struct LocalKey([u8; 32]);

#[cfg(feature = "verifying")]
#[derive(Clone)]
pub struct PublicKey(aws_lc_rs::signature::ParsedPublicKey);

#[cfg(feature = "signing")]
#[derive(Clone)]
#[cfg_attr(feature = "zeroize", derive(zeroize::ZeroizeOnDrop))]
pub struct SecretKey {
    // AWS-LC owns and clears the native private key when its last handle drops.
    #[cfg_attr(feature = "zeroize", zeroize(skip))]
    keypair: aws_lc_rs::signature::PqdsaKeyPair,
    seed: [u8; 32],
}

#[cfg(feature = "decrypting")]
struct Cipher(
    aws_lc_rs::cipher::UnboundCipherKey,
    aws_lc_rs::iv::FixedLength<16>,
);

#[cfg(feature = "decrypting")]
impl Cipher {
    fn apply_keystream(self, inout: &mut [u8]) -> Result<(), paseto_core::PasetoError> {
        aws_lc_rs::cipher::EncryptingKey::ctr(self.0)
            .map_err(|_| paseto_core::PasetoError::CryptoError)?
            .less_safe_encrypt(inout, aws_lc_rs::cipher::EncryptionContext::Iv128(self.1))
            .map_err(|_| paseto_core::PasetoError::CryptoError)?;
        Ok(())
    }
}

#[cfg(feature = "id")]
impl paseto_core::paserk::IdVersion for V5 {
    fn hash_key(key_header: &'static str, key_data: &[u8]) -> [u8; 33] {
        use aws_lc_rs::digest::{self, SHA384};

        let mut ctx = digest::Context::new(&SHA384);
        ctx.update(b"k5");
        ctx.update(key_header.as_bytes());
        ctx.update(key_data);
        let hash = ctx.finish();
        hash.as_ref()[..33].try_into().unwrap()
    }
}
