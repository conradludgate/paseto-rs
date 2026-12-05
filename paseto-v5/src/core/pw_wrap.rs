use alloc::vec::Vec;

use cipher::StreamCipher;
use digest::Mac;
use hybrid_array::Array;
use hybrid_array::sizes::{U32, U48};
use paseto_core::PasetoError;
use paseto_core::paserk::PwWrapVersion;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian};

use super::V5;

fn wrap_keys(
    pass: &[u8],
    prefix: &Prefix,
) -> (ctr::Ctr64BE<aes::Aes256>, hmac::Hmac<sha2::Sha384>) {
    use cipher::KeyIvInit;
    use digest::KeyInit;

    let key = secret!(
        pbkdf2::pbkdf2_array::<hmac::Hmac<sha2::Sha384>, 32>(
            pass,
            &prefix.salt,
            prefix.params.iterations.get(),
        )
        .expect("HMAC accepts all password length inputs")
    );

    let key_bytes: &[u8; 32] = &key;
    let ek_full = secret!(kdf(key_bytes, 0xFF));
    let ek_bytes: &Array<u8, U48> = &ek_full;
    let (ek, _) = ek_bytes.split::<U32>();
    let ak = secret!(kdf(key_bytes, 0xFE));

    let cipher = ctr::Ctr64BE::<aes::Aes256>::new(&ek, (&prefix.nonce).into());
    let mac = hmac::Hmac::new_from_slice(&ak).expect("key should be valid");
    (cipher, mac)
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Prefix {
    salt: [u8; 32],
    params: Params,
    nonce: [u8; 16],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Suffix {
    tag: [u8; 48],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
pub struct Params {
    iterations: big_endian::U32,
}

const WRAPPED_LEN: usize = size_of::<Prefix>() + 32 + size_of::<Suffix>();

impl Default for Params {
    fn default() -> Self {
        const {
            Self {
                iterations: big_endian::U32::new(100_000),
            }
        }
    }
}

impl PwWrapVersion for V5 {
    type Params = Params;

    fn pw_wrap_key(
        header: &'static str,
        pass: &[u8],
        params: &Params,
        mut key_data: Vec<u8>,
    ) -> Result<Vec<u8>, PasetoError> {
        if key_data.len() != 32 {
            return Err(PasetoError::InvalidKey);
        }
        let mut out =
            Vec::with_capacity(size_of::<Prefix>() + key_data.len() + size_of::<Suffix>());
        out.extend_from_slice(&[0; size_of::<Prefix>()]);
        let prefix = Prefix::mut_from_bytes(&mut out).expect("should be correct size");

        prefix.params = *params;
        getrandom::fill(&mut prefix.salt).map_err(|_| PasetoError::CryptoError)?;
        getrandom::fill(&mut prefix.nonce).map_err(|_| PasetoError::CryptoError)?;

        let (mut cipher, mut mac) = wrap_keys(pass, prefix);
        cipher.apply_keystream(&mut key_data);
        auth(&mut mac, header, prefix, &key_data);

        out.extend_from_slice(&key_data);
        out.extend_from_slice(&mac.finalize().into_bytes());
        Ok(out)
    }

    fn get_params(key_data: &[u8]) -> Result<Self::Params, PasetoError> {
        if key_data.len() != WRAPPED_LEN {
            return Err(PasetoError::InvalidKey);
        }
        let (prefix, _) = Prefix::ref_from_prefix(key_data).map_err(|_| PasetoError::InvalidKey)?;
        Ok(prefix.params)
    }

    fn pw_unwrap_key<'key>(
        header: &'static str,
        pass: &[u8],
        key_data: &'key mut [u8],
    ) -> Result<&'key [u8], PasetoError> {
        if key_data.len() != WRAPPED_LEN {
            return Err(PasetoError::InvalidKey);
        }
        let (prefix, ciphertext) =
            Prefix::mut_from_prefix(key_data).map_err(|_| PasetoError::InvalidKey)?;
        let (ciphertext, suffix) =
            Suffix::mut_from_suffix(ciphertext).map_err(|_| PasetoError::InvalidKey)?;

        let (mut cipher, mut mac) = wrap_keys(pass, prefix);
        auth(&mut mac, header, prefix, ciphertext);
        mac.verify((&suffix.tag).into())
            .map_err(|_| PasetoError::CryptoError)?;

        cipher.apply_keystream(ciphertext);

        Ok(ciphertext)
    }
}

fn kdf(key: &[u8], sep: u8) -> Array<u8, U48> {
    use digest::Digest;

    let mut mac = sha2::Sha384::default();
    mac.update([sep]);
    mac.update(key);
    mac.finalize()
}

fn auth(
    mac: &mut hmac::Hmac<sha2::Sha384>,
    header: &'static str,
    prefix: &Prefix,
    ciphertext: &[u8],
) {
    mac.update(b"k5");
    mac.update(header.as_bytes());
    mac.update(prefix.as_bytes());
    mac.update(ciphertext);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn wrapped_keys_have_the_required_length() {
        let params = Params {
            iterations: big_endian::U32::new(1),
        };
        for header in [".local-pw.", ".secret-pw."] {
            let mut wrapped =
                <V5 as PwWrapVersion>::pw_wrap_key(header, b"password", &params, vec![7; 32])
                    .unwrap();
            assert_eq!(wrapped.len(), WRAPPED_LEN);
            assert!(<V5 as PwWrapVersion>::get_params(&wrapped).is_ok());
            assert_eq!(
                <V5 as PwWrapVersion>::pw_unwrap_key(header, b"password", &mut wrapped).unwrap(),
                &[7; 32]
            );
            for key_len in [0, 31, 33, 64] {
                assert!(matches!(
                    <V5 as PwWrapVersion>::pw_wrap_key(
                        header,
                        b"password",
                        &params,
                        vec![7; key_len]
                    ),
                    Err(PasetoError::InvalidKey)
                ));
            }
        }
    }

    #[test]
    fn reject_payload_lengths_before_deriving_a_key() {
        let params = Params {
            iterations: big_endian::U32::new(1),
        };
        let wrapped =
            <V5 as PwWrapVersion>::pw_wrap_key(".local-pw.", b"password", &params, vec![7; 32])
                .unwrap();
        for len in [0, WRAPPED_LEN - 1, WRAPPED_LEN + 1] {
            let mut invalid = wrapped.clone();
            invalid.resize(len, 0);
            assert!(matches!(
                <V5 as PwWrapVersion>::get_params(&invalid),
                Err(PasetoError::InvalidKey)
            ));
            assert!(matches!(
                <V5 as PwWrapVersion>::pw_unwrap_key(".local-pw.", b"password", &mut invalid),
                Err(PasetoError::InvalidKey)
            ));
        }
    }
}
