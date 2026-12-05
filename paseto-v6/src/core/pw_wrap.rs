use alloc::vec::Vec;

use blake2::Blake2bMac;
use chacha20::XChaCha20;
use cipher::StreamCipher;
use digest::Mac;
use hybrid_array::Array;
use hybrid_array::sizes::U32;
use paseto_core::PasetoError;
use paseto_core::paserk::PwWrapVersion;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, big_endian};

use super::V6;

fn wrap_keys(pass: &[u8], prefix: &Prefix) -> Result<(XChaCha20, Blake2bMac<U32>), PasetoError> {
    use cipher::KeyIvInit;
    use digest::KeyInit;

    let mut key = secret!([0u8; 32]);
    let key_bytes: &mut [u8; 32] = &mut key;
    prefix
        .params
        .pbkdf()?
        .hash_password_into(pass, &prefix.salt, key_bytes)
        .map_err(|_| PasetoError::CryptoError)?;

    let key_bytes: &[u8; 32] = &key;
    let ek = secret!(kdf(key_bytes, 0xFF));
    let ak = secret!(kdf(key_bytes, 0xFE));

    let ek_bytes: &Array<u8, U32> = &ek;
    let ak_bytes: &Array<u8, U32> = &ak;
    let cipher = XChaCha20::new(ek_bytes, (&prefix.nonce).into());
    let mac = blake2::Blake2bMac::new_from_slice(ak_bytes).expect("key should be valid");
    Ok((cipher, mac))
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Prefix {
    salt: [u8; 16],
    params: Params,
    nonce: [u8; 24],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Suffix {
    tag: [u8; 32],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
pub struct Params {
    mem: big_endian::U64,
    time: big_endian::U32,
    para: big_endian::U32,
}

const WRAPPED_LEN: usize = size_of::<Prefix>() + 32 + size_of::<Suffix>();

impl Default for Params {
    fn default() -> Self {
        const {
            Self {
                mem: big_endian::U64::new(argon2::Params::DEFAULT_M_COST as u64 * 1024),
                time: big_endian::U32::new(argon2::Params::DEFAULT_T_COST),
                para: big_endian::U32::new(argon2::Params::DEFAULT_P_COST),
            }
        }
    }
}

impl Params {
    fn pbkdf(&self) -> Result<argon2::Argon2<'static>, PasetoError> {
        let mem = self.mem.get();
        let mem = mem / 1024;
        let mem = u32::try_from(mem).map_err(|_| PasetoError::InvalidKey)?;

        let params = argon2::ParamsBuilder::new()
            .m_cost(mem)
            .p_cost(self.para.get())
            .t_cost(self.time.get())
            .build()
            .map_err(|_| PasetoError::InvalidKey)?;

        Ok(argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        ))
    }
}

impl PwWrapVersion for V6 {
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

        let (mut cipher, mut mac) = wrap_keys(pass, prefix)?;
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

        let (mut cipher, mut mac) = wrap_keys(pass, prefix)?;
        auth(&mut mac, header, prefix, ciphertext);
        mac.verify((&suffix.tag).into())
            .map_err(|_| PasetoError::CryptoError)?;

        cipher.apply_keystream(ciphertext);

        Ok(ciphertext)
    }
}

fn kdf(key: &[u8], sep: u8) -> Array<u8, U32> {
    use digest::Digest;

    let mut mac = blake2::Blake2b::<U32>::default();
    mac.update([sep]);
    mac.update(key);
    mac.finalize()
}

fn auth(
    mac: &mut blake2::Blake2bMac<U32>,
    header: &'static str,
    prefix: &Prefix,
    ciphertext: &[u8],
) {
    mac.update(b"k6");
    mac.update(header.as_bytes());
    mac.update(prefix.as_bytes());
    mac.update(ciphertext);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn memory_cost_is_rounded_down_to_kibibytes() {
        for mem in [8192, 8193, 9215] {
            let params = Params {
                mem: big_endian::U64::new(mem),
                time: big_endian::U32::new(1),
                para: big_endian::U32::new(1),
            };
            assert_eq!(params.pbkdf().unwrap().params().m_cost(), 8);
        }
    }

    #[test]
    fn memory_bytes_are_authenticated_without_rounding() {
        let mut params = Params {
            mem: big_endian::U64::new(8192),
            time: big_endian::U32::new(1),
            para: big_endian::U32::new(1),
        };
        let mut wrapped =
            <V6 as PwWrapVersion>::pw_wrap_key(".local-pw.", b"password", &params, vec![7; 32])
                .unwrap();
        let (prefix, _) = Prefix::mut_from_prefix(&mut wrapped).unwrap();
        prefix.params.mem = big_endian::U64::new(8193);
        assert!(matches!(
            <V6 as PwWrapVersion>::pw_unwrap_key(".local-pw.", b"password", &mut wrapped),
            Err(PasetoError::CryptoError)
        ));
        params.mem = big_endian::U64::new(8193);
        let mut wrapped =
            <V6 as PwWrapVersion>::pw_wrap_key(".local-pw.", b"password", &params, vec![7; 32])
                .unwrap();
        assert_eq!(wrapped.len(), 120);
        assert_eq!(
            <V6 as PwWrapVersion>::get_params(&wrapped)
                .unwrap()
                .mem
                .get(),
            8193
        );
        let raw =
            <V6 as PwWrapVersion>::pw_unwrap_key(".local-pw.", b"password", &mut wrapped).unwrap();
        assert_eq!(raw, &[7; 32]);
    }

    #[test]
    fn wrapped_keys_have_the_required_length() {
        let params = Params {
            mem: big_endian::U64::new(8192),
            time: big_endian::U32::new(1),
            para: big_endian::U32::new(1),
        };
        for header in [".local-pw.", ".secret-pw."] {
            let mut wrapped =
                <V6 as PwWrapVersion>::pw_wrap_key(header, b"password", &params, vec![7; 32])
                    .unwrap();
            assert_eq!(wrapped.len(), WRAPPED_LEN);
            assert!(<V6 as PwWrapVersion>::get_params(&wrapped).is_ok());
            assert_eq!(
                <V6 as PwWrapVersion>::pw_unwrap_key(header, b"password", &mut wrapped).unwrap(),
                &[7; 32]
            );
            for key_len in [0, 31, 33, 64] {
                assert!(matches!(
                    <V6 as PwWrapVersion>::pw_wrap_key(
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
            mem: big_endian::U64::new(8192),
            time: big_endian::U32::new(1),
            para: big_endian::U32::new(1),
        };
        let wrapped =
            <V6 as PwWrapVersion>::pw_wrap_key(".local-pw.", b"password", &params, vec![7; 32])
                .unwrap();
        for len in [0, WRAPPED_LEN - 1, WRAPPED_LEN + 1] {
            let mut invalid = wrapped.clone();
            invalid.resize(len, 0);
            assert!(matches!(
                <V6 as PwWrapVersion>::get_params(&invalid),
                Err(PasetoError::InvalidKey)
            ));
            assert!(matches!(
                <V6 as PwWrapVersion>::pw_unwrap_key(".local-pw.", b"password", &mut invalid),
                Err(PasetoError::InvalidKey)
            ));
        }
    }
}
