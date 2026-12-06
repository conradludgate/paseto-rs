use alloc::boxed::Box;
#[cfg(feature = "signing")]
use alloc::vec::Vec;

use p384::ecdsa::Signature;
use paseto_core::PasetoError;
use paseto_core::key::KeyBackend;
use paseto_core::pae::{WriteBytes, pre_auth_encode};
use paseto_core::version::Public;

#[cfg(feature = "signing")]
use super::SecretKey;
use super::{PublicKey, V3};

impl KeyBackend<Public> for V3 {
    type Key = PublicKey;

    fn decode(bytes: &[u8]) -> Result<PublicKey, PasetoError> {
        p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
            .map(PublicKey)
            .map_err(|_| PasetoError::InvalidKey)
    }
    fn encode(key: &PublicKey) -> Box<[u8]> {
        key.0
            .to_sec1_point(true)
            .as_bytes()
            .to_vec()
            .into_boxed_slice()
    }
}

#[cfg(feature = "signing")]
impl KeyBackend<paseto_core::version::Secret> for V3 {
    type Key = SecretKey;

    fn decode(bytes: &[u8]) -> Result<SecretKey, PasetoError> {
        if bytes.len() != 48 {
            return Err(PasetoError::InvalidKey);
        }
        let sk = p384::SecretKey::from_slice(bytes).map_err(|_| PasetoError::InvalidKey)?;
        Ok(SecretKey(sk.into()))
    }
    fn encode(key: &SecretKey) -> Box<[u8]> {
        key.0.to_bytes().to_vec().into_boxed_slice()
    }
}

#[cfg(feature = "signing")]
impl SecretKey {
    pub(crate) fn random() -> Result<Self, PasetoError> {
        let mut bytes = hybrid_array::Array::default();
        loop {
            getrandom::fill(&mut bytes).map_err(|_| PasetoError::CryptoError)?;
            if let Ok(key) = p384::ecdsa::SigningKey::from_bytes(&bytes).map(Self) {
                break Ok(key);
            }
        }
    }
}

#[cfg(feature = "signing")]
impl paseto_core::version::SealingVersion<Public> for V3 {
    fn unsealing_key(key: &SecretKey) -> PublicKey {
        PublicKey(*key.0.verifying_key())
    }

    fn random() -> Result<SecretKey, PasetoError> {
        SecretKey::random()
    }

    fn nonce() -> Result<[u8; 0], PasetoError> {
        Ok([])
    }

    fn dangerous_seal_with_nonce(
        key: &SecretKey,
        encoding: &'static str,
        mut payload: Vec<u8>,
        footer: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, PasetoError> {
        use p384::ecdsa::signature::DigestSigner;

        let signature: Signature = key.0.sign_digest(|d: &mut sha2::Sha384| {
            update_preauth_public(d, key.0.verifying_key(), encoding, &payload, footer, aad);
        });
        let signature = signature.normalize_s();

        payload.extend_from_slice(&signature.to_bytes());

        Ok(payload)
    }
}

impl paseto_core::version::UnsealingVersion<Public> for V3 {
    type Nonce = [u8; 0];
    type Tag = [u8; 96];

    fn unseal<'a>(
        key: &PublicKey,
        encoding: &'static str,
        payload: &'a mut [u8],
        footer: &[u8],
        aad: &[u8],
    ) -> Result<&'a [u8], PasetoError> {
        use p384::ecdsa::signature::DigestVerifier;

        let (cleartext, tag) = payload
            .split_last_chunk::<96>()
            .ok_or(PasetoError::InvalidToken)?;

        let tag: &[u8; 96] = tag;
        let signature = Signature::from_bytes(tag.into()).map_err(|_| PasetoError::InvalidToken)?;
        DigestVerifier::<sha2::Sha384, Signature>::verify_digest(
            &key.0,
            |d: &mut sha2::Sha384| {
                update_preauth_public(d, &key.0, encoding, cleartext, footer, aad);
                Ok(())
            },
            &signature,
        )
        .map_err(|_| PasetoError::CryptoError)?;

        Ok(cleartext)
    }
}
fn update_preauth_public(
    digest: &mut sha2::Sha384,
    key: &p384::ecdsa::VerifyingKey,
    encoding: &'static str,
    cleartext: &[u8],
    footer: &[u8],
    aad: &[u8],
) {
    use paseto_core::key::KeyType;
    struct Context<'a>(&'a mut sha2::Sha384);
    impl WriteBytes for Context<'_> {
        fn write(&mut self, slice: &[u8]) {
            use digest::Update;
            self.0.update(slice);
        }
    }

    let key = key.to_sec1_point(true);

    pre_auth_encode(
        [
            &[key.as_bytes()],
            &[
                "v3".as_bytes(),
                encoding.as_bytes(),
                Public::HEADER.as_bytes(),
            ],
            &[cleartext],
            &[footer],
            &[aad],
        ],
        Context(digest),
    );
}
