//! k5.seal uses ML-KEM-1024, SHA-384, AES-256-CTR and HMAC-SHA384.
use std::sync::Arc;

use aws_lc_rs::{cipher, constant_time, digest, hmac, kem};
use paseto_core::PasetoError;
use paseto_core::key::KeyBackend;
use paseto_core::paserk::{PkeSealingVersion, PkeUnsealingVersion};
use paseto_core::version::{PkePublic, PkeSecret};

use super::{Cipher, LocalKey, V5};

const HEADER: &[u8] = b"k5.seal.";
const CIPHERTEXT_LEN: usize = 1568;

pub struct RecipientPublic {
    key: kem::EncapsulationKey,
    bytes: kem::EncapsulationKeyBytes<'static>,
}

pub struct RecipientSecret {
    key: kem::DecapsulationKey,
    bytes: kem::DecapsulationKeyBytes<'static>,
    public: Arc<RecipientPublic>,
}

impl KeyBackend<PkePublic> for V5 {
    type Key = Arc<RecipientPublic>;

    fn decode(bytes: &[u8]) -> Result<Self::Key, PasetoError> {
        let key = kem::EncapsulationKey::new(&kem::ML_KEM_1024, bytes)
            .map_err(|_| PasetoError::InvalidKey)?;
        let bytes = key.key_bytes().map_err(|_| PasetoError::CryptoError)?;
        Ok(Arc::new(RecipientPublic { key, bytes }))
    }

    fn encode(key: &Self::Key) -> Box<[u8]> {
        key.bytes.as_ref().into()
    }
}

impl KeyBackend<PkeSecret> for V5 {
    type Key = Arc<RecipientSecret>;

    fn decode(bytes: &[u8]) -> Result<Self::Key, PasetoError> {
        let key = kem::DecapsulationKey::new(&kem::ML_KEM_1024, bytes)
            .map_err(|_| PasetoError::InvalidKey)?;
        recipient_secret(key)
    }

    fn encode(key: &Self::Key) -> Box<[u8]> {
        key.bytes.as_ref().into()
    }
}

fn recipient_secret(key: kem::DecapsulationKey) -> Result<Arc<RecipientSecret>, PasetoError> {
    let bytes = key.key_bytes().map_err(|_| PasetoError::CryptoError)?;
    // The expanded ML-KEM-1024 dk is dkPKE || ek || H(ek) || z (FIPS 203).
    // AWS-LC's raw secret import does not attach an encapsulation key handle.
    let raw: &[u8; 3168] = bytes
        .as_ref()
        .try_into()
        .map_err(|_| PasetoError::InvalidKey)?;
    let ek = &raw[1536..3104];
    let hash = digest::digest(&digest::SHA3_256, ek);
    constant_time::verify_slices_are_equal(hash.as_ref(), &raw[3104..3136])
        .map_err(|_| PasetoError::InvalidKey)?;
    let public = <V5 as KeyBackend<PkePublic>>::decode(ek)?;
    Ok(Arc::new(RecipientSecret { key, bytes, public }))
}

fn derive(
    label: u8,
    shared: &kem::SharedSecret,
    ct: &[u8],
    pk: &RecipientPublic,
) -> digest::Digest {
    let mut ctx = digest::Context::new(&digest::SHA384);
    ctx.update(&[label]);
    ctx.update(HEADER);
    ctx.update(shared.as_ref());
    ctx.update(ct);
    ctx.update(pk.bytes.as_ref());
    ctx.finish()
}

fn cipher(
    shared: &kem::SharedSecret,
    ct: &[u8],
    pk: &RecipientPublic,
) -> Result<Cipher, PasetoError> {
    let material = derive(1, shared, ct, pk);
    let (key, iv) = material
        .as_ref()
        .split_last_chunk::<16>()
        .ok_or(PasetoError::CryptoError)?;
    let key = cipher::UnboundCipherKey::new(&cipher::AES_256, key)
        .map_err(|_| PasetoError::CryptoError)?;
    Ok(Cipher(key, iv.into()))
}

fn tag(shared: &kem::SharedSecret, ct: &[u8], pk: &RecipientPublic, encrypted: &[u8]) -> hmac::Tag {
    let material = derive(2, shared, ct, pk);
    let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA384, material.as_ref()));
    mac.update(HEADER);
    mac.update(ct);
    mac.update(encrypted);
    mac.sign()
}

impl PkeSealingVersion for V5 {
    fn seal_key(pk: &Arc<RecipientPublic>, key: &mut LocalKey) -> Result<Box<[u8]>, PasetoError> {
        let (ct, shared) = pk.key.encapsulate().map_err(|_| PasetoError::CryptoError)?;
        let ct = ct.as_ref();
        cipher(&shared, ct, pk)?.apply_keystream(&mut key.0)?;
        let tag = tag(&shared, ct, pk, &key.0);
        Ok([tag.as_ref(), ct, &key.0].concat().into_boxed_slice())
    }
}

impl PkeUnsealingVersion for V5 {
    fn random_pke_secret_key() -> Result<Arc<RecipientSecret>, PasetoError> {
        let key = kem::DecapsulationKey::generate(&kem::ML_KEM_1024)
            .map_err(|_| PasetoError::CryptoError)?;
        recipient_secret(key)
    }

    fn pke_public_key_from_secret(sk: &Arc<RecipientSecret>) -> Arc<RecipientPublic> {
        sk.public.clone()
    }

    fn unseal_key(sk: &Arc<RecipientSecret>, data: Box<[u8]>) -> Result<LocalKey, PasetoError> {
        let (expected, rest) = data
            .split_first_chunk::<48>()
            .ok_or(PasetoError::InvalidKey)?;
        let (ct, encrypted) = rest
            .split_first_chunk::<CIPHERTEXT_LEN>()
            .ok_or(PasetoError::InvalidKey)?;
        let mut key = LocalKey(encrypted.try_into().map_err(|_| PasetoError::InvalidKey)?);
        let shared = sk
            .key
            .decapsulate(kem::Ciphertext::from(ct.as_slice()))
            .map_err(|_| PasetoError::CryptoError)?;
        let actual = tag(&shared, ct, &sk.public, encrypted);
        constant_time::verify_slices_are_equal(actual.as_ref(), expected)
            .map_err(|_| PasetoError::CryptoError)?;
        cipher(&shared, ct, &sk.public)?.apply_keystream(&mut key.0)?;
        Ok(key)
    }
}
