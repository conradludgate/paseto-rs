#[cfg(feature = "signing")]
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use aws_lc_rs::signature::{ML_DSA_87, ParsedPublicKey};
use paseto_core::PasetoError;
use paseto_core::key::KeyBackend;
use paseto_core::pae::pre_auth_encode;
use paseto_core::version::{Public, UnsealingVersion};

#[cfg(feature = "signing")]
use super::SecretKey;
use super::{PublicKey, V5};

const PUBLIC_KEY_SIZE: usize = 2592;
const SIGNATURE_SIZE: usize = 4627;

impl KeyBackend<Public> for V5 {
    type Key = PublicKey;

    fn decode(bytes: &[u8]) -> Result<PublicKey, PasetoError> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(PasetoError::InvalidKey);
        }
        ParsedPublicKey::new(&ML_DSA_87, bytes)
            .map(PublicKey)
            .map_err(|_| PasetoError::InvalidKey)
    }

    fn encode(key: &PublicKey) -> Box<[u8]> {
        key.0.as_ref().into()
    }
}

#[cfg(feature = "signing")]
impl KeyBackend<paseto_core::version::Secret> for V5 {
    type Key = SecretKey;

    fn decode(bytes: &[u8]) -> Result<SecretKey, PasetoError> {
        let seed: [u8; 32] = bytes.try_into().map_err(|_| PasetoError::InvalidKey)?;
        let keypair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
            .map_err(|_| PasetoError::InvalidKey)?;
        Ok(SecretKey { keypair, seed })
    }

    fn encode(key: &SecretKey) -> Box<[u8]> {
        key.seed.into()
    }
}

#[cfg(feature = "signing")]
impl paseto_core::version::SealingVersion<Public> for V5 {
    fn unsealing_key(key: &SecretKey) -> PublicKey {
        <Self as KeyBackend<Public>>::decode(key.keypair.public_key().as_ref())
            .expect("AWS-LC generated a valid ML-DSA-87 public key")
    }

    fn random() -> Result<SecretKey, PasetoError> {
        // Generate the seed inside the module, including in FIPS builds.
        let keypair =
            PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| PasetoError::CryptoError)?;
        let encoded = keypair.to_pkcs8v1().map_err(|_| PasetoError::CryptoError)?;
        let seed = seed_from_pkcs8(encoded.as_ref()).map_err(|_| PasetoError::CryptoError)?;
        Ok(SecretKey { keypair, seed })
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
        let pae = public_pae(
            key.keypair.public_key().as_ref(),
            encoding,
            &payload,
            footer,
            aad,
        );
        let len = payload.len();
        payload.resize(len + SIGNATURE_SIZE, 0);
        // AWS-LC uses pure ML-DSA with an empty context and hedged signing.
        let written = key
            .keypair
            .sign(&pae, &mut payload[len..])
            .map_err(|_| PasetoError::CryptoError)?;
        debug_assert_eq!(written, SIGNATURE_SIZE);
        Ok(payload)
    }
}

impl UnsealingVersion<Public> for V5 {
    type Nonce = [u8; 0];
    type Tag = [u8; SIGNATURE_SIZE];

    fn unseal<'a>(
        key: &PublicKey,
        encoding: &'static str,
        payload: &'a mut [u8],
        footer: &[u8],
        aad: &[u8],
    ) -> Result<&'a [u8], PasetoError> {
        let (message, signature) = payload
            .split_last_chunk::<SIGNATURE_SIZE>()
            .ok_or(PasetoError::InvalidToken)?;
        let pae = public_pae(key.0.as_ref(), encoding, message, footer, aad);
        key.0
            .verify_sig(&pae, signature)
            .map_err(|_| PasetoError::CryptoError)?;
        Ok(message)
    }
}

fn public_pae(
    pk: &[u8],
    encoding: &'static str,
    message: &[u8],
    footer: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(pk.len() + message.len() + footer.len() + aad.len() + 64);
    pre_auth_encode(
        [
            &[pk],
            &[b"v5", encoding.as_bytes(), b".public."],
            &[message],
            &[footer],
            &[aad],
        ],
        &mut out,
    );
    out
}

#[cfg(feature = "signing")]
fn seed_from_pkcs8(encoded: &[u8]) -> Result<[u8; 32], pkcs8::Error> {
    use pkcs8::der::asn1::{ContextSpecific, OctetStringRef};
    use pkcs8::der::{Decode, Reader, SliceReader, TagNumber};

    let info = pkcs8::PrivateKeyInfoRef::from_der(encoded)?;
    info.algorithm
        .assert_algorithm_oid(pkcs8::ObjectIdentifier::new_unwrap(
            "2.16.840.1.101.3.4.3.19",
        ))?;
    if info.algorithm.parameters.is_some() {
        return Err(pkcs8::KeyError::Invalid.into());
    }
    let mut reader = SliceReader::new(info.private_key.as_bytes())?;
    let seed = ContextSpecific::<&OctetStringRef>::decode_implicit(&mut reader, TagNumber(0))?
        .ok_or(pkcs8::KeyError::Invalid)?;
    let seed = seed
        .value
        .as_bytes()
        .try_into()
        .map_err(|_| pkcs8::KeyError::Invalid)?;
    reader.finish()?;
    Ok(seed)
}
