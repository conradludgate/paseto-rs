use std::error::Error;
use std::marker::PhantomData;

use paseto_core::encodings::{Payload, WriteBytes};
use paseto_core::key::{Key, KeyBackend, KeyType};
use paseto_core::paserk::KeyText;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

/// Raw-bytes payload for property tests. Empty SUFFIX so tokens use the
/// standard `vN.local.` / `vN.public.` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Payload for Bytes {
    const SUFFIX: &'static str = "";

    fn encode(self, mut writer: impl WriteBytes) -> Result<(), Box<dyn Error + Send + Sync>> {
        writer.write(&self.0);
        Ok(())
    }

    fn decode(payload: &[u8]) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(Bytes(payload.to_vec()))
    }
}

pub fn read_test<Test: DeserializeOwned>(v: &str) -> TestFile<Test> {
    let path = format!("tests/vectors/{v}");
    let file = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("reading {v} should succeed: {e:?}"));
    serde_json::from_str(&file).unwrap_or_else(|e| panic!("parsing {v} should succeed: {e:?}"))
}

#[derive(Deserialize)]
pub struct TestFile<T> {
    pub tests: Vec<Test<T>>,
}

pub struct Test<T> {
    pub name: String,
    raw_test: Box<RawValue>,
    test_data: PhantomData<T>,
}

impl<T: DeserializeOwned> Test<T> {
    pub fn get_test(&self) -> T {
        serde_json::from_str(self.raw_test.get()).unwrap()
    }
}

impl<'de, T> Deserialize<'de> for Test<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw_test = Box::<RawValue>::deserialize(deserializer)?;
        let TestInner { name } =
            serde_json::from_str(raw_test.get()).map_err(serde::de::Error::custom)?;
        Ok(Self {
            name,
            raw_test,
            test_data: PhantomData,
        })
    }
}

#[derive(Deserialize)]
struct TestInner {
    pub name: String,
}

#[derive(Debug)]
pub struct Bool<const B: bool>;

impl<'a, const B: bool> Deserialize<'a> for Bool<B> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'a>,
    {
        struct BoolVisitor<const B: bool>;

        impl<'a, const B: bool> serde::de::Visitor<'a> for BoolVisitor<B> {
            type Value = Bool<B>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(formatter, "{B}")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                (v == B)
                    .then_some(Bool)
                    .ok_or_else(|| E::custom(format!("expected {B}, got {v}")))
            }
        }

        deserializer.deserialize_bool(BoolVisitor)
    }
}

pub fn deserialize_hex<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let s = String::deserialize(d)?;
    hex::decode(s).map_err(serde::de::Error::custom)
}

pub fn deserialize_key<'de, D: Deserializer<'de>, V: KeyBackend<K>, K: KeyType>(
    d: D,
) -> Result<Key<V, K>, D::Error> {
    let s = String::deserialize(d)?;

    let key = if V::HEADER == "v3" && s.starts_with("-----BEGIN EC PRIVATE KEY-----") {
        p384::SecretKey::from_sec1_pem(&s)
            .map_err(serde::de::Error::custom)?
            .to_bytes()
            .to_vec()
    } else if V::HEADER == "v3" && s.starts_with("-----BEGIN PUBLIC KEY-----") {
        use p384::elliptic_curve::{pkcs8::DecodePublicKey, sec1::ToSec1Point};
        p384::PublicKey::from_public_key_pem(&s)
            .map_err(serde::de::Error::custom)?
            .to_sec1_point(true)
            .as_bytes()
            .to_vec()
    } else if s.starts_with("-----BEGIN") {
        s.into_bytes()
    } else {
        hex::decode(s).map_err(serde::de::Error::custom)?
    };

    KeyText::<V, K>::from_raw_bytes(&key)
        .try_into()
        .map_err(serde::de::Error::custom)
}

/// The plaintext and ID vectors exercise wire encodings. Some upstream Ed25519
/// public-key examples use 32-byte strings that do not decompress to points.
pub fn deserialize_key_text<'de, D: Deserializer<'de>, V: KeyBackend<K>, K: KeyType>(
    d: D,
) -> Result<KeyText<V, K>, D::Error> {
    if matches!(V::HEADER, "v2" | "v4") && K::HEADER == ".public." {
        let bytes: [u8; 32] = deserialize_hex(d)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected a 32-byte Ed25519 public key"))?;
        return Ok(KeyText::from_raw_bytes(&bytes));
    }
    deserialize_key(d).map(|key| key.expose_key())
}

pub fn eq_keys<V: KeyBackend<K>, K: KeyType>(k1: &Key<V, K>, k2: &Key<V, K>) -> bool {
    k1.expose_key() == k2.expose_key()
}
