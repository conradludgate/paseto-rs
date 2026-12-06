use std::str::FromStr;

use libtest_mimic::{Arguments, Failed, Trial};
use paseto_core::LocalKey;
use paseto_core::key::{Key, KeyBackend, KeyType};
use paseto_core::paserk::{KeyText, PkeSealingVersion, PkeUnsealingVersion, SealedKey};
use paseto_core::version::{Local, PkePublic, PkeSecret};
use paseto_test::{Bool, TestFile, eq_keys, read_test};
use serde::Deserialize;

fn main() {
    let args = Arguments::from_args();

    let mut tests = vec![];

    SealTest::<paseto_v1::core::V1>::add_tests("paseto-v1", &mut tests, decode_key);
    SealTest::<paseto_v2::core::V2>::add_tests("paseto-v2", &mut tests, decode_key);
    SealTest::<paseto_v3::core::V3>::add_tests("paseto-v3", &mut tests, decode_key);
    SealTest::<paseto_v3_aws_lc::core::V3>::add_tests("paseto-v3-aws-lc", &mut tests, decode_key);
    SealTest::<paseto_v4::core::V4>::add_tests("paseto-v4", &mut tests, decode_key);
    SealTest::<paseto_v4_sodium::core::V4>::add_tests("paseto-v4-sodium", &mut tests, decode_key);
    SealTest::<paseto_v5::core::V5>::add_tests("paseto-v5", &mut tests, decode_key);
    SealTest::<paseto_v5_aws_lc::core::V5>::add_tests(
        "paseto-v5-aws-lc",
        &mut tests,
        decode_aws_lc_v5,
    );
    SealTest::<paseto_v6::core::V6>::add_tests("paseto-v6", &mut tests, decode_key);

    libtest_mimic::run(&args, tests).exit();
}

#[derive(Deserialize)]
#[serde(untagged, bound = "")]
enum SealTest<V: PkeUnsealingVersion + PkeSealingVersion> {
    #[serde(rename_all = "kebab-case")]
    Success {
        #[expect(unused)]
        expect_fail: Bool<false>,
        sealing_secret_key: String,
        sealing_public_key: String,
        #[serde(deserialize_with = "paseto_test::deserialize_key")]
        unsealed: LocalKey<V>,
        paserk: String,
    },
    #[serde(rename_all = "kebab-case")]
    Failure {
        #[expect(unused)]
        expect_fail: Bool<true>,
        comment: String,
        sealing_secret_key: String,
        #[expect(unused)]
        unsealed: (),
        paserk: String,
    },
}

impl<V: PkeUnsealingVersion + PkeSealingVersion> SealTest<V>
where
    <V as KeyBackend<Local>>::Key: Send,
    <V as KeyBackend<PkePublic>>::Key: Send,
    <V as KeyBackend<PkeSecret>>::Key: Send,
{
    fn add_tests(
        name: &str,
        tests: &mut Vec<Trial>,
        decode_recipient: fn(String) -> Result<Key<V, PkeSecret>, Failed>,
    ) {
        let test_file: TestFile<Self> = read_test(&format!("{}.seal.json", V::PASERK_HEADER));
        for test in test_file.tests {
            let name = format!("{name}::{}", test.name);
            tests.push(Trial::test(name, move || {
                test.get_test().test(decode_recipient)
            }));
        }
    }

    fn test(
        self,
        decode_recipient: fn(String) -> Result<Key<V, PkeSecret>, Failed>,
    ) -> Result<(), Failed> {
        match self {
            Self::Success {
                sealing_secret_key,
                sealing_public_key,
                unsealed,
                paserk,
                ..
            } => {
                let sealing_secret_key = decode_recipient(sealing_secret_key)?;
                let sealing_public_key = decode_key::<V, PkePublic>(sealing_public_key)?;
                let sealed: SealedKey<V> = paserk.parse()?;
                let key = sealed.unseal(&sealing_secret_key)?;

                assert!(eq_keys(&key, &unsealed));

                let sealed = unsealed.seal(&sealing_public_key)?;

                let key2 = sealed.unseal(&sealing_secret_key)?;
                assert!(eq_keys(&key, &key2));

                Ok(())
            }
            Self::Failure {
                comment,
                sealing_secret_key,
                paserk,
                ..
            } => {
                let key = match SealedKey::<V>::from_str(&paserk) {
                    Ok(key) => key,
                    Err(_) => return Ok(()),
                };

                let sealing_secret_key = match decode_recipient(sealing_secret_key) {
                    Ok(key) => key,
                    Err(_) => return Ok(()),
                };

                match key.unseal(&sealing_secret_key) {
                    Ok(_) => Err(comment.into()),
                    Err(_) => Ok(()),
                }
            }
        }
    }
}

fn decode_key<V: KeyBackend<K>, K: KeyType>(input: String) -> Result<Key<V, K>, Failed> {
    if matches!(V::HEADER, "v5" | "v6") {
        let bytes = hex::decode(input)?;
        let key: Key<V, K> = KeyText::from_raw_bytes(&bytes).try_into()?;
        assert_eq!(key.expose_key().as_raw_bytes(), bytes);
        return Ok(key);
    }
    Ok(paseto_test::deserialize_key(serde_json::Value::String(
        input,
    ))?)
}

// The vectors contain ML-KEM seeds. AWS-LC imports expanded FIPS 203 decapsulation keys.
#[allow(deprecated)]
fn decode_aws_lc_v5(input: String) -> Result<paseto_v5_aws_lc::PkeSecretKey, Failed> {
    use ml_kem::{DecapsulationKey1024, ExpandedKeyEncoding, Seed};
    let bytes = hex::decode(input)?;
    let seed = Seed::try_from(bytes.as_slice()).map_err(|_| "invalid ML-KEM seed")?;
    let expanded = DecapsulationKey1024::from_seed(seed).to_expanded_bytes();
    Ok(paseto_v5_aws_lc::KeyText::from_raw_bytes(&expanded).try_into()?)
}
