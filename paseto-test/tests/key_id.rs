use libtest_mimic::{Arguments, Failed, Trial};
use paseto_core::key::{Key, KeyBackend, KeyType, PaserkKeyFormat};
use paseto_core::paserk::{IdVersion, KeyId, KeyText};
use paseto_core::version::{Local, Public, Secret};
use paseto_test::{Bool, TestFile, read_test};
use serde::Deserialize;

fn main() {
    let args = Arguments::from_args();

    let mut tests = vec![];

    add_all_tests::<paseto_v1::core::V1>("paseto-v1", &mut tests);
    add_all_tests::<paseto_v2::core::V2>("paseto-v2", &mut tests);
    add_all_tests::<paseto_v3::core::V3>("paseto-v3", &mut tests);
    add_all_tests::<paseto_v3_aws_lc::core::V3>("paseto-v3-aws-lc", &mut tests);
    add_all_tests::<paseto_v4::core::V4>("paseto-v4", &mut tests);
    add_all_tests::<paseto_v4_sodium::core::V4>("paseto-v4-sodium", &mut tests);
    add_all_tests::<paseto_v5::core::V5>("paseto-v5", &mut tests);
    add_all_tests::<paseto_v5_aws_lc::core::V5>("paseto-v5-aws-lc", &mut tests);
    add_all_tests::<paseto_v6::core::V6>("paseto-v6", &mut tests);

    libtest_mimic::run(&args, tests).exit();
}

#[derive(Deserialize)]
#[serde(untagged, bound = "")]
enum IdTest<V: IdVersion + KeyBackend<K>, K: KeyType> {
    #[serde(rename_all = "kebab-case")]
    Success {
        #[expect(unused)]
        expect_fail: Bool<false>,
        paserk: String,
        #[serde(deserialize_with = "paseto_test::deserialize_key_text")]
        key: KeyText<V, K>,
    },
    #[serde(rename_all = "kebab-case")]
    KeyFailure {
        #[expect(unused)]
        expect_fail: Bool<true>,
        comment: String,
        #[expect(unused)]
        #[serde(default)]
        paserk: (),
        key: String,
    },
}

fn add_all_tests<V>(name: &str, tests: &mut Vec<Trial>)
where
    V: IdVersion
        + KeyBackend<Local, Key: Send + 'static>
        + KeyBackend<Public, Key: Send + 'static>
        + KeyBackend<Secret, Key: Send + 'static>,
{
    IdTest::<V, Local>::add_tests(name, tests);
    IdTest::<V, Secret>::add_tests(name, tests);
    IdTest::<V, Public>::add_tests(name, tests);
}

impl<V: IdVersion + KeyBackend<K> + PaserkKeyFormat<K>, K: KeyType> IdTest<V, K>
where
    V::Key: Send + 'static,
{
    fn add_tests(name: &str, tests: &mut Vec<Trial>) {
        let test_file: TestFile<Self> =
            read_test(&format!("{}{}json", V::PASERK_HEADER, K::ID_HEADER));
        for test in test_file.tests {
            let name = format!("{name}::{}", test.name);
            tests.push(Trial::test(name, move || test.get_test().test()));
        }
    }

    fn test(self) -> Result<(), Failed> {
        match self {
            IdTest::Success { paserk, key, .. } => {
                let kid = KeyId::from(&key);
                let kid2: KeyId<V, K> = paserk.parse()?;

                if kid != kid2 {
                    return Err("decode failed".into());
                }
                if kid.to_string() != paserk {
                    return Err("encode failed".into());
                }

                Ok(())
            }
            IdTest::KeyFailure { key, comment, .. } => {
                match paseto_test::deserialize_key(serde_json::Value::String(key)) {
                    Ok(Key::<V, K> { .. }) => Err(comment.into()),
                    Err(_) => Ok(()),
                }
            }
        }
    }
}
