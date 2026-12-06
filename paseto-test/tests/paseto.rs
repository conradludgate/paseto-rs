use libtest_mimic::{Arguments, Failed, Trial};
use paseto_core::key::KeyBackend;
use paseto_core::validation::NoValidation;
use paseto_core::version::{Local, Public, SealingVersion, Secret, UnsealingVersion};
use paseto_core::{
    EncryptedToken, LocalKey, PublicKey, SecretKey, SignedToken, UnencryptedToken, UnsignedToken,
};
use paseto_test::{Bool, Bytes, TestFile, read_test};
use serde::Deserialize;

fn main() {
    let mut args = Arguments::from_args();
    args.test_threads = Some(1);

    let mut tests = vec![];

    PasetoTest::<paseto_v1::core::V1>::add_tests("paseto-v1", &mut tests);
    PasetoTest::<paseto_v2::core::V2>::add_tests("paseto-v2", &mut tests);
    PasetoTest::<paseto_v3::core::V3>::add_tests("paseto-v3", &mut tests);
    PasetoTest::<paseto_v3_aws_lc::core::V3>::add_tests("paseto-v3-aws-lc", &mut tests);
    PasetoTest::<paseto_v4::core::V4>::add_tests("paseto-v4", &mut tests);
    PasetoTest::<paseto_v4_sodium::core::V4>::add_tests("paseto-v4-sodium", &mut tests);

    PasetoTest::<paseto_v5::core::V5>::add_tests("paseto-v5", &mut tests);
    PasetoTest::<paseto_v5_aws_lc::core::V5>::add_tests("paseto-v5-aws-lc", &mut tests);
    PasetoTest::<paseto_v6::core::V6>::add_tests("paseto-v6", &mut tests);

    libtest_mimic::run(&args, tests).exit();
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", bound = "")]
struct PasetoTest<V: SealingVersion<Local> + SealingVersion<Public>> {
    token: String,
    footer: String,
    implicit_assertion: String,
    #[serde(flatten)]
    purpose: PasetoPurpose<V>,
    #[serde(flatten)]
    result: TestResult,
}

impl<V> PasetoTest<V>
where
    V: SealingVersion<Local> + SealingVersion<Public>,
    V: KeyBackend<Local, Key: Send>,
    V: KeyBackend<Public, Key: Send>,
    V: KeyBackend<Secret, Key: Send>,
    <V as UnsealingVersion<Local>>::Nonce: for<'a> TryFrom<&'a [u8]>,
{
    fn add_tests(backend: &'static str, tests: &mut Vec<Trial>) {
        let test_file: TestFile<Self> = read_test(&format!("{}.json", V::HEADER));
        for test in test_file.tests {
            let name = format!("{backend}::{}", test.name);
            tests.push(Trial::test(name, move || test.get_test().test(backend)));
        }
    }

    fn test(self, backend: &str) -> Result<(), Failed> {
        // Implicit assertions are a protocol input starting with v3.
        let aad: &[u8] = match V::HEADER {
            "v1" | "v2" => &[],
            _ => self.implicit_assertion.as_bytes(),
        };
        let validation = NoValidation::dangerous_no_validation();
        let open = |aad: &[u8]| match &self.purpose {
            PasetoPurpose::Local { key, .. } => self
                .token
                .parse::<EncryptedToken<V, Bytes, Vec<u8>>>()
                .and_then(|t| t.decrypt_with_aad(key, aad, &validation))
                .map(|t| (t.claims, t.footer)),
            PasetoPurpose::Public { public_key, .. } => self
                .token
                .parse::<SignedToken<V, Bytes, Vec<u8>>>()
                .and_then(|t| t.verify_with_aad(public_key, aad, &validation))
                .map(|t| (t.claims, t.footer)),
        };
        let opened = open(aad);
        let TestResult::Success { payload, .. } = self.result else {
            assert!(opened.is_err(), "invalid token accepted");
            return Ok(());
        };
        let (claims, footer) = opened?;
        if matches!(V::HEADER, "v1" | "v2") && !self.implicit_assertion.is_empty() {
            assert!(open(self.implicit_assertion.as_bytes()).is_err());
        }
        assert_eq!(claims.0, payload.as_bytes());
        assert_eq!(footer, self.footer.as_bytes());

        match self.purpose {
            PasetoPurpose::Local { key, nonce } => {
                let nonce = nonce
                    .as_slice()
                    .try_into()
                    .map_err(|_| "nonce length does not match this version")?;
                let issued = UnencryptedToken::<V, _>::new(claims)
                    .with_footer(footer)
                    .dangerous_seal_with_nonce(&key, aad, nonce)?;
                assert_eq!(issued.to_string(), self.token);
            }
            PasetoPurpose::Public {
                secret_key,
                public_key,
            } => {
                let issued = UnsignedToken::<V, _>::new(claims)
                    .with_footer(footer)
                    .sign_with_aad(&secret_key, aad)?;
                // RSA-PSS, ECDSA and AWS-LC ML-DSA can produce a different valid signature.
                if matches!(V::HEADER, "v2" | "v4" | "v6") || backend == "paseto-v5" {
                    assert_eq!(issued.to_string(), self.token);
                }
                let verified = issued.verify_with_aad(&public_key, aad, &validation)?;
                assert_eq!(verified.claims.0, payload.as_bytes());
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged, bound = "")]
enum PasetoPurpose<V: SealingVersion<Local> + SealingVersion<Public>> {
    #[serde(rename_all = "kebab-case")]
    Local {
        #[serde(deserialize_with = "paseto_test::deserialize_hex")]
        nonce: Vec<u8>,
        #[serde(deserialize_with = "paseto_test::deserialize_key")]
        key: LocalKey<V>,
    },
    #[serde(rename_all = "kebab-case")]
    Public {
        #[serde(deserialize_with = "paseto_test::deserialize_key")]
        public_key: PublicKey<V>,
        #[serde(deserialize_with = "paseto_test::deserialize_key")]
        secret_key: SecretKey<V>,
    },
}

#[derive(Deserialize, Debug)]
#[serde(untagged)]
enum TestResult {
    #[serde(rename_all = "kebab-case")]
    Success {
        #[allow(dead_code)]
        expect_fail: Bool<false>,
        payload: String,
    },
    #[serde(rename_all = "kebab-case")]
    Failure {
        #[allow(dead_code)]
        expect_fail: Bool<true>,
        #[allow(dead_code)]
        payload: (),
    },
}
