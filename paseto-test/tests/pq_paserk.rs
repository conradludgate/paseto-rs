//! Wire layouts from PASERK draft bef4d29; these are not official test vectors.
use paseto_core::paserk::PwWrapVersion;
use paseto_core::version::Secret;
use zerocopy::FromBytes;

fn check_payload_len(text: &str, bytes: usize) {
    assert_eq!(
        text.rsplit('.').next().unwrap().len(),
        (bytes * 4).div_ceil(3)
    );
}

macro_rules! paserk_layout {
    ($name:ident, $backend:ident, $version:ty, $header:literal, $public:expr, $sealed:expr, $password:expr, $pie:expr, $params:expr) => {
        #[test]
        fn $name() {
            use $backend::{
                KeyText, LocalKey, PasswordWrappedSecretKey, PkeSecretKey, SealedKey, SecretKey,
            };
            let seed = [7; 32];
            let secret: SecretKey = KeyText::from_raw_bytes(&seed).try_into().unwrap();
            let text = secret.expose_key().to_string();
            assert!(text.starts_with(concat!($header, ".secret.")));
            check_payload_len(&text, 32);
            let recovered: SecretKey = text.parse().unwrap();
            assert_eq!(recovered.expose_key().as_raw_bytes(), &seed);
            check_payload_len(&secret.public_key().to_string(), $public);
            assert_eq!(secret.id().to_string().len(), 51);
            for len in [31, 33, 64] {
                let invalid = KeyText::<Secret>::from_raw_bytes(&vec![0; len]).to_string();
                assert!(invalid.parse::<SecretKey>().is_err());
            }

            let wrapping = LocalKey::random().unwrap();
            let wrapped = secret.clone().wrap_pie(&wrapping).unwrap();
            check_payload_len(&wrapped.to_string(), $pie);
            assert_eq!(
                wrapped
                    .unwrap(&wrapping)
                    .unwrap()
                    .expose_key()
                    .as_raw_bytes(),
                &seed
            );

            let params =
                <<$version as PwWrapVersion>::Params as FromBytes>::read_from_bytes($params)
                    .unwrap();
            let wrapped = secret
                .password_wrap_with_params(b"password", &params)
                .unwrap();
            let text = wrapped.to_string();
            check_payload_len(&text, $password);
            assert!(
                text.replace(".secret-pw.", ".local-pw.")
                    .parse::<PasswordWrappedSecretKey>()
                    .is_err()
            );
            assert_eq!(
                wrapped
                    .unwrap(b"password")
                    .unwrap()
                    .expose_key()
                    .as_raw_bytes(),
                &seed
            );

            let local = LocalKey::random().unwrap();
            let kem_secret = PkeSecretKey::random().unwrap();
            let sealed = local.clone().seal(&kem_secret.public_key()).unwrap();
            let text = sealed.to_string();
            assert!(text.starts_with(concat!($header, ".seal.")));
            check_payload_len(&text, $sealed);
            let sealed: SealedKey = text.parse().unwrap();
            assert_eq!(
                sealed
                    .unseal(&kem_secret)
                    .unwrap()
                    .expose_key()
                    .as_raw_bytes(),
                local.expose_key().as_raw_bytes()
            );
            let invalid: SealedKey = concat!($header, ".seal.AA").parse().unwrap();
            assert!(invalid.unseal(&kem_secret).is_err());
        }
    };
}

paserk_layout!(
    v5,
    paseto_v5,
    paseto_v5::core::V5,
    "k5",
    2592,
    1648,
    132,
    112,
    &[0, 0, 0, 1]
);
paserk_layout!(
    v6,
    paseto_v6,
    paseto_v6::core::V6,
    "k6",
    1312,
    1184,
    120,
    96,
    &[0, 0, 0, 0, 0, 0, 0x20, 1, 0, 0, 0, 1, 0, 0, 0, 1]
);
