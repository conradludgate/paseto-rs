//! Wire layouts from the PASERK specification; these are not official test vectors.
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

mod aws_lc_v5 {
    use paseto_v5 as rust;
    use paseto_v5_aws_lc as lc;

    macro_rules! check_wrapping {
        ($from:ident, $to:ident, $key:ident, $pie:ident, $pw:ident) => {{
            let original = $from::$key::random().unwrap();
            let imported: $to::$key = original.expose_key().to_string().parse().unwrap();
            assert_eq!(original.id().as_bytes(), imported.id().as_bytes());

            let wrapping = $from::LocalKey::random().unwrap();
            let other = wrapping.expose_key().to_string().parse().unwrap();
            let text = original.clone().wrap_pie(&wrapping).unwrap().to_string();
            let wrong = $to::LocalKey::random().unwrap();
            assert!(text.parse::<$to::$pie>().unwrap().unwrap(&wrong).is_err());
            let key = text.parse::<$to::$pie>().unwrap().unwrap(&other).unwrap();
            assert_eq!(key.id().as_bytes(), imported.id().as_bytes());

            let text = original
                .password_wrap(b"interop passphrase")
                .unwrap()
                .to_string();
            let parsed = text.parse::<$to::$pw>().unwrap();
            assert!(
                text.parse::<$to::$pw>()
                    .unwrap()
                    .unwrap(b"wrong passphrase")
                    .is_err()
            );
            assert_eq!(
                parsed
                    .unwrap(b"interop passphrase")
                    .unwrap()
                    .id()
                    .as_bytes(),
                imported.id().as_bytes()
            );
        }};
    }

    #[test]
    fn ids_and_wrapping() {
        check_wrapping!(
            lc,
            rust,
            LocalKey,
            PieWrappedLocalKey,
            PasswordWrappedLocalKey
        );
        check_wrapping!(
            rust,
            lc,
            LocalKey,
            PieWrappedLocalKey,
            PasswordWrappedLocalKey
        );
        check_wrapping!(
            lc,
            rust,
            SecretKey,
            PieWrappedSecretKey,
            PasswordWrappedSecretKey
        );
        check_wrapping!(
            rust,
            lc,
            SecretKey,
            PieWrappedSecretKey,
            PasswordWrappedSecretKey
        );
    }

    macro_rules! check_sealing {
        ($sender:ident, $receiver:ident) => {{
            let recipient = $receiver::PkeSecretKey::random().unwrap();
            let raw = recipient.public_key().expose_key();
            let pk = $sender::KeyText::from_raw_bytes(raw.as_raw_bytes())
                .try_into()
                .unwrap();
            let local = $sender::LocalKey::random().unwrap();
            let id = local.id();
            let text = local.seal(&pk).unwrap().to_string();
            let sealed = text.parse::<$receiver::SealedKey>().unwrap();
            assert!(
                sealed
                    .clone()
                    .unseal(&$receiver::PkeSecretKey::random().unwrap())
                    .is_err()
            );
            let raw = recipient.expose_key();
            let restored = $receiver::KeyText::from_raw_bytes(raw.as_raw_bytes())
                .try_into()
                .unwrap();
            assert_eq!(
                sealed.unseal(&restored).unwrap().id().as_bytes(),
                id.as_bytes()
            );
        }};
    }

    #[test]
    fn recipient_sealing() {
        check_sealing!(lc, rust);
        check_sealing!(rust, lc);
    }
}
