use core::{fmt::Display, str::FromStr};
use paseto_core::key::{Key, KeyBackend, KeyType, PaserkKeyFormat};
use paseto_core::paserk::{IdVersion, KeyId, KeyText, PkeUnsealingVersion};
use paseto_core::version::{PkePublic, PkeSecret, Public, Secret};
use serde::{Deserialize, Serialize};
use static_assertions::{assert_impl_all, assert_not_impl_any};

// These recipient keys have a raw representation but no PASERK plaintext or ID.
macro_rules! raw_only {
    ($version:ty, $role:ty) => {
        assert_impl_all!(Key<$version, $role>: TryFrom<KeyText<$version, $role>>);
        assert_not_impl_any!(Key<$version, $role>: FromStr);
        assert_not_impl_any!(KeyText<$version, $role>: Display, FromStr, Serialize, Deserialize<'static>);
        assert_not_impl_any!(KeyId<$version, $role>: Display, FromStr, Serialize, Deserialize<'static>);
        assert_not_impl_any!(KeyId<$version, $role>: From<&'static KeyText<$version, $role>>);
    };
    ($version:ty) => {
        raw_only!($version, PkeSecret);
        raw_only!($version, PkePublic);
    };
}

raw_only!(paseto_v1::core::V1);
raw_only!(paseto_v5::core::V5);
raw_only!(paseto_v5_aws_lc::core::V5);
raw_only!(paseto_v6::core::V6);

fn check_text<V, K, S>(key: Key<V, K>)
where
    V: IdVersion + KeyBackend<K> + PaserkKeyFormat<K> + KeyBackend<S> + PaserkKeyFormat<S>,
    K: KeyType,
    S: KeyType,
{
    let text = key.expose_key().to_string();
    let parsed: Key<V, K> = text.parse().unwrap();
    assert_eq!(
        key.expose_key().as_raw_bytes(),
        parsed.expose_key().as_raw_bytes()
    );
    let signing: Key<V, S> = text.parse().unwrap();
    assert_eq!(key.id().to_string(), parsed.id().to_string());
    assert_eq!(key.id().to_string(), signing.id().to_string());
}

fn check_recipient<V>()
where
    V: PkeUnsealingVersion
        + KeyBackend<Secret>
        + KeyBackend<Public>
        + IdVersion
        + PaserkKeyFormat<PkePublic>
        + PaserkKeyFormat<PkeSecret>,
{
    let secret = Key::<V, PkeSecret>::random().unwrap();
    check_text::<V, PkePublic, Public>(secret.public_key());
    check_text::<V, PkeSecret, Secret>(secret);
}

#[test]
fn recipient_paserk_roundtrips() {
    check_recipient::<paseto_v2::core::V2>();
    check_recipient::<paseto_v3::core::V3>();
    check_recipient::<paseto_v3_aws_lc::core::V3>();
    check_recipient::<paseto_v4::core::V4>();
    check_recipient::<paseto_v4_sodium::core::V4>();
}
