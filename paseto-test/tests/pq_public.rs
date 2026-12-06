//! Independent AWS-LC signatures and cross-verified deterministic signatures.
//! Fixture provenance is recorded in vectors/pq-public.json.

use paseto_core::key::KeyBackend;
use paseto_core::version::{Public, SealingVersion, Secret};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    tests: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    version: String,
    seed: String,
    public_key: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    payload: String,
    footer: String,
    implicit_assertion: String,
    signed_payload: String,
    deterministic_signed_payload: String,
    signed_without_public_key: String,
}

fn check<V: SealingVersion<Public>>(
    public_key_len: usize,
    signature_len: usize,
    deterministic_signing: bool,
) {
    assert_eq!(std::mem::size_of::<V::Tag>(), signature_len);
    let vectors: Vectors = serde_json::from_str(include_str!("vectors/pq-public.json")).unwrap();
    let vector = vectors
        .tests
        .into_iter()
        .find(|v| v.version == V::HEADER)
        .unwrap();
    let seed = hex::decode(vector.seed).unwrap();
    let public_bytes = hex::decode(vector.public_key).unwrap();
    assert_eq!(seed.len(), 32);
    assert_eq!(public_bytes.len(), public_key_len);
    let secret = <V as KeyBackend<Secret>>::decode(&seed).unwrap();
    assert_eq!(<V as KeyBackend<Secret>>::encode(&secret).as_ref(), seed);
    let public = V::unsealing_key(&secret);
    assert_eq!(
        <V as KeyBackend<Public>>::encode(&public).as_ref(),
        public_bytes
    );
    // Verify with an imported public key, as a separate recipient would.
    let public = <V as KeyBackend<Public>>::decode(&public_bytes).unwrap();
    let mut other_seed = seed.clone();
    other_seed[0] ^= 1;
    let other_secret = <V as KeyBackend<Secret>>::decode(&other_seed).unwrap();
    let other_public = V::unsealing_key(&other_secret);
    for invalid_len in [0, 31, 33, 64, 2560, 4896] {
        assert!(<V as KeyBackend<Secret>>::decode(&vec![0; invalid_len]).is_err());
    }
    for invalid_len in [0, 32, public_key_len - 1, public_key_len + 1] {
        assert!(<V as KeyBackend<Public>>::decode(&vec![0; invalid_len]).is_err());
    }

    for case in vector.cases {
        let payload = hex::decode(case.payload).unwrap();
        let footer = hex::decode(case.footer).unwrap();
        let assertion = hex::decode(case.implicit_assertion).unwrap();
        let signed = hex::decode(case.signed_payload).unwrap();
        assert_eq!(signed.len(), payload.len() + signature_len);
        assert_eq!(
            V::unseal(&public, "", &mut signed.clone(), &footer, &assertion).unwrap(),
            payload
        );

        let expected = hex::decode(case.deterministic_signed_payload).unwrap();
        let actual =
            V::dangerous_seal_with_nonce(&secret, "", payload.clone(), &footer, &assertion)
                .unwrap();
        assert_eq!(
            V::unseal(&public, "", &mut actual.clone(), &footer, &assertion).unwrap(),
            payload
        );
        assert_eq!(
            V::unseal(&public, "", &mut expected.clone(), &footer, &assertion).unwrap(),
            payload
        );
        if deterministic_signing {
            assert_eq!(actual, expected);
        }

        assert!(V::unseal(&other_public, "", &mut signed.clone(), &footer, &assertion).is_err());
        let mut missing_pk = hex::decode(case.signed_without_public_key).unwrap();
        assert!(V::unseal(&public, "", &mut missing_pk, &footer, &assertion).is_err());
        assert!(V::unseal(&public, "c", &mut signed.clone(), &footer, &assertion).is_err());
        assert!(
            V::unseal(
                &public,
                "",
                &mut signed.clone(),
                b"wrong footer",
                &assertion
            )
            .is_err()
        );
        assert!(
            V::unseal(
                &public,
                "",
                &mut signed.clone(),
                &footer,
                b"wrong assertion"
            )
            .is_err()
        );
        let mut tampered = signed.clone();
        tampered[0] ^= 1;
        assert!(V::unseal(&public, "", &mut tampered, &footer, &assertion).is_err());
        let mut truncated = signed[..signature_len - 1].to_vec();
        assert!(V::unseal(&public, "", &mut truncated, &footer, &assertion).is_err());
    }
}

#[test]
fn v5_public_spec() {
    check::<paseto_v5::core::V5>(2592, 4627, true);
}

#[test]
fn v6_public_spec() {
    check::<paseto_v6::core::V6>(1312, 2420, true);
}

#[test]
fn v5_aws_lc_public_spec() {
    // AWS-LC's approved signing service uses fresh randomness.
    check::<paseto_v5_aws_lc::core::V5>(2592, 4627, false);
}
