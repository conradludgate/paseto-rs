# paseto-v5-aws-lc

PASETO v5 using AWS-LC for ML-DSA-87 signatures and symmetric encryption.

Enable `fips` to use the AWS-LC FIPS module, or `non-fips` to require the
non-FIPS backend. These features are mutually exclusive. Without either,
AWS-LC uses its default backend. To select the FIPS module for this crate:

```toml
[dependencies]
paseto-v5-aws-lc = { version = "0.1.0-rc.1", features = ["fips"] }
```

New signing keys are generated inside AWS-LC. Secret-key encodings contain
the 32-byte ML-DSA seed; importing a seed preserves its existing provenance.

Plaintext key encodings follow the
[post-quantum PASERK draft](https://github.com/paseto-standard/paserk/pull/22).
Key IDs, wrapping and sealing are not implemented by this backend.

Use `expose_key` when you need the secret seed to store or transfer a signing key.

```rust
use paseto_v5_aws_lc::{KeyText, SecretKey};

fn main() -> Result<(), paseto_v5_aws_lc::PasetoError> {
    let key = SecretKey::random()?;
    let encoded = key.expose_key();
    let imported: SecretKey = KeyText::from_raw_bytes(encoded.as_raw_bytes()).try_into()?;
    assert_eq!(imported.public_key().to_string(), key.public_key().to_string());
    Ok(())
}
```

Use the `signing` or `verifying` feature for `v5.public` tokens and
`encrypting` or `decrypting` for `v5.local`. The default features enable all four operations.
