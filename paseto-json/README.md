# paseto-json

Use `RegisteredClaims` as the payload type in a versioned PASETO crate when
you want the standard issuer, subject, audience and timestamp fields. The
default `claims` feature provides this type and its validators. For a custom
Serde payload or footer, use `Json<T>`, which also works with defaults disabled.

## Validate registered claims

Pass a validator to the token's `verify` or `decrypt` method. `Time` checks
expiry and not-before timestamps when present. Add `HasExpiry` if every token
must expire. Construct `Time::valid_now()` when checking the token because it
captures the current time.

```rust
use paseto_json::{ForAudience, HasExpiry, RegisteredClaims, Time, Validate};
use std::time::Duration;

let claims = RegisteredClaims::now(Duration::from_secs(300)).for_audience("inbox".into());
let policy = Time::valid_now().and_then(HasExpiry).and_then(ForAudience("inbox"));
assert!(policy.validate(&claims).is_ok());
assert!(policy.validate(&RegisteredClaims::default()).is_err());
```
