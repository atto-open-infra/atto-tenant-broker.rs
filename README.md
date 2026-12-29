# atto-tenant-broker.rs

Authorize signed tenant grants on Linux Unix streams.

## Scope

The accepted Unix stream supplies kernel peer credentials. The caller supplies independent authorization and a dedicated Ed25519 key. Returning a new epoch or denying the request closes the stream. The polling interval is 50 ms plus time spent reading policy. This reference does not establish remote identity or distributed revocation.

## Verification

Linux and Rust 1.96 were used for the initial tests. Check out the following sibling repositories under the same parent directory, using their security/tenant-admission-v1 branches until merged.

- https://github.com/atto-open-infra/atto-tenant-policy.rs

Run `cargo test --locked` from this directory. This is a reference implementation. Production multi-tenant isolation and Spectre protection remain unqualified.
