# Rule: dependencies and third-party code

- Every DSTU algorithm (Kupyna, Kalyna, DSTU 4145, key wrap, DRBG) is called through `crates/uapkic`, which wraps
  the `uapkic` C library. No handwritten cryptographic primitive and no other cryptographic crate without the
  operator's approval.
- New crates need the operator's approval.
- `third_party/uapki` is a pinned git submodule. Never edit files inside it and never move the pin without approval.
  Anything the library lacks is written in our own crates.
- `unsafe` is allowed only in `crates/uapkic` (raw bindings in its private `sys` module, safe wrappers around them);
  every `unsafe` block carries a `// SAFETY:` comment. No C pointer crosses out of `crates/uapkic`.
- `cargo fmt --all` and `cargo clippy --all-targets` are clean before work is reported as done.
