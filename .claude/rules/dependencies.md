# Rule: dependencies and third-party code

- Every DSTU algorithm (Kupyna, Kalyna, DSTU 4145, key wrap, DRBG) is called through `crates/uapkic`, which wraps
  the `uapkic` C library. No handwritten cryptographic primitive and no other cryptographic crate without the
  operator's approval.
- New crates need the operator's approval. Acceptable sources are projects with a track record and more than one
  maintainer, such as RustCrypto, rustls, cryptoki and uniffi. Single-author cryptographic crates are not used.
  Approved utility crates: `thiserror`, `zeroize`, `base64ct` (RustCrypto, the bearer token). Approved ASN.1 crates
  (RustCrypto): `der`, `spki`, `x509-cert`, `const-oid`; `cms` as a dev-dependency only, to cross-check encodings.
  Base32 of the UserID text form is written in `crates/protocol` (no RustCrypto crate offers it).
  Approved server crates: `axum`, `tower`, `tokio` (tokio-rs); `hyper`, `hyper-util`, `http`, `http-body-util`, `bytes`
  (hyperium); `rustls`, `tokio-rustls`, `rustls-pemfile` (rustls). TLS uses the `ring` provider of rustls for the
  server's own ECDSA P-384 certificate only; no DSTU operation runs there. `sqlx` (launchbadge, `runtime-tokio`,
  `tls-rustls-ring`, `postgres`, `migrate`) for the Postgres store; queries are plain strings, migrations live in
  `crates/server/migrations`. `config` (rust-cli, TOML only) and `serde` for the server's configuration file. The certificate and CMS containers are
  declared in `crates/protocol`, restricted to the profile; names, extensions, attributes, CRLs and times are
  x509-cert's.
- `third_party/uapki` is a pinned git submodule. Never edit files inside it and never move the pin without approval.
  Anything the library lacks is written in our own crates.
- `unsafe` is allowed only in `crates/uapkic-sys` and `crates/uapkic`; every `unsafe` block carries a `// SAFETY:`
  comment. No C pointer crosses out of `crates/uapkic`.
- `cargo fmt --all` and `cargo clippy --all-targets` are clean before work is reported as done.
