# UA Messenger

Secure asynchronous messenger on Ukrainian cryptographic standards (DSTU 4145, DSTU 7564, DSTU 7624) with
DIAMOND 2000 tokens. This repository holds the protocol specification, the server API and the code.

## Roadmap

"Local mode" means software keys and no token; the token arrives at step 5 and may change earlier decisions.

| Step | Scope                                                                                                                                                                                                                                       | State       |
|------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------|
| 1a   | `uapkic`: DSTU primitives bound from the UAPKI C library (Kupyna, KMAC, Kalyna CFB and CMAC, `Dstu7624Wrap`, DSTU 4145, ECDH, DRBG)                                                                                                         | Done        |
| 1b   | `crypto`: KDF (5.9), public point validation (5.11), key backend trait with the software backend for local mode over a secret store (in memory, or one encrypted file under a wrapping key from the OS keychain), randomness combiner (5.7) | Done        |
| 1c   | `protocol`: DER structures                                                                                                                                                                                                                  | Done        |
| 1d   | `api`: the `MailApi` request, response and error types                                                                                                                                                                                      | Done        |
| 2    | Rust server with tests                                                                                                                                                                                                                      | Done        |
| 2b   | `client`: the client core for the apps                                                                                                                                                                                                      | Done        |
| 3    | Kotlin CA client, macOS, local mode                                                                                                                                                                                                         | Not started |
| 4    | Kotlin user client, macOS, local mode                                                                                                                                                                                                       | Not started |
| 5    | CA client and user client in token mode, macOS (token backend over `cryptoki` and `libsisp11`)                                                                                                                                              | Not started |
| 6    | Kotlin user client, Android, local and token mode                                                                                                                                                                                           | Not started |

## Layout

| Path                 | Content                                                                                                                                                                                                                                                                                                 |
|----------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `docs/`              | Protocol specification  and documentation                                                                                                                                                                                                                                                               |
| `crates/uapkic`      | `uapkic`, the primitives library of [UAPKI](https://github.com/specinfo-ua/UAPKI) (BSD-2-Clause), built from the submodule with CMake, bound with bindgen, behind a safe wrapper: Kupyna-256 and KMAC, Kalyna-256/256 CFB and CMAC, `Dstu7624Wrap`, DSTU 4145 on the m = 257 curve, cofactor ECDH, DRBG |
| `crates/crypto`      | Shared crypto layer: KDF (5.9), public point validation (5.11), the key backend trait with its software implementation for local mode over a secret-store trait, `FileStore` (one Kalyna-encrypted, CMAC-tagged file under a 32-byte wrapping key the app provides), randomness combiner (5.7)          |
| `crates/protocol`    | Protocol structures over RustCrypto `der`, `spki` and `x509-cert`                                                                                                                                                                                                                                       |
| `crates/api`         | The `MailApi` module: request, response and error types with their field rules                                                                                                                                                                                                                          |
| `crates/server`      | The server of `docs/server-api.md`                                                                                                                                                                                                                                                                      |
| `crates/client`      | Client core: `Http` (TLS 1.3, pinned server certificate, exporter channel binding), the identity directory (`keys.bin`, `profile.der`, `ca.der`, `state.der`), `Ca` (CA_root, enrolment, CRLs, uploads) and `User` (login, send, fetch)                                                                 |
| `third_party/uapki`  | UAPKI source, git submodule, pinned                                                                                                                                                                                                                                                                     |
| `third_party/sisp11` | Vendor PKCS #11 headers and `libsisp11` v1.12 for the DIAMOND token, binary, see its README                                                                                                                                                                                                             |

## Build

Requirements: Rust 1.85+, CMake 3.17+, a C compiler with libclang (Xcode on macOS), and for Android the NDK
with `cargo-ndk`.

```bash
git submodule update --init
cargo test
```

### Server

The example configuration is [crates/server/mail-server.example.toml](crates/server/mail-server.example.toml).

```bash
cargo run -p server --bin mail-server -- mail-server.toml
```

Development stack with docker-compose, needing only Docker on the host (`compose.yaml`, `crates/server/Dockerfile`,
`Makefile`):

- `make up` builds the image, prepares `env/` and starts Postgres and the server on
  `https://127.0.0.1:8443`.
- Preparation (`make env`, idempotent) writes a self-signed ECDSA P-384 TLS certificate
  for `SERVER_ID` (default `localhost`) and `mail-server.toml`. `CA_root` is not generated: it is a DSTU 4145
  certificate the CA client creates, and it goes into `env/ca_root.der` before the server can start.
- `make down` stops the stack.
- `make clean` also removes the database volume and the env.

The server tests need `DATABASE_URL` pointing at a disposable Postgres database; they empty every table and run one
at a time, and are skipped without it. A throwaway database for them:

```bash
docker run -d --name mail-pg -p 127.0.0.1:5433:5432 -e POSTGRES_PASSWORD=mail -e POSTGRES_DB=mail postgres:16-alpine
```

```bash
DATABASE_URL=postgres://postgres:mail@127.0.0.1:5433/mail cargo test -p server
```

### Android

```bash
ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<version> cargo ndk -t arm64-v8a -t x86_64 build
```
