# UA Messenger

Secure asynchronous messenger on Ukrainian cryptographic standards (DSTU 4145, DSTU 7564, DSTU 7624) with
DIAMOND 2000 tokens. This repository holds the protocol specification, the server API and the code.

## Roadmap

"Local mode" means software keys and no token; the token arrives at step 5 and may change earlier decisions.

| Step | Scope                                                                                                                                                                                    | State       |
|------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------|
| 1a   | `uapkic`: DSTU primitives bound from the UAPKI C library (Kupyna, KMAC, Kalyna CFB and CMAC, `Dstu7624Wrap`, DSTU 4145, ECDH, DRBG)                                                      | Done        |
| 1b   | `protocol`: the key backend trait, protocol DER structures, API structures, in-memory and file secret storages                                                                           | Done        |
| 2    | Rust server with tests                                                                                                                                                                   | Done        |
| 3    | Kotlin CA client, macOS, local mode: `apps/`, Compose for Desktop; the business logic in Kotlin over the protocol bricks, which `crates/protocol` exposes through UniFFI (feature `ffi`) | Done        |
| 4    | Kotlin user client, macOS, local mode                                                                                                                                                    | Not started |
| 5    | CA client and user client in token mode, macOS (token backend over `cryptoki` and `libsisp11`)                                                                                           | Not started |
| 6    | Kotlin user client, Android, local and token mode                                                                                                                                        | Not started |

## Layout

| Path                 | Content                                                                                                                                                                                                                                                                                                                                                                                                                                        |
|----------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `docs/`              | Protocol specification  and documentation                                                                                                                                                                                                                                                                                                                                                                                                      |
| `crates/uapkic`      | `uapkic`, the primitives library of [UAPKI](https://github.com/specinfo-ua/UAPKI) (BSD-2-Clause), built from the submodule with CMake, bound with bindgen, behind a safe wrapper: Kupyna-256 and KMAC, Kalyna-256/256 CFB and CMAC, `Dstu7624Wrap`, DSTU 4145 on the m = 257 curve, cofactor ECDH, DRBG                                                                                                                                        |
| `crates/protocol`    | Everything the server and the clients share: `keys` (identifiers, the key backend trait, the software store, point validation, randomness), `pki` (algorithms, certificates, requests, CRLs, registration), `cms` (the CMS profile, KDF, envelope, signed data), `message` (outer envelope, payload, sending and receiving), `auth`, `api` (the `MailApi` types), and with the feature `ffi` the UniFFI bricks and the `uniffi-bindgen` binary |
| `crates/server`      | The server of `docs/server-api.md`                                                                                                                                                                                                                                                                                                                                                                                                             |
| `apps/`              | The CA application for macOS (Compose for Desktop): transport, identity files and the CA logic in Kotlin over the generated bindings of `protocol`; `scripts/build-rust.sh` rebuilds the library and the bindings                                                                                                                                                                                                                              |
| `third_party/uapki`  | UAPKI source, git submodule, pinned                                                                                                                                                                                                                                                                                                                                                                                                            |
| `third_party/sisp11` | Vendor PKCS #11 headers and `libsisp11` v1.12 for the DIAMOND token, binary, see its README                                                                                                                                                                                                                                                                                                                                                    |

## Build

### Rust workspace

Requirements:

- Rust 1.88+
- CMake 3.17+
- a C compiler with libclang (Xcode on macOS)
- the UAPKI submodule: `git submodule update --init`

Build and run the tests:

```bash
cargo build
```

```bash
cargo test
```

The server's integration tests are skipped here; see below.

### Server

Requirements: Docker with Compose. The server image carries the build, OpenSSL and the env preparation.

How to run:

1. In the CA app, create the CA; on the Server tab, *Export server files…* into `env/`. That gives `ca_root.der`,
   `tls-cert.pem` and `tls-key.pem`. The server's DNS name is read from the certificate.
2. Write `mail-server.toml`, start Postgres and the server on `https://127.0.0.1:8443`; `LISTEN` changes the host
   address. The server refuses to start unless `CA_root` is a valid CA certificate.

   ```bash
   make up
   ```

3. In the CA app, *Connect* with the server's host and port; the exported TLS certificate is pinned.

`make logs` follows the server log, `make down` stops the stack and keeps the database, and `make clean` also
removes the database volume and `env/`.

How to run the integration tests: they need the Rust workspace requirements and `DATABASE_URL` pointing at a
disposable Postgres database. They empty every table and run one at a time.

```bash
docker run -d --name mail-pg -p 127.0.0.1:5433:5432 -e POSTGRES_PASSWORD=mail -e POSTGRES_DB=mail postgres:16-alpine
```

```bash
DATABASE_URL=postgres://postgres:mail@127.0.0.1:5433/mail cargo test -p server
```

```bash
docker rm -f mail-pg
```

### CA app (macOS)

Requirements:

- the Rust workspace requirements
- a JDK 17 or newer; `apps/gradlew` fetches Gradle, Kotlin and Compose

How to build:

```bash
make ca-app
```

Cargo builds `protocol` as a dylib and generates the Kotlin bindings into `apps/src/main/kotlin` (not tracked);
Gradle builds the app only. The bundle is `apps/build/compose/binaries/main/app/UA Messenger CA.app`, the disk image
is in `apps/build/compose/binaries/main/dmg/`.

While developing, run `apps/scripts/build-rust.sh` after every change to `crates/protocol`, then `./gradlew run` or
`./gradlew test` in `apps/`.

The CA folder keeps the CA's key store under a wrapping key in the macOS keychain, `ca.json`, and the server files.
*Back up CA…* copies the folder and shows its wrapping key once; the backup opens on another machine with that key.
