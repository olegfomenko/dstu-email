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
| 4    | Kotlin user client, macOS, local mode                                                                                                                                                    | Done        |
| 5    | CA client and user client in token mode, macOS (token backend over `cryptoki` and `libsisp11`)                                                                                           | Done        |
| 6    | Kotlin user client, Android, local and token mode                                                                                                                                        | Not started |

## Layout

| Path                 | Content                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
|----------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `docs/`              | Protocol specification  and documentation                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `crates/uapkic`      | `uapkic`, the primitives library of [UAPKI](https://github.com/specinfo-ua/UAPKI) (BSD-2-Clause), built from the submodule with CMake, bound with bindgen, behind a safe wrapper: Kupyna-256 and KMAC, Kalyna-256/256 CFB and CMAC, `Dstu7624Wrap`, DSTU 4145 on the m = 257 curve, cofactor ECDH, DRBG                                                                                                                                                         |
| `crates/protocol`    | Everything the server and the clients share: `keys` (identifiers, the key backend trait, the software store, the token store, point validation, randomness), `pki` (algorithms, certificates, requests, CRLs, registration), `cms` (the CMS profile, KDF, envelope, signed data), `message` (outer envelope, payload, sending and receiving), `auth`, `api` (the `MailApi` types), and with the feature `ffi` the UniFFI bricks and the `uniffi-bindgen` binary |
| `crates/server`      | The server of `docs/server-api.md`                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `apps/`              | The Kotlin apps for macOS (Compose for Desktop)                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `third_party/uapki`  | UAPKI source, git submodule, pinned                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `third_party/sisp11` | Vendor PKCS #11 headers and `libsisp11` v1.12 for the DIAMOND token, binary, see its README                                                                                                                                                                                                                                                                                                                                                                     |

## Build

### Rust workspace

Requirements:

- Rust 1.89+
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

Requirements: Docker with Compose. The server image carries the binaries, OpenSSL and the env preparation. CI
publishes it to the GitHub Container Registry on every push to `master` and on version tags
(`.github/workflows/server-image.yml`), and `make up` pulls it: `SERVER_TAG` picks a build (`master` by default, a
version such as `1.2.3`, or `sha-<commit>`). The package is private, so log in once with a token that can read
packages:

```bash
docker login ghcr.io -u <GitHub user>
```

`make up IMAGE=build` builds the same image from this checkout (`crates/server/Dockerfile`) instead; it is x86-64, as
published, so a Mac builds and runs it under emulation.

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

To move the server to a new CA, start clean: the database still lists the old CA's users, and `env/` holds the old
`CA_root` and TLS certificate. Run `make clean`, export the new CA's server files into `env/`, then `make up` and
connect the CA app again.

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
- a JDK 25 that is not Homebrew's own (packaging refuses that one), for example Amazon Corretto 25. `make` finds it
  when it is registered with macOS; otherwise set `JAVA_HOME` to it. `apps/gradlew` fetches Gradle, Kotlin and
  Compose.

```bash
brew install --cask corretto@25
```

How to build:

```bash
make ca-app
```

Cargo builds `protocol` as a dylib and generates the Kotlin bindings into `apps/bindings` (not tracked); Gradle builds
the app bundle only. Its disk image, `apps/ca/build/UA Messenger CA.dmg`, then opens in Finder: drag the app into
Applications to install it.

*Create a new CA* makes the CA folder: the key store, `kdf.json`, `ca.json` and the server files. Its keys open with
the CA's passphrase, asked for at every *Open an existing CA*; a backup opens with the same passphrase. The CA revokes
users and uploads CRLs. It enrols users by invitation (spec 5.3: the user's app makes the keys, the CA reviews and
issues): *Invite a user* registers the invitation and shows its one-time code, *Review* approves or rejects the
requests, and the certificates are issued and listed on their own. *Initialize a token* sets a DIAMOND 2000's PINs
for a user who keeps the keys on it. *Export .uaid…* on the Server screen writes the server file every user needs.

### User app (macOS)

Requirements: the same as for the CA app; the JDK 25 is needed for its TLS exporter, which binds authentication to
the connection (5.5).

How to build:

```bash
make user-app
```

Its disk image, `apps/user/build/UA Messenger.dmg`, opens the same way to install the app. `make apps` builds both
apps.

*New identity* enrols by invitation (spec 5.3): it takes the CA's server file (`.uaid`, checked by the CA
fingerprint), the one-time code, where the keys go (a DIAMOND 2000 or a file under a passphrase) and a folder that
holds no identity yet; the identity, its contacts and received mail are kept there, the mail decrypted. Until the
certificates come, the app waits for the CA and answers its challenge on its own. *Open identity* takes that folder
and the passphrase or the token's PIN again, a pending enrolment included.

### Developing the apps

Run `apps/scripts/build-rust.sh` after every change to `crates/protocol`, then in `apps/`:

```bash
./gradlew :ca:run
```

```bash
./gradlew :user:run
```

```bash
./gradlew test
```
