# UA Messenger

Secure asynchronous messenger on Ukrainian cryptographic standards (DSTU 4145, DSTU 7564, DSTU 7624) with
DIAMOND 2000 tokens. This repository holds the protocol specification, the server API and the code.

## Roadmap

"Local mode" means software keys and no token; the token arrives at step 5 and may change earlier decisions.

| Step | Scope                                                                                                                                                                                    | State |
|------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------|
| 1a   | `uapkic`: DSTU primitives bound from the UAPKI C library (Kupyna, KMAC, Kalyna CFB and CMAC, `Dstu7624Wrap`, DSTU 4145, ECDH, DRBG)                                                      | Done  |
| 1b   | `protocol`: the key backend trait, protocol DER structures, API structures, in-memory and file secret storages                                                                           | Done  |
| 2    | Rust server with tests                                                                                                                                                                   | Done  |
| 3    | Kotlin CA client, macOS, local mode: `apps/`, Compose for Desktop; the business logic in Kotlin over the protocol bricks, which `crates/protocol` exposes through UniFFI (feature `ffi`) | Done  |
| 4    | Kotlin user client, macOS, local mode                                                                                                                                                    | Done  |
| 5    | CA client and user client in token mode, macOS (token backend over `cryptoki` and `libsisp11`)                                                                                           | Done  |
| 6    | Kotlin user client, Android, local and token mode                                                                                                                                        | Done  |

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

### Server binary

Requirements:

- Rust 1.89+
- CMake 3.17+
- a C compiler with libclang (Xcode on macOS)
- the UAPKI submodule: `git submodule update --init`

Build the server, `target/release/mail-server`:

```bash
cargo build --release -p server --bin mail-server
```

Run the workspace tests:

```bash
cargo test
```

The server's integration tests are skipped there. They need `DATABASE_URL` pointing at a disposable Postgres
database: they empty every table and run one at a time.

```bash
docker run -d --name mail-pg -p 127.0.0.1:5433:5432 -e POSTGRES_PASSWORD=mail -e POSTGRES_DB=mail postgres:16-alpine
```

```bash
DATABASE_URL=postgres://postgres:mail@127.0.0.1:5433/mail cargo test -p server
```

### Server image

Requirements:

- Docker with Compose

The image (`crates/server/Dockerfile`) carries the server, OpenSSL and the script that writes its configuration.

CI publishes the image to the GitHub Container Registry on every push to `master` and on version tags
(`.github/workflows/server-image.yml`). The `SERVER_TAG` environment picks a build:`master` (the default), a version
such as `1.2.3`, or `sha-<commit>`.

```bash
make pull
```

Or build the same image from this checkout. It is x86-64, as published, so a Mac builds and runs it under emulation.

```bash
make build
```

### Apps (macOS)

Requirements:

- the server binary's requirements above
- a JDK 25, for example Amazon Corretto 25.
    ```bash
    brew install --cask corretto@25
    ```

Build CA application:

```bash
make ca-app
```

Build User application:

```bash
make user-app
```

Cargo builds `protocol` as a dylib and generates the Kotlin bindings into `apps/bindings` (not tracked); Gradle builds
the app bundle.

### Android app

Requirements:

- the macOS apps' requirements above (the Kotlin bindings come from the macOS build)
- the Android SDK with platform 36 and the NDK, as Android Studio installs them under `~/Library/Android/sdk`
  (else set `ANDROID_HOME` and `ANDROID_NDK_HOME`)
- `cargo install cargo-ndk` and `rustup target add aarch64-linux-android`

Build the release APK, for arm64-v8a phones and emulators on Android 10 or newer:

```bash
make android-app
```

```bash
adb install apps/android/build/outputs/apk/release/android-release.apk
```

The APK is signed with the release key that `ANDROID_KEYSTORE`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and
`ANDROID_KEY_PASSWORD` name; without them, with the local debug key, which is enough to install it for testing.

`apps/scripts/build-rust-android.sh` builds `libprotocol.so` and copies it with the token's `libsisp11.so` into
`apps/android/src/main/jniLibs` (not tracked). Without an Android SDK, Gradle builds the macOS apps alone. On the
emulator the server on this Mac is `10.0.2.2`: the user server file must name that host.

### For developers

While developing, run `apps/scripts/build-rust.sh` after every change to `crates/protocol`, then in `apps/`:

```bash
./gradlew :ca:run
```

```bash
./gradlew :user:run
```

```bash
./gradlew test
```

## Run

How to set up a system of your own: one CA, one server, any number of users. Every user meets the CA in person
once, to get the server file and a one-time code.

### 1. Create the CA and prepare configs

1. Install the CA app (see Build) and create a new CA. Make sure you stored files it generated properly.
2. Pull the repository to the server machine and create `env/` folder.
3. Copy `ca_root.der`, `tls-cert.pem` and `tls-key.pem`. The server's DNS name is read from the certificate. Also add
   the following `main-server.toml`:

```toml
listen = "0.0.0.0:443"
server_id = "mail.host.com"
t_session_secs = 3600

[tls]
cert_pem = "/env/tls-cert.pem"
key_pem = "/env/tls-key.pem"

[ca]
root_der = "/env/ca_root.der"

[store]
url = "postgres://postgres:mail@db/mail"
```

### 2. Start the server

With Docker:

```bash
make up
```

The `make logs` follows the server log, `make down` stops the stack and keeps the database, and `make clean` also
removes the database volume and `env/`.

Without Docker (the server binary): copy `crates/server/mail-server.example.toml` to `mail-server.toml`, point it at

### 3. Connect the CA

On the *Server* screen, *Connect* with the server's host and port. Then *Export .uaid* writes the user server file: give
it to every user (it holds no secrets) and tell them the CA fingerprint shown beside it.

### 4. Enrol a user

1. For a user who keeps the keys on a DIAMOND 2000: *Users*, *Initialize a token* with the token plugged in. It sets
   the SO PIN and the user PIN, which the person types, and erases the token.
2. *Invite a user*: the display name, how long the invitation stays valid (1 to 7 days) and the certificates'
   validity. Give the one-time code to the person only.
3. In the user app, *New identity*: choose the server file and compare the CA fingerprint; type the code and *Find
   invitation*, then *This is me*; choose where the keys go (*On a token* with its PIN, or *In an encrypted file*
   with a passphrase); choose an empty folder and *Create keys and send request*. The app waits for the CA; it can
   be closed and the identity opened again with *Open identity*.
4. In the CA app, *Enrolments* shows the request as *Waiting for review*: *Review* runs the checks, then *Approve*
   or *Reject*. The CA checks every minute, or at *Check now*.
5. The user app answers the CA's challenge on its own; then the CA issues the certificates, lists them on the server
   and the user's identity opens. A token must stay plugged in until then.

### 5. Use it

Users add each other with *Add a contact* by UserID (*Copy my UserID* in the sidebar) and send messages to their
contacts. Messages and attachments stay on the server for 24 hours.

In the CA app, *Revoke* on a user's row signs the next revocation list and uploads it; the user leaves the
directory. If the upload failed, *Upload again* on the *Server* screen sends it.

