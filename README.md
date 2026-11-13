# UA Messenger

Secure asynchronous messenger on Ukrainian cryptographic standards (DSTU 4145, DSTU 7564, DSTU 7624) with
DIAMOND 2000 tokens. This repository holds the protocol specification, the server API and the code.

## Roadmap

"Local mode" means software keys and no token; the token arrives at step 5 and may change earlier decisions.

| Step | Scope                                                                                                                                                                   | State                                        |
|------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------|
| 1a   | `uapkic-sys`, `uapkic`: DSTU primitives bound from the UAPKI C library (Kupyna, KMAC, Kalyna CFB and CMAC, `Dstu7624Wrap`, DSTU 4145, ECDH, DRBG)                       | Done: 21 tests, macOS and Android builds     |
| 1b   | `crypto`: KDF (5.9), public point validation (5.11), key backend trait with the software backend for local mode, randomness combiner (5.7)                              | Done: 12 tests; under review                 |
| 1c   | `protocol`: DER structures of 5.5 and 5.6 with the UA OIDs, CMS build and parse, certificate and CRL validation, SKI and UserID, the client flows of 5.3, 5.5, 5.7, 5.8 | Not started; begins after the review of 1b   |
| 1d   | `api`: the `MailApi` request, response and error types of `docs/server-api.md`                                                                                          | Not started; begins after the approval of 1c |
| 2    | Rust server with tests, one test per failure line of `docs/server-api.md`                                                                                               | Not started                                  |
| 3    | Kotlin CA client, macOS, local mode                                                                                                                                     | Not started                                  |
| 4    | Kotlin user client, macOS, local mode                                                                                                                                   | Not started                                  |
| 5    | CA client and user client in token mode, macOS (token backend over `cryptoki` and `libsisp11`)                                                                          | Not started                                  |
| 6    | Kotlin user client, Android, local and token mode                                                                                                                       | Not started                                  |

## Layout

| Path                 | Content                                                                                                                                                                                                     |
|----------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `docs/`              | Protocol specification  and documentation                                                                                                                                                                   |
| `crates/uapkic-sys`  | Raw FFI bindings to `uapkic`, the primitives library of [UAPKI](https://github.com/specinfo-ua/UAPKI) (BSD-2-Clause), built from the submodule with CMake                                                   |
| `crates/uapkic`      | Safe Rust wrapper: Kupyna-256 and KMAC, Kalyna-256/256 CFB and CMAC, `Dstu7624Wrap` (Order No. 687), DSTU 4145 on the m = 257 curve, cofactor ECDH, DRBG                                                    |
| `crates/crypto`      | Shared crypto layer: KDF (5.9), public point validation (5.11), the key backend trait with its software implementation for local mode over a secret-store trait the app provides, randomness combiner (5.7) |
| `third_party/uapki`  | UAPKI source, git submodule, pinned                                                                                                                                                                         |
| `third_party/sisp11` | Vendor PKCS #11 headers and `libsisp11` v1.12 for the DIAMOND token, binary, see its README                                                                                                                 |

## Build

Requirements: Rust 1.85+, CMake 3.17+, a C compiler with libclang (Xcode on macOS), and for Android the NDK
with `cargo-ndk`.

```bash
git submodule update --init
cargo test
```

Android:

```bash
ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<version> cargo ndk -t arm64-v8a -t x86_64 build
```
