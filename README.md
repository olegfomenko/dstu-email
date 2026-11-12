# UA Messenger

Secure asynchronous messenger on Ukrainian cryptographic standards (DSTU 4145, DSTU 7564, DSTU 7624) with
DIAMOND 2000 tokens. This repository holds the protocol specification, the server API and the code.

## Roadmap

"Local mode" means software keys and no token; the token arrives at step 5 and may change earlier decisions.

| Step | Scope                                                                                                | State                                                                                                                 |
|------|------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------|
| 1    | Crypto core: DSTU primitives bound from C (`uapkic`), then the protocol structures and flows in Rust | Primitives done: `crates/uapkic-sys`, `crates/uapkic`, 21 tests, macOS and Android builds. Protocol layer not started |
| 2    | Rust server with tests, one test per failure line of `docs/server-api.md`                            | Not started                                                                                                           |
| 3    | Kotlin CA client, macOS, local mode                                                                  | Not started                                                                                                           |
| 4    | Kotlin user client, macOS, local mode                                                                | Not started                                                                                                           |
| 5    | CA client and user client in token mode, macOS                                                       | Not started                                                                                                           |
| 6    | Kotlin user client, Android, local and token mode                                                    | Not started                                                                                                           |

## Layout

| Path                 | Content                                                                                                                                                   |
|----------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------|
| `docs/`              | Protocol specification  and documentation                                                                                                                 |
| `crates/uapkic-sys`  | Raw FFI bindings to `uapkic`, the primitives library of [UAPKI](https://github.com/specinfo-ua/UAPKI) (BSD-2-Clause), built from the submodule with CMake |
| `crates/uapkic`      | Safe Rust wrapper: Kupyna-256 and KMAC, Kalyna-256/256 CFB and CMAC, `Dstu7624Wrap` (Order No. 687), DSTU 4145 on the m = 257 curve, cofactor ECDH, DRBG  |
| `third_party/uapki`  | UAPKI source, git submodule, pinned                                                                                                                       |
| `third_party/sisp11` | Vendor PKCS #11 headers and `libsisp11` v1.12 for the DIAMOND token, binary, see its README                                                               |

## Build

Requirements: Rust 1.85+, CMake 3.17+, a C compiler with libclang (Xcode on macOS), and for Android the NDK
with `cargo-ndk`.

```bash
git submodule update --init
cargo test -p uapkic
```

Android:

```bash
ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<version> cargo ndk -t arm64-v8a -t x86_64 build -p uapkic
```
